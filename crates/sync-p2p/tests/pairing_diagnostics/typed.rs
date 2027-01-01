use rs_pass_crypto::UserKeyset;
use rs_pass_sync_p2p::{Joining, join_invitation, validate_invitation};
use rs_pass_sync_proto::membership::MemberKey;

use super::*;

fn open(node: &Node, ttl: Duration) -> rs_pass_sync_p2p::Result<rs_pass_sync_p2p::Offer> {
    node.offer_with_code(VaultId::new_random(), Zeroizing::new(PACKAGE.to_vec()), ttl)
}

#[test]
fn a_typed_join_owns_the_offer_but_still_needs_both_confirmations() {
    let node = node();
    let capture = Capture::default();
    let config = NodeConfig::default();
    let offer = open(&node, Duration::from_secs(60)).expect("offer");
    let (code, contact) = offer.typed().expect("typed admission");
    let entered = Zeroizing::new(format!("{code}@{contact}"));
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(matches!(
            join_offer(code, &config),
            Err(Error::PeerContactRequired)
        ));
        let mut incorrect = Zeroizing::new(code.to_owned());
        let last = incorrect.pop().expect("PIN digit");
        incorrect.push(if last == '0' { '1' } else { '0' });
        incorrect.push('@');
        incorrect.push_str(contact);
        assert!(
            join_offer(&incorrect, &config).is_err(),
            "wrong PIN accepted"
        );
        assert!(rs_pass_sync_p2p::validate_offer(code).is_err());
        let joining = join_offer(&entered, &config).expect("authenticated typed join");
        assert!(
            join_offer(offer.text(), &config).is_err(),
            "QR admission already spent"
        );
        assert!(join_offer(&entered, &config).is_err(), "only one joiner");
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                node.wait_pairing(|shown| {
                    tx.send(shown.to_owned()).expect("send comparison code");
                    true
                })
            });
            let shown = rx.recv_timeout(TIMEOUT).expect("offering device prompts");
            assert!(shown.eq(&joining.code()), "comparison codes disagree");
            assert!(matches!(
                joining.wait_package(Duration::ZERO),
                Err(Error::Timeout)
            ));
            joining.confirm().expect("joiner approves");
            let package = joining
                .wait_package(TIMEOUT)
                .expect("both devices approved");
            assert!(package.as_slice().eq(PACKAGE), "wrong package");
            joining
                .send_cert(CERT.to_vec())
                .expect("return certificate");
            let (_, cert) = waiter
                .join()
                .expect("offer thread")
                .expect("offer finished");
            assert!(cert.as_slice().eq(CERT), "wrong certificate");
        });
    });
    node.shutdown();
    for protected in [code, contact, offer.text()] {
        assert!(!capture.text().contains(protected));
    }
}

#[test]
fn invitation_requires_its_own_pin_and_both_approvals_before_issuing_membership() {
    let node = node();
    let config = NodeConfig::default();
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let vault = VaultId::new_random();
    let member = MemberKey {
        user_id: [8; 16],
        public: UserKeyset::generate()
            .expect("member keys")
            .public_key()
            .expect("public key"),
    };
    let (offer, comparison) = tracing::dispatcher::with_default(&dispatch, || {
        let offer = node
            .offer_invitation(vault, Duration::from_secs(60))
            .expect("invite");
        let (pin, contact) = offer.typed().expect("invitation PIN");
        assert!(offer.text().eq(&format!("rs-pass://invite/{contact}")));
        validate_invitation(offer.text()).expect("public QR");
        assert!(join_offer(offer.text(), &config).is_err());
        let wrong = if pin == "00000000" {
            "00000001"
        } else {
            "00000000"
        };
        assert!(join_invitation(offer.text(), wrong, &member, &config).is_err());
        let joining = join_invitation(offer.text(), pin, &member, &config).expect("authorized");
        assert_eq!(joining.vault(), vault);
        assert!(join_invitation(offer.text(), pin, &member, &config).is_err());
        let comparison = approve_invitation(&node, joining, &member, &dispatch);
        (offer, comparison)
    });
    let text = capture.text();
    assert_event(&text, "join_invitation", "P2P pairing operation succeeded");
    assert_event(&text, "join_invitation", "P2P pairing operation failed");
    let (pin, contact) = offer.typed().expect("PIN and contact");
    for protected in [pin, contact, member.to_text().as_str()] {
        assert!(!text.contains(protected));
    }
    assert_private(&text, offer.text(), &comparison, &node.addr());
    node.shutdown();
}

fn approve_invitation(
    node: &Node,
    joining: Joining,
    member: &MemberKey,
    dispatch: &Dispatch,
) -> String {
    let comparison = joining.code();
    let (tx, rx) = mpsc::channel();
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            tracing::dispatcher::with_default(dispatch, || {
                node.wait_invitation::<Error>(
                    |shown| {
                        assert!(shown.eq(&comparison));
                        tx.send(()).expect("owner approves");
                        true
                    },
                    |recipient| {
                        assert!(recipient.eq(member));
                        tx.send(()).expect("issue membership");
                        Ok(Zeroizing::new(PACKAGE.to_vec()))
                    },
                )
            })
        });
        rx.recv_timeout(TIMEOUT).expect("owner prompted");
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        joining.confirm().expect("recipient approves");
        rx.recv_timeout(TIMEOUT).expect("membership issued");
        let package = joining.wait_package(TIMEOUT).expect("package");
        assert!(package.as_slice().eq(PACKAGE));
        joining.send_cert(CERT.to_vec()).expect("certificate sent");
        let cert = waiter.join().expect("owner").expect("paired");
        assert!(cert.as_slice().eq(CERT));
    });
    comparison
}
