use super::*;

fn handler_with_offer() -> Result<(PairHandler, PairingSecret)> {
    let secret = PairingSecret::generate()?;
    let copy = PairingSecret::from_bytes(&secret.to_bytes());
    let pending = Arc::new(Pending::default());
    if let Ok(mut state) = pending.state.lock() {
        *state = Some(State {
            generation: Arc::new(()),
            typed: None,
            invitation: None,
            vault: VaultId::new_random(),
            secret: copy,
            package: Zeroizing::new(b"package".to_vec()),
            expires: Instant::now() + Duration::from_secs(60),
            joiner: None,
            code: None,
            approved: None,
            confirmed: false,
            cert: None,
        });
    }
    Ok((PairHandler::new(pending, [1; 32], Arc::default()), secret))
}

#[test]
fn aborted_attempts_exhaust_one_offer_and_verifiers_do_not_survive_replacement() -> Result<()> {
    let (handler, _) = handler_with_offer()?;
    let pending = &handler.pending;
    let register = || -> Result<()> {
        let (registration, _) = PakeRegistration::generate(handler.me)?;
        let mut locked = pending.state.lock().map_err(|_| Error::Pairing("lock"))?;
        locked.as_mut().ok_or(Error::Pairing("no offer"))?.typed = Some(TypedOffer {
            registration: Arc::new(registration),
            remaining: TYPED_ATTEMPTS,
        });
        Ok(())
    };
    register()?;
    let first = pending.charge_typed_attempt(false)?;
    for _ in 1..TYPED_ATTEMPTS {
        drop(pending.charge_typed_attempt(false)?);
    }
    assert!(pending.charge_typed_attempt(false).is_err());
    register()?;
    assert!(
        pending
            .accept_typed(&first, [2; 32], PairingSecret::generate()?)
            .is_err()
    );
    let live = pending.charge_typed_attempt(false)?;
    let mut guard = pending.state.lock().map_err(|_| Error::Pairing("lock"))?;
    guard.as_mut().ok_or(Error::Pairing("no offer"))?.expires = Instant::now();
    drop(guard);
    assert!(
        pending
            .accept_typed(&live, [2; 32], PairingSecret::generate()?)
            .is_err()
    );
    assert!(pending.charge_typed_attempt(false).is_err());
    Ok(())
}

fn ask(
    handler: &PairHandler,
    secret: &PairingSecret,
    remote: [u8; 32],
    op: u8,
) -> Result<PairReply> {
    let keys = Pairing::derive(secret, &[1; 32], &remote)?;
    let request = PairRequest {
        op,
        proof: keys.proof(),
        cert: None,
        addr: None,
    };
    Ok(handler.answer(&remote, &encode(&request)?))
}

#[test]
fn a_reserved_endpoint_must_say_hello_and_get_both_approvals() -> Result<()> {
    let (handler, secret) = handler_with_offer()?;
    let state = |change: fn(&mut State)| -> Result<()> {
        let mut locked = handler
            .pending
            .state
            .lock()
            .map_err(|_| Error::Pairing("lock"))?;
        change(locked.as_mut().ok_or(Error::Pairing("no offer"))?);
        Ok(())
    };
    assert!(matches!(
        ask(&handler, &secret, [2; 32], 1)?,
        PairReply::Refused
    ));
    // Typed admission has authenticated this endpoint, but it has not sent hello yet.
    state(|s| s.joiner = Some([2; 32]))?;
    assert!(matches!(
        ask(&handler, &secret, [2; 32], 3)?,
        PairReply::Refused
    ));
    assert!(matches!(
        ask(&handler, &secret, [2; 32], 0)?,
        PairReply::Pending
    ));
    assert!(matches!(
        ask(&handler, &secret, [3; 32], 3)?,
        PairReply::Refused
    ));
    state(|s| s.approved = Some(true))?;
    assert!(matches!(
        ask(&handler, &secret, [2; 32], 1)?,
        PairReply::Pending
    ));
    state(|s| s.approved = None)?;
    assert!(matches!(
        ask(&handler, &secret, [2; 32], 3)?,
        PairReply::Pending
    ));
    assert!(matches!(
        ask(&handler, &secret, [2; 32], 1)?,
        PairReply::Pending
    ));
    state(|s| s.approved = Some(true))?;
    assert!(matches!(
        ask(&handler, &secret, [2; 32], 1)?,
        PairReply::Package(_)
    ));
    Ok(())
}

#[test]
fn both_offer_formats_dial_an_explicit_relay_with_default_join_settings() -> Result<()> {
    let id = *iroh::SecretKey::from_bytes(&[3; 32]).public().as_bytes();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        for typed in [false, true] {
            // A loopback listener observes the dial without running a relay service.
            let relay = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback relay");
            let addr = PeerAddr {
                id,
                addrs: Vec::new(),
                relay: Some(format!(
                    "http://{}",
                    relay.local_addr().expect("relay address")
                )),
            };
            let input = if typed {
                let code = crate::typed_code::display(&id, "12345678");
                let contact = crate::typed_code::contact(&addr)?;
                let entry = Zeroizing::new(format!("{}@{contact}", code.as_str()));
                PairInput::Typed(crate::typed_code::TypedCode::parse(&entry)?, false)
            } else {
                PairInput::Qr(OfferWire {
                    vault: VaultId::new_random(),
                    offerer: addr,
                    secret: *PairingSecret::generate()?.to_bytes(),
                })
            };
            let endpoint = input.bind(&NodeConfig::default()).await?;
            let (stream, _) = tokio::time::timeout(Duration::from_secs(2), relay.accept())
                .await
                .expect("dial the supplied relay")
                .expect("accept loopback connection");
            drop(stream);
            endpoint.close().await;
        }
        Ok(())
    })
}

#[test]
fn an_open_dialog_cannot_decide_or_clear_a_replacement_offer() -> Result<()> {
    for decision in [true, false] {
        let (handler, secret) = handler_with_offer()?;
        let (replacement, _) = handler_with_offer()?;
        let mut replacement = replacement.pending.lock()?.take().expect("replacement");
        replacement.approved = None;
        handler.pending.lock()?.as_mut().expect("offer").approved = None;
        assert!(matches!(
            ask(&handler, &secret, [2; 32], 0)?,
            PairReply::Pending
        ));
        let result = handler.pending.wait(|_| {
            *handler.pending.state.lock().expect("state") = Some(replacement);
            decision
        });
        assert!(matches!(result, Err(Error::Pairing("offer replaced"))));
        assert!(
            handler
                .pending
                .lock()?
                .as_ref()
                .expect("new offer")
                .approved
                .is_none()
        );
    }
    Ok(())
}
