//! A Direct membership invitation admits one account through PAKE before requesting owner approval.

use rs_pass_sync_proto::membership::MemberKey;

use super::{
    Arc, Duration, Instant, Node, NodeConfig, Offer, OfferMode, POLL, PairInput, PairReply,
    PeerAddr, State, VaultId, Zeroizing, connect,
};
use crate::typed_code::{self, TypedCode};
use crate::{Error, Result};

const LINK_PREFIX: &str = "rs-pass://invite/";
const MAX_MEMBER_KEY: usize = 2048;
pub(super) const HELLO: u8 = 4;

#[derive(Default)]
pub(super) struct Acceptance {
    recipient: Option<MemberKey>,
    waiting: bool,
}

pub(super) fn link(peer: &PeerAddr) -> Result<String> {
    Ok(format!("{LINK_PREFIX}{}", typed_code::contact(peer)?))
}

fn contact(text: &str) -> Result<&str> {
    let text = text.trim();
    text.split_at_checked(LINK_PREFIX.len())
        .filter(|(prefix, _)| prefix.eq_ignore_ascii_case(LINK_PREFIX))
        .map(|(_, body)| body)
        .ok_or(Error::Pairing("invalid invitation link"))
}

/// Validates a public invitation link without dialing the offering device.
///
/// # Errors
/// Malformed input.
pub fn validate_invitation(text: &str) -> Result<()> {
    typed_code::parse_contact(contact(text)?).map(drop)
}

/// Authenticate the one-time code and send the unlocked account's public member key.
/// The caller must also compare and confirm the displayed confirmation code.
///
/// # Errors
/// Invalid links or codes, refused or expired invitations, and connection errors.
pub fn join_invitation(
    link: &str,
    code: &str,
    member: &MemberKey,
    config: &NodeConfig,
) -> Result<super::Joining> {
    crate::pairing_log::run("join_invitation", || {
        let contact = contact(link)?;
        let code = TypedCode::parse_invitation(code, contact)?;
        let joining = connect(PairInput::Typed(code, true), config)?;
        match joining.call(HELLO, Some(member.to_text().into_bytes()), None)? {
            PairReply::Pending => Ok(joining),
            _ => Err(Error::Pairing("invitation refused")),
        }
    })
}

impl State {
    pub(super) fn record_invitation_hello(
        &mut self,
        remote: &[u8; 32],
        code: String,
        key: Option<Vec<u8>>,
    ) -> PairReply {
        let Some(invitation) = self.invitation.as_mut().filter(|i| i.recipient.is_none()) else {
            return PairReply::Refused;
        };
        let Some(key) = key.filter(|k| k.len() <= MAX_MEMBER_KEY) else {
            return PairReply::Refused;
        };
        let Some(member) = std::str::from_utf8(&key)
            .ok()
            .and_then(|s| MemberKey::parse(s).ok())
        else {
            return PairReply::Refused;
        };
        if self.joiner != Some(*remote) || self.typed.is_some() {
            return PairReply::Refused;
        }
        invitation.recipient = Some(member);
        self.code = Some(code);
        PairReply::Pending
    }
}

impl Node {
    /// Open a single-use invitation. Its QR and link contain only public contact information.
    ///
    /// # Errors
    /// As the ordinary typed offer, on crypto or contact encoding failure.
    pub fn offer_invitation(&self, vault: VaultId, ttl: Duration) -> Result<Offer> {
        crate::pairing_log::run("offer_invitation", || {
            self.open_offer(
                vault,
                Zeroizing::new(Vec::new()),
                ttl,
                OfferMode::Invitation,
            )
        })
    }

    /// Compare codes before authorizing the recipient. Once both users confirm, invoke
    /// the callback once to create the membership and its package, then receive the new certificate.
    ///
    /// # Errors
    /// Expiry, refusal, replacement, or the issuing callback failed.
    pub fn wait_invitation<E: From<Error>>(
        &self,
        approve: impl FnOnce(&str) -> bool,
        issue: impl FnOnce(MemberKey) -> std::result::Result<Zeroizing<Vec<u8>>, E>,
    ) -> std::result::Result<Vec<u8>, E> {
        let generation = {
            let mut pending = self
                .pending
                .state
                .lock()
                .map_err(|_| Error::Pairing("lock"))?;
            let (generation, invitation) = pending
                .as_mut()
                .and_then(|s| s.invitation.as_mut().map(|i| (&s.generation, i)))
                .filter(|(_, i)| !i.waiting)
                .ok_or(Error::Pairing("invitation unavailable"))?;
            invitation.waiting = true;
            Arc::clone(generation)
        };
        let result = self.complete_invitation(&generation, approve, issue);
        if let Ok(mut pending) = self.pending.state.lock()
            && pending
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(&s.generation, &generation))
        {
            *pending = None;
        }
        result
    }

    fn complete_invitation<E: From<Error>>(
        &self,
        generation: &Arc<()>,
        approve: impl FnOnce(&str) -> bool,
        issue: impl FnOnce(MemberKey) -> std::result::Result<Zeroizing<Vec<u8>>, E>,
    ) -> std::result::Result<Vec<u8>, E> {
        let (code, member) = self.invitation_step::<_, E>(generation, |state| {
            Ok(state
                .code
                .clone()
                .zip(state.invitation.as_ref().and_then(|i| i.recipient.clone())))
        })?;
        let yes = approve(&code);
        crate::pairing_log::approval(yes);
        if !yes {
            return Err(Error::Pairing("invitation denied").into());
        }
        let mut issue = Some((issue, member));
        self.invitation_step(generation, |state| {
            if state.confirmed
                && let Some((issue, member)) = issue.take()
            {
                state.package = issue(member)?;
                state.approved = Some(true);
            }
            Ok(state.cert.take())
        })
    }

    fn invitation_step<T, E: From<Error>>(
        &self,
        generation: &Arc<()>,
        mut step: impl FnMut(&mut State) -> std::result::Result<Option<T>, E>,
    ) -> std::result::Result<T, E> {
        loop {
            {
                let mut pending = self
                    .pending
                    .state
                    .lock()
                    .map_err(|_| Error::Pairing("lock"))?;
                let state = pending
                    .as_mut()
                    .filter(|s| {
                        Arc::ptr_eq(&s.generation, generation) && Instant::now() < s.expires
                    })
                    .ok_or(Error::Pairing("invitation expired or replaced"))?;
                if let Some(value) = step(state)? {
                    return Ok(value);
                }
            }
            std::thread::sleep(POLL);
        }
    }
}
