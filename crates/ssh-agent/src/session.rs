//! One agent connection: `session-bind` state, host rules, approval, signing.

use std::sync::Arc;

use signature::{Signer, Verifier};
use ssh_agent_lib::agent::Session;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::extension::SessionBind;
use ssh_agent_lib::proto::{Extension, Identity, PublicCredential, SignRequest};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, Signature};

use crate::approval::{Approval, ApprovalRequest, Approver, Remembered};
use crate::hosts::HostLookup;
use crate::keys::{KeyEntry, KeyError, Keys};
use crate::peer::Peer;

struct Shared<K, A, H> {
    keys: K,
    approver: A,
    hosts: H,
    remembered: Remembered,
}

/// Agent factory: one [`Session`] per accepted connection.
pub struct SshAgent<K, A, H> {
    shared: Arc<Shared<K, A, H>>,
}

impl<K, A, H> core::fmt::Debug for SshAgent<K, A, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SshAgent")
    }
}

impl<K, A, H> Clone for SshAgent<K, A, H> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<K: Keys, A: Approver, H: HostLookup> SshAgent<K, A, H> {
    #[must_use]
    pub fn new(keys: K, approver: A, hosts: H) -> Self {
        let remembered = Remembered::default();
        Self {
            shared: Arc::new(Shared {
                keys,
                approver,
                hosts,
                remembered,
            }),
        }
    }

    fn connection(&self, pid: Option<i32>) -> Connection<K, A, H> {
        tracing::debug!(peer_known = pid.is_some(), "SSH agent connection opened");
        Connection {
            shared: Arc::clone(&self.shared),
            peer: pid.map(Peer::lookup),
            destination: None,
            forwarded: false,
        }
    }
}

#[cfg(unix)]
impl<K: Keys, A: Approver, H: HostLookup> ssh_agent_lib::agent::Agent<tokio::net::UnixListener>
    for SshAgent<K, A, H>
{
    fn new_session(&mut self, socket: &tokio::net::UnixStream) -> impl Session {
        let pid = socket.peer_cred().ok().and_then(|c| c.pid());
        self.connection(pid)
    }
}

#[cfg(windows)]
impl<K: Keys, A: Approver, H: HostLookup>
    ssh_agent_lib::agent::Agent<ssh_agent_lib::agent::NamedPipeListener> for SshAgent<K, A, H>
{
    fn new_session(
        &mut self,
        _socket: &tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> impl Session {
        self.connection(None)
    }
}

struct Connection<K, A, H> {
    shared: Arc<Shared<K, A, H>>,
    peer: Option<Peer>,
    /// Host key of the last `session-bind`.
    destination: Option<KeyData>,
    /// Any bind on this connection was for forwarding.
    forwarded: bool,
}

impl<K, A, H> Drop for Connection<K, A, H> {
    fn drop(&mut self) {
        tracing::debug!("SSH agent connection closed");
    }
}

fn refuse(e: impl std::error::Error + Send + Sync + 'static) -> AgentError {
    AgentError::other(e)
}

/// Key allowed for the connection's destination?
enum HostRule {
    /// No `session-bind` yet, or the key has no host patterns.
    Any,
    Matched(String),
    Forbidden,
}

#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error("denied by user")]
    Denied,
    #[error("key not allowed for this destination")]
    WrongHost,
    #[error("session-bind signature invalid")]
    BadBind,
    #[error("rebinding a non-forwarding session")]
    Rebind,
    #[error(transparent)]
    Key(#[from] KeyError),
}

impl Refusal {
    fn cause(&self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::WrongHost => "wrong_host",
            Self::BadBind => "bad_bind",
            Self::Rebind => "rebind",
            Self::Key(key) => match key {
                KeyError::Locked => "key_locked",
                KeyError::NotFound => "key_not_found",
                KeyError::Unsupported(_) => "key_unsupported",
                KeyError::Malformed => "key_malformed",
                KeyError::Passphrase => "key_passphrase",
                KeyError::Rng => "key_rng",
            },
        }
    }

    fn logged(self, operation: &'static str) -> AgentError {
        // User decisions are already recorded at debug level by `approved`.
        if !matches!(self, Self::Denied) {
            tracing::warn!(operation, cause = self.cause(), "SSH agent request failed");
        }
        refuse(self)
    }
}

fn worker_failed(operation: &'static str) {
    tracing::warn!(operation, cause = "worker", "SSH agent request failed");
}

impl<K: Keys, A: Approver, H: HostLookup> Connection<K, A, H> {
    fn host_rule(&self, entry: &KeyEntry) -> HostRule {
        let Some(destination) = &self.destination else {
            return HostRule::Any;
        };
        if entry.hosts.is_empty() {
            return HostRule::Any;
        }
        entry
            .hosts
            .iter()
            .find(|p| self.shared.hosts.matches(destination, p))
            .map_or(HostRule::Forbidden, |p| HostRule::Matched(p.clone()))
    }

    /// `Keys::list` off the async runtime (it may block on the vault).
    async fn list(&self, operation: &'static str) -> Vec<KeyEntry> {
        let shared = Arc::clone(&self.shared);
        tokio::task::spawn_blocking(move || shared.keys.list())
            .await
            .unwrap_or_else(|_| {
                worker_failed(operation);
                Vec::new()
            })
    }

    fn bind(&mut self, bind: &SessionBind) -> Result<(), Refusal> {
        if self.destination.is_some() && !self.forwarded {
            return Err(Refusal::Rebind);
        }
        bind.host_key
            .verify(&bind.session_id, &bind.signature)
            .map_err(|_| Refusal::BadBind)?;
        self.destination = Some(bind.host_key.clone());
        self.forwarded |= bind.is_forwarding;
        Ok(())
    }

    async fn approved(
        &self,
        entry: &KeyEntry,
        host: Option<String>,
        version: u64,
    ) -> Result<(), Refusal> {
        if !self.forwarded
            && self
                .shared
                .remembered
                .allows(self.peer.as_ref(), entry.item, version)
        {
            tracing::debug!(outcome = "remembered", "SSH agent approval");
            return Ok(());
        }
        let request = ApprovalRequest {
            key_title: entry.title.clone(),
            fingerprint: entry.fingerprint(),
            host,
            destination: self
                .destination
                .as_ref()
                .map(|k| k.fingerprint(HashAlg::Sha256).to_string()),
            forwarded: self.forwarded,
            peer: self.peer.clone(),
        };
        let shared = Arc::clone(&self.shared);
        let answer = tokio::task::spawn_blocking(move || shared.approver.approve(&request))
            .await
            .unwrap_or_else(|_| {
                worker_failed("sign");
                Approval::Deny
            });
        let outcome = match answer {
            Approval::Deny => "denied",
            Approval::Once => "once",
            Approval::ForProcess(_) => "process",
        };
        tracing::debug!(outcome, "SSH agent approval");
        match answer {
            Approval::Deny => Err(Refusal::Denied),
            Approval::Once => Ok(()),
            Approval::ForProcess(ttl) => {
                if !self.forwarded {
                    self.shared
                        .remembered
                        .remember(self.peer.as_ref(), entry.item, version, ttl);
                }
                Ok(())
            }
        }
    }
}

#[ssh_agent_lib::async_trait]
impl<K: Keys, A: Approver, H: HostLookup> Session for Connection<K, A, H> {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        let identities: Vec<_> = self
            .list("identities")
            .await
            .into_iter()
            .filter(|e| !matches!(self.host_rule(e), HostRule::Forbidden))
            .map(|e| Identity {
                credential: PublicCredential::Key(e.public.key_data().clone()),
                comment: e.title,
            })
            .collect();
        tracing::debug!(count = identities.len(), "SSH agent identities listed");
        Ok(identities)
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        tracing::debug!(
            bound = self.destination.is_some(),
            forwarded = self.forwarded,
            "SSH agent signing requested"
        );
        let wanted = request.credential.key_data();
        let entry = self
            .list("sign")
            .await
            .into_iter()
            .find(|e| e.public.key_data() == wanted)
            .ok_or_else(|| Refusal::Key(KeyError::NotFound).logged("sign"))?;
        let host = match self.host_rule(&entry) {
            HostRule::Forbidden => return Err(Refusal::WrongHost.logged("sign")),
            HostRule::Matched(pattern) => Some(pattern),
            HostRule::Any => None,
        };
        let version = self
            .shared
            .approver
            .policy_version()
            .ok_or_else(|| Refusal::Denied.logged("sign"))?;
        self.approved(&entry, host, version)
            .await
            .map_err(|e| e.logged("sign"))?;
        if self.shared.approver.policy_version() != Some(version) {
            return Err(Refusal::Denied.logged("sign"));
        }
        let shared = Arc::clone(&self.shared);
        let item = entry.item;
        let private = tokio::task::spawn_blocking(move || shared.keys.private_key(item))
            .await
            .map_err(|e| {
                worker_failed("sign");
                AgentError::other(e)
            })?
            .map_err(|e| Refusal::Key(e).logged("sign"))?;
        if self.shared.approver.policy_version() != Some(version)
            || private.public_key().key_data() != wanted
        {
            return Err(Refusal::Denied.logged("sign"));
        }
        let signature = private.try_sign(&request.data).map_err(|e| {
            tracing::warn!(
                operation = "sign",
                cause = "signature",
                "SSH agent request failed"
            );
            AgentError::other(e)
        })?;
        tracing::debug!("SSH agent signature created");
        Ok(signature)
    }

    async fn lock(&mut self, _key: String) -> Result<(), AgentError> {
        tracing::debug!("SSH agent lock requested");
        self.shared.keys.lock();
        Ok(())
    }

    async fn extension(&mut self, extension: Extension) -> Result<Option<Extension>, AgentError> {
        match extension.parse_message::<SessionBind>() {
            Ok(Some(bind)) => {
                self.bind(&bind).map_err(|e| e.logged("bind"))?;
                tracing::debug!(forwarded = self.forwarded, "SSH agent session bound");
                Ok(None)
            }
            Ok(None) => {
                tracing::debug!("SSH agent extension unsupported");
                Err(AgentError::ExtensionFailure)
            }
            Err(e) => {
                tracing::warn!(
                    operation = "bind",
                    cause = "malformed_extension",
                    "SSH agent request failed"
                );
                Err(AgentError::other(e))
            }
        }
    }
}
