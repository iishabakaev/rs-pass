//! An unseen iOS verification-code link may wait for unlock of this profile only.

#[cfg(any(target_os = "ios", test))]
use std::sync::atomic::Ordering;
use std::sync::{MutexGuard, PoisonError};

use rs_pass_model::Totp;

use super::Session;
#[cfg(any(target_os = "ios", test))]
use crate::error::{CommandResult, ErrorCode};
use crate::item_view::now;

const TTL_MS: i64 = 10 * 60 * 1000;

pub(crate) struct PendingCode {
    pub id: String,
    pub totp: Totp,
    received_ms: i64,
    pub shown: bool,
}

impl PendingCode {
    #[cfg(test)]
    pub(crate) fn new(totp: Totp) -> Self {
        Self {
            id: rs_pass_model::ItemId::new_random().to_string(),
            totp,
            received_ms: now().0,
            shown: false,
        }
    }

    /// The UI uses only the unspent part of the original ten minutes.
    pub(crate) fn remaining_ms(&self) -> u32 {
        self.remaining_at(now().0)
    }

    fn remaining_at(&self, now_ms: i64) -> u32 {
        let age = now_ms.saturating_sub(self.received_ms);
        if self.id.is_empty() || !(0..TTL_MS).contains(&age) {
            return 0;
        }
        u32::try_from(TTL_MS - age).unwrap_or_default()
    }
}

impl Session {
    /// Hold this guard before acquiring the account when confirming a setup.
    pub(crate) fn pending_code(&self) -> MutexGuard<'_, Option<PendingCode>> {
        let mut code = self.code.lock().unwrap_or_else(PoisonError::into_inner);
        code.take_if(|c| c.remaining_ms() == 0);
        code
    }

    /// A valid warm link supersedes the cold launch even if the user then dismisses it.
    #[cfg(any(target_os = "ios", test))]
    pub(crate) fn hold_setup(&self, uri: &str, launch: Option<(String, i64)>) -> CommandResult<()> {
        let epoch = self.setup_epoch.load(Ordering::SeqCst);
        if launch.is_some() && epoch != 0 {
            return Err(ErrorCode::NotFound.into());
        }
        let (id, received_ms) =
            launch.unwrap_or_else(|| (rs_pass_model::ItemId::new_random().to_string(), now().0));
        let uri =
            rs_pass_otp::normalize(&rs_pass_model::SecretText::from(uri.to_owned()), None, None)?;
        let totp = rs_pass_otp::parse_uri(uri)?;
        let next = PendingCode {
            id,
            received_ms,
            totp,
            shown: false,
        };
        self.install_code(next, epoch, now().0)
    }

    #[cfg(any(target_os = "ios", test))]
    fn install_code(&self, next: PendingCode, epoch: u64, now_ms: i64) -> CommandResult<()> {
        let mut code = self.code.lock().unwrap_or_else(PoisonError::into_inner);
        let remaining = next.remaining_at(now_ms);
        if remaining == 0 || self.setup_epoch.load(Ordering::SeqCst) != epoch {
            return Err(ErrorCode::NotFound.into());
        }
        self.setup_epoch.fetch_add(1, Ordering::SeqCst);
        #[cfg(target_os = "ios")]
        {
            let weak = std::sync::Arc::downgrade(&self.code);
            let id = next.id.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(u64::from(remaining))).await;
                if let Some(queue) = weak.upgrade() {
                    let mut current = queue.lock().unwrap_or_else(PoisonError::into_inner);
                    expire(&mut current, &id);
                }
            });
        }
        *code = Some(next);
        Ok(())
    }
}

#[cfg(any(target_os = "ios", test))]
fn expire(code: &mut Option<PendingCode>, id: &str) {
    code.take_if(|c| c.id == id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::tests::session;

    const URI: &str = "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP";

    fn cold() -> PendingCode {
        let totp = rs_pass_otp::parse_uri(rs_pass_model::SecretText::from(URI.to_owned()))
            .expect("fixture");
        PendingCode {
            id: "cold".into(),
            totp,
            received_ms: 10_000,
            shown: false,
        }
    }

    #[test]
    fn ten_minutes_run_from_capture_even_while_locked_and_old_expiry_cannot_clear_a_new_link()
    -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        assert!(s.install_code(cold(), 0, 10_000 + 11 * 60_000).is_err());
        assert!(s.install_code(cold(), 0, 10_000 + TTL_MS).is_err());
        assert!(s.install_code(cold(), 0, 9_999).is_err());
        assert!(s.pending_code().is_none());
        s.install_code(cold(), 0, 10_000 + 9 * 60_000)?;
        {
            let code = s.code.lock().expect("code");
            let current = code.as_ref().expect("unspent");
            assert_eq!(current.remaining_at(10_000 + 9 * 60_000), 60_000);
            assert_eq!(current.remaining_at(10_000 + TTL_MS), 0);
        }
        s.hold_setup(URI, None)?;
        let latest = s.pending_code().as_ref().expect("new").id.clone();
        expire(&mut s.pending_code(), "cold");
        assert_eq!(s.pending_code().as_ref().expect("still new").id, latest);
        expire(&mut s.pending_code(), &latest);
        assert!(s.hold_setup(URI, Some(("late".into(), now().0))).is_err());
        assert!(s.pending_code().is_none());
        Ok(())
    }
}
