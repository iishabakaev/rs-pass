//! Health report (`docs/product/health.md`). Only index-tier summaries and counts cross IPC.

use std::collections::BTreeMap;

use rs_pass_diagnostics::Step;
use rs_pass_health::{HibpClient, Options};
use rs_pass_model::{Finding, Item, ItemId, ItemKind};
use rs_pass_vault::Scope;
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::AppHandle;

use super::blocking;
use crate::error::{CommandError, CommandResult, ErrorCode, command};
use crate::item_view::{self, ItemSummary, now, parse_id};
use crate::state::{Account, Session};

#[derive(Debug, Serialize, Type)]
pub struct WeakFinding {
    pub item: ItemSummary,
    /// zxcvbn score, 0..=4.
    pub score: u8,
}

#[derive(Debug, Serialize, Type)]
pub struct OldFinding {
    pub item: ItemSummary,
    pub age_days: u32,
}

#[derive(Debug, Serialize, Type)]
pub struct HealthReport {
    pub weak: Vec<WeakFinding>,
    /// Groups of two or more logins sharing one password.
    pub reused: Vec<Vec<ItemSummary>>,
    pub old: Vec<OldFinding>,
    pub missing_2fa: Vec<ItemSummary>,
    pub passkey_upgrades: Vec<ItemSummary>,
    /// Logins with a plain `http://` URL.
    pub insecure_urls: Vec<ItemSummary>,
    pub expired_cards: Vec<ItemSummary>,
    /// Cards expiring within 60 days.
    pub expiring_cards: Vec<ItemSummary>,
    /// Findings the user dismissed that still hold ("Restore dismissed").
    pub dismissed: Vec<DismissedFinding>,
}

/// `rs_pass_model::Finding` across IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum HealthFinding {
    Weak,
    Reused,
    Old,
    MissingTwoFactor,
    Breached,
    InsecureUrl,
    CardExpiring,
    CardExpired,
    PasskeyUpgrade,
}

impl HealthFinding {
    fn stored_finding(self) -> Option<Finding> {
        Some(match self {
            Self::Weak => Finding::Weak,
            Self::Reused => Finding::Reused,
            Self::Old => Finding::Old,
            Self::MissingTwoFactor => Finding::MissingTwoFactor,
            Self::Breached => Finding::Breached,
            Self::InsecureUrl => Finding::InsecureUrl,
            Self::CardExpiring => Finding::CardExpiring,
            Self::CardExpired => Finding::CardExpired,
            Self::PasskeyUpgrade => return None,
        })
    }
}

impl From<Finding> for HealthFinding {
    fn from(f: Finding) -> Self {
        match f {
            Finding::Weak => Self::Weak,
            Finding::Reused => Self::Reused,
            Finding::Old => Self::Old,
            Finding::MissingTwoFactor => Self::MissingTwoFactor,
            Finding::Breached => Self::Breached,
            Finding::InsecureUrl => Self::InsecureUrl,
            Finding::CardExpiring => Self::CardExpiring,
            Finding::CardExpired => Self::CardExpired,
        }
    }
}

#[derive(Debug, Serialize, Type)]
pub struct DismissedFinding {
    pub item: ItemSummary,
    pub finding: HealthFinding,
}

#[derive(Debug, Serialize, Type)]
pub struct BreachFinding {
    pub item: ItemSummary,
    /// Times the password appears in known breaches.
    pub count: u32,
}

#[tauri::command]
#[specta::specta]
pub async fn health_report(app: AppHandle) -> CommandResult<HealthReport> {
    command(Step::Health, async { blocking(app, report).await }).await
}

/// Online HIBP check; needs the device opt-in. Fails as a whole, never a partial result.
#[tauri::command]
#[specta::specta]
pub async fn health_breach_check(app: AppHandle) -> CommandResult<Vec<BreachFinding>> {
    command(Step::Health, async {
        blocking(app, |s| {
            if !s.prefs.get().breach_check_enabled {
                return Err(ErrorCode::BreachCheckDisabled.into());
            }
            let client = HibpClient::new().map_err(health_error)?;
            breaches(s, &client)
        })
        .await
    })
    .await
}

/// Hide `finding` on login or card `item` (stored in the item, synced). Password findings come
/// back when the password changes.
#[tauri::command]
#[specta::specta]
pub async fn health_dismiss(
    app: AppHandle,
    item: String,
    finding: HealthFinding,
) -> CommandResult<()> {
    command(Step::Health, async {
        blocking(app, move |s| dismiss(s, &item, finding, true)).await
    })
    .await
}

/// Show a dismissed finding again.
#[tauri::command]
#[specta::specta]
pub async fn health_restore(
    app: AppHandle,
    item: String,
    finding: HealthFinding,
) -> CommandResult<()> {
    command(Step::Health, async {
        blocking(app, move |s| dismiss(s, &item, finding, false)).await
    })
    .await
}

pub(crate) fn dismiss(
    s: &Session,
    item: &str,
    finding: HealthFinding,
    on: bool,
) -> CommandResult<()> {
    let id = parse_id(item)?;
    s.with_item_vault(id, |v| {
        match finding.stored_finding() {
            Some(f) if on => v.dismiss_finding(id, f)?,
            Some(f) => v.restore_finding(id, f)?,
            None => v.hide_passkey_upgrade(id, on)?,
        }
        Ok(())
    })
}

/// All vaults of the account together: a password reused across vaults counts as reused.
pub(crate) fn report(s: &Session) -> CommandResult<HealthReport> {
    s.with_account(|a| {
        let items = decrypted(a)?;
        let found = rs_pass_health::analyze(&items, &Options::new(now())).map_err(health_error)?;
        let names = Summaries::new(a)?;
        let mut dismissed = dismissed(&items, &names);
        dismissed.extend(
            names
                .all(&found.dismissed_passkey_upgrades)
                .into_iter()
                .map(|item| DismissedFinding {
                    item,
                    finding: HealthFinding::PasskeyUpgrade,
                }),
        );
        Ok(HealthReport {
            weak: found
                .weak
                .iter()
                .filter_map(|w| {
                    Some(WeakFinding {
                        item: names.get(w.item)?,
                        score: w.score,
                    })
                })
                .collect(),
            reused: found
                .reused
                .iter()
                .map(|group| group.iter().filter_map(|id| names.get(*id)).collect())
                .collect(),
            old: found
                .old
                .iter()
                .filter_map(|o| {
                    Some(OldFinding {
                        item: names.get(o.item)?,
                        age_days: o.age_days,
                    })
                })
                .collect(),
            missing_2fa: names.all(&found.missing_2fa),
            passkey_upgrades: names.all(&found.passkey_upgrades),
            insecure_urls: names.all(&found.insecure_urls),
            expired_cards: names.all(&found.expired_cards),
            expiring_cards: names.all(&found.expiring_cards),
            dismissed,
        })
    })
}

pub(crate) fn breaches(
    s: &Session,
    source: &impl rs_pass_health::RangeSource,
) -> CommandResult<Vec<BreachFinding>> {
    s.with_account(|a| {
        let items = decrypted(a)?;
        let found = rs_pass_health::check_breaches(&items, source).map_err(health_error)?;
        let names = Summaries::new(a)?;
        Ok(found
            .iter()
            .filter_map(|b| {
                Some(BreachFinding {
                    item: names.get(b.item)?,
                    count: u32::try_from(b.count).unwrap_or(u32::MAX),
                })
            })
            .collect())
    })
}

/// Dismissals that still hide something (a password finding ends with a password change).
fn dismissed(items: &[Item], names: &Summaries) -> Vec<DismissedFinding> {
    let mut out = Vec::new();
    for item in items.iter().filter(|i| i.deleted_at.is_none()) {
        let list = match &item.kind {
            ItemKind::Login(l) => &l.dismissed,
            ItemKind::Card(c) => &c.dismissed,
            _ => continue,
        };
        for d in list {
            if rs_pass_health::is_dismissed(item, d.finding)
                && let Some(summary) = names.get(item.id)
            {
                out.push(DismissedFinding {
                    item: summary,
                    finding: d.finding.into(),
                });
            }
        }
    }
    out
}

fn decrypted(a: &Account) -> CommandResult<Vec<Item>> {
    let mut items = Vec::new();
    for v in a.vaults() {
        items.extend(v.items(Scope::Active)?);
    }
    Ok(items)
}

/// Index-tier summaries by id, to name findings without decrypted data.
struct Summaries(BTreeMap<ItemId, ItemSummary>);

impl Summaries {
    fn new(a: &Account) -> CommandResult<Self> {
        let mut out = BTreeMap::new();
        for v in a.vaults() {
            let vault_id = v.id().to_string();
            for t in v.list(Scope::Active)? {
                out.insert(t.id, item_view::summary(&t, &vault_id));
            }
        }
        Ok(Self(out))
    }

    fn get(&self, id: ItemId) -> Option<ItemSummary> {
        self.0.get(&id).cloned()
    }

    fn all(&self, ids: &[ItemId]) -> Vec<ItemSummary> {
        ids.iter().filter_map(|id| self.get(*id)).collect()
    }
}

fn health_error(error: rs_pass_health::Error) -> CommandError {
    match error {
        rs_pass_health::Error::Unavailable(_) | rs_pass_health::Error::Response => {
            ErrorCode::BreachServiceUnavailable.into()
        }
        other => crate::error::internal(&other),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use secrecy::SecretString;

    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, vault};
    use crate::error::{CommandResult, ErrorCode};
    use crate::item_view::{FieldValue, ItemInput};

    /// HIBP stand-in: knows SHA-1 of "password" (`5BAA6` + suffix), or always fails.
    struct FakeHibp {
        up: bool,
    }

    impl rs_pass_health::RangeSource for FakeHibp {
        fn range(&self, prefix: &str) -> rs_pass_health::Result<String> {
            if !self.up {
                return Err(rs_pass_health::Error::Unavailable("offline".into()));
            }
            Ok(if prefix == "5BAA6" {
                "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n".to_owned()
            } else {
                String::new()
            })
        }
    }

    #[test]
    fn passkey_suggestion_can_be_hidden_and_restored_after_reopening_the_vault() -> CommandResult<()>
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let password = SecretString::from(PASSWORD);
        let session_one = session(&dir);
        vault::create(&session_one, &password)?;
        let id = items::create(&session_one, &login(Some("fixture-passphrase")))?;
        let suggested = |r: &super::HealthReport| r.passkey_upgrades.iter().any(|i| i.id == id);
        assert!(suggested(&super::report(&session_one)?));
        super::dismiss(
            &session_one,
            &id,
            super::HealthFinding::PasskeyUpgrade,
            true,
        )?;
        drop(session_one);
        let reopened = session(&dir);
        vault::unlock(&reopened, &password, None)?;
        let report = super::report(&reopened)?;
        assert!(!suggested(&report));
        assert!(
            report
                .dismissed
                .iter()
                .any(|d| d.item.id == id && d.finding == super::HealthFinding::PasskeyUpgrade)
        );
        super::dismiss(&reopened, &id, super::HealthFinding::PasskeyUpgrade, false)?;
        assert!(suggested(&super::report(&reopened)?));
        Ok(())
    }

    #[test]
    fn health_names_weak_reused_and_breached_logins_only_by_summary() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let first = items::create(&s, &login(Some("password")))?;
        items::create(
            &s,
            &ItemInput {
                title: "Mirror".to_owned(),
                ..login(Some("password"))
            },
        )?;

        let report = super::report(&s)?;
        assert_eq!(report.weak.len(), 2);
        assert_eq!(report.reused.len(), 1);
        assert_eq!(report.reused[0].len(), 2);
        assert!(
            !serde_json::to_string(&report)
                .expect("json")
                .contains("\"password\"")
        );

        let breached = super::breaches(&s, &FakeHibp { up: true })?;
        assert!(breached.iter().any(|b| b.item.id == first && b.count == 42));
        let offline = super::breaches(&s, &FakeHibp { up: false }).unwrap_err();
        assert_eq!(offline.code, ErrorCode::BreachServiceUnavailable);

        // Dismissed: gone from its list, listed as dismissed; restore brings it back.
        let http = items::create(
            &s,
            &ItemInput {
                title: "Router".to_owned(),
                fields: BTreeMap::from([(
                    "urls".to_owned(),
                    FieldValue::List(vec!["http://192.168.1.1".to_owned()]),
                )]),
                ..login(Some("a long unique passphrase 2026"))
            },
        )?;
        let insecure = |r: &super::HealthReport| r.insecure_urls.iter().any(|i| i.id == http);
        assert!(insecure(&super::report(&s)?));
        super::dismiss(&s, &http, super::HealthFinding::InsecureUrl, true)?;
        let report = super::report(&s)?;
        assert!(!insecure(&report));
        assert!(
            report
                .dismissed
                .iter()
                .any(|d| d.item.id == http && d.finding == super::HealthFinding::InsecureUrl)
        );
        super::dismiss(&s, &http, super::HealthFinding::InsecureUrl, false)?;
        assert!(insecure(&super::report(&s)?));
        Ok(())
    }
}
