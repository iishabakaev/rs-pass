use rs_pass_diagnostics::Step;
use rs_pass_generator::{PassphraseRules, PasswordRules};
use rs_pass_model::ItemId;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use specta::Type;
use zeroize::Zeroizing;

use tauri::AppHandle;

use crate::error::{CommandResult, command};
use crate::item_view::parse_id;
use crate::state::Session;

pub mod widget;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[expect(clippy::struct_excessive_bools, reason = "independent user toggles")]
pub struct PasswordOptions {
    pub length: u32,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct PassphraseOptions {
    pub words: u32,
    pub separator: String,
    pub capitalize: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum GeneratorMode {
    #[default]
    Password,
    Passphrase,
}

/// Last generator choices in the app; the browser extension's `generate` uses them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct GeneratorDefaults {
    pub mode: GeneratorMode,
    pub password: PasswordOptions,
    pub passphrase: PassphraseOptions,
}

/// Same as the app's generator before the user changes anything.
impl Default for GeneratorDefaults {
    fn default() -> Self {
        Self {
            mode: GeneratorMode::Password,
            password: PasswordOptions {
                length: 20,
                lowercase: true,
                uppercase: true,
                digits: true,
                symbols: true,
                avoid_ambiguous: false,
            },
            passphrase: PassphraseOptions {
                words: 5,
                separator: "-".into(),
                capitalize: false,
            },
        }
    }
}

impl From<&PasswordOptions> for PasswordRules {
    fn from(o: &PasswordOptions) -> Self {
        Self {
            length: o.length as usize,
            lowercase: o.lowercase,
            uppercase: o.uppercase,
            digits: o.digits,
            symbols: o.symbols,
            avoid_ambiguous: o.avoid_ambiguous,
        }
    }
}

impl From<&PassphraseOptions> for PassphraseRules {
    fn from(o: &PassphraseOptions) -> Self {
        Self {
            words: o.words as usize,
            separator: o.separator.clone(),
            capitalize: o.capitalize,
        }
    }
}

/// A value by the stored defaults (`mode` picks password or passphrase).
pub fn generate_default(defaults: &GeneratorDefaults) -> CommandResult<SecretString> {
    Ok(match defaults.mode {
        GeneratorMode::Password => rs_pass_generator::password(&(&defaults.password).into())?,
        GeneratorMode::Passphrase => rs_pass_generator::passphrase(&(&defaults.passphrase).into())?,
    })
}

#[derive(Debug, Serialize, Type)]
pub struct Strength {
    /// zxcvbn score, 0..=4.
    pub score: u8,
    /// log2 of estimated guesses.
    pub entropy_bits: u32,
    /// zxcvbn stops counting at 2^64 guesses: `entropy_bits` is a lower bound.
    pub capped: bool,
}

/// Generated value with the exact entropy of its rules (zxcvbn caps at 64 bits).
#[derive(Serialize, Type)]
pub struct Generated {
    pub value: String,
    pub entropy_bits: u32,
}

impl std::fmt::Debug for Generated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Generated")
            .field("entropy_bits", &self.entropy_bits)
            .finish_non_exhaustive()
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "bits are non-negative and far below u32::MAX"
)]
fn whole_bits(bits: f64) -> u32 {
    bits.round().max(0.0) as u32
}

#[tauri::command]
#[specta::specta]
pub async fn generator_password(options: PasswordOptions) -> CommandResult<Generated> {
    command(Step::Generate, async {
        let rules = PasswordRules::from(&options);
        Ok(Generated {
            value: rs_pass_generator::password(&rules)?
                .expose_secret()
                .to_owned(),
            entropy_bits: whole_bits(rules.entropy_bits()),
        })
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn generator_passphrase(options: PassphraseOptions) -> CommandResult<Generated> {
    command(Step::Generate, async {
        let rules = PassphraseRules::from(&options);
        Ok(Generated {
            value: rs_pass_generator::passphrase(&rules)?
                .expose_secret()
                .to_owned(),
            entropy_bits: whole_bits(rules.entropy_bits()),
        })
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn generator_strength(password: String) -> Strength {
    let estimate = rs_pass_generator::strength(&SecretString::from(password), &[]);
    Strength {
        score: estimate.score,
        entropy_bits: whole_bits(estimate.guesses_log10 * std::f64::consts::LOG2_10),
        capped: estimate.capped,
    }
}

/// Stores the app's generator choices (device-local `desktop.json`), checked by generating once.
#[tauri::command]
#[specta::specta]
pub async fn generator_set_defaults(
    app: AppHandle,
    defaults: GeneratorDefaults,
) -> CommandResult<()> {
    command(Step::Generate, async {
        super::blocking(app, move |s| set_defaults(s, defaults)).await
    })
    .await
}

fn set_defaults(s: &Session, defaults: GeneratorDefaults) -> CommandResult<()> {
    generate_default(&defaults)?;
    s.prefs.update(|p| p.generator = defaults)
}

/// Metadata only. Copy and reveal select by id through the secret-access limits (TM-003).
#[derive(Debug, Serialize, Type)]
pub struct GeneratedUsed {
    /// Opaque device-local selection, independent of the value and timestamp.
    pub id: String,
    /// Display position (0 = newest).
    pub index: u32,
    /// Unix ms.
    pub at: f64,
    /// Characters.
    pub length: u32,
    /// zxcvbn score, 0..=4.
    pub score: u8,
}

/// Generated values used on this device, newest first (personal vault, device-local).
#[tauri::command]
#[specta::specta]
pub async fn generator_history(app: AppHandle) -> CommandResult<Vec<GeneratedUsed>> {
    command(Step::Generate, async {
        super::blocking(app, history).await
    })
    .await
}

pub(crate) fn history(s: &Session) -> CommandResult<Vec<GeneratedUsed>> {
    s.with_vault(|v| {
        Ok(v.generator_history_with_ids()?
            .iter()
            .enumerate()
            .map(|(i, (id, e))| {
                let value = e.value.expose();
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "Unix ms stay below 2^53 for millennia"
                )]
                GeneratedUsed {
                    id: id.to_string(),
                    index: u32::try_from(i).unwrap_or(u32::MAX),
                    at: e.at.0 as f64,
                    length: u32::try_from(value.chars().count()).unwrap_or(u32::MAX),
                    score: rs_pass_generator::strength(&SecretString::from(value), &[]).score,
                }
            })
            .collect())
    })
}

/// Copy a history entry by id, cleared and counted like an item secret.
#[tauri::command]
#[specta::specta]
pub async fn generator_history_copy(app: AppHandle, id: String) -> CommandResult<()> {
    command(Step::Generate, async {
        let id = parse_id(&id)?;
        super::items::guarded_secret(app, history_key(id), move |s| {
            copy_entry(s, id, |value, delay| s.clipboard.copy(value, delay))
        })
        .await
    })
    .await
}

/// Show a history entry by id, counted like an item reveal.
#[tauri::command]
#[specta::specta]
pub async fn generator_history_reveal(app: AppHandle, id: String) -> CommandResult<String> {
    command(Step::Generate, async {
        let id = parse_id(&id)?;
        super::items::guarded_secret(app, history_key(id), move |s| reveal_entry(s, id)).await
    })
    .await
}

fn reveal_entry(s: &Session, id: ItemId) -> CommandResult<String> {
    s.with_vault(|v| Ok(v.generated_value(id)?.expose().to_owned()))
}

fn copy_entry(
    s: &Session,
    id: ItemId,
    copy: impl FnOnce(Zeroizing<String>, std::time::Duration) -> CommandResult<()>,
) -> CommandResult<()> {
    let delay = std::time::Duration::from_secs(s.settings().clipboard_clear_seconds.into());
    s.with_vault(|v| {
        let value = v.generated_value(id)?;
        copy(Zeroizing::new(value.expose().to_owned()), delay)
    })
}

/// Flip one version bit to keep all history UUIDs distinct from v4 item ids in the guard.
fn history_key(id: ItemId) -> ItemId {
    let mut bytes = *id.as_bytes();
    bytes[6] ^= 0x40;
    ItemId::from_bytes(bytes)
}

/// Remember a generated value the UI just copied or put into an item.
#[tauri::command]
#[specta::specta]
pub async fn generator_history_add(app: AppHandle, value: String) -> CommandResult<()> {
    command(Step::Generate, async {
        let value = SecretString::from(value);
        super::blocking(app, move |s: &Session| {
            s.with_vault(|v| Ok(v.remember_generated(&value)?))
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn generator_history_clear(app: AppHandle) -> CommandResult<()> {
    command(Step::Generate, async {
        super::blocking(app, |s: &Session| {
            s.with_vault(|v| Ok(v.clear_generator_history()?))
        })
        .await
    })
    .await
}

#[cfg(test)]
mod tests {
    use rs_pass_vault::guard::Verdict;
    use secrecy::{ExposeSecret, SecretString};

    use super::{copy_entry, history, history_key, parse_id, reveal_entry};
    use crate::commands::tests::{PASSWORD, session};
    use crate::commands::vault;
    use crate::error::{CommandResult, ErrorCode};

    #[tokio::test]
    async fn invalid_generator_rules_report_the_command_step() {
        let mut options = super::GeneratorDefaults::default().password;
        options.length = 0;

        let error = super::generator_password(options)
            .await
            .expect_err("invalid generator rules");

        assert_eq!(error.code, ErrorCode::InvalidInput);
        let component = if cfg!(mobile) { "MOB" } else { "DESK" };
        assert_eq!(error.diagnostic, Some(format!("{component}-GENERATE-APP")));
    }

    #[test]
    fn the_extension_uses_the_last_valid_defaults() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let mut defaults = super::GeneratorDefaults {
            mode: super::GeneratorMode::Passphrase,
            ..Default::default()
        };
        defaults.passphrase.words = 4;
        defaults.passphrase.separator = ".".into();
        super::set_defaults(&s, defaults.clone())?;
        defaults.passphrase.words = 0;
        assert_eq!(
            super::set_defaults(&s, defaults).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let value = super::generate_default(&s.prefs.get().generator)?;
        assert_eq!(value.expose_secret().split('.').count(), 4);
        Ok(())
    }

    #[test]
    fn an_independent_insert_cannot_change_the_selected_value() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        s.with_vault(|v| Ok(v.remember_generated(&SecretString::from("first"))?))?;
        let selected = &history(&s)?[0];
        let id = parse_id(&selected.id)?;
        let key = history_key(id);
        assert_eq!(
            s.guard.check(key, std::time::Instant::now()),
            Verdict::Allow
        );
        s.with_vault(|v| Ok(v.remember_generated(&SecretString::from("other"))?))?;
        let shifted = history(&s)?;
        assert_eq!(history_key(parse_id(&shifted[1].id)?), key);
        assert_ne!(history_key(parse_id(&shifted[0].id)?), key);
        assert_eq!(reveal_entry(&s, id)?, "first");
        let mut copied = false;
        copy_entry(&s, id, |value, delay| {
            assert_eq!(value.as_str(), "first");
            assert_eq!(
                delay.as_secs(),
                u64::from(s.settings().clipboard_clear_seconds)
            );
            copied = true;
            Ok(())
        })?;
        assert!(copied);

        s.with_vault(|v| {
            v.clear_generator_history()?;
            Ok(v.remember_generated(&SecretString::from("other"))?)
        })?;
        assert_eq!(
            reveal_entry(&s, id).err().map(|e| e.code),
            Some(ErrorCode::NotFound)
        );
        let error = copy_entry(&s, id, |_, _| panic!("stale selection")).unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound);
        Ok(())
    }

    #[test]
    fn history_lists_metadata_only_and_entries_have_their_own_guard_keys() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        for value in ["first-Generated-1", "second-Generated-22"] {
            s.with_vault(|v| Ok(v.remember_generated(&SecretString::from(value))?))?;
        }
        let listed = history(&s)?;
        assert_eq!(listed.len(), 2);
        assert_eq!((listed[0].index, listed[0].length), (0, 19), "newest first");
        let json = serde_json::to_string(&listed).expect("json");
        assert!(
            !json.contains("Generated"),
            "no value crosses IPC in the list"
        );

        let first = parse_id(&listed[1].id)?;
        let second = parse_id(&listed[0].id)?;
        assert_eq!(reveal_entry(&s, first)?, "first-Generated-1");
        assert_ne!(history_key(first), history_key(second));
        assert_ne!(
            history_key(first).as_bytes()[6] & 0xf0,
            0x40,
            "never a v4 item id"
        );
        Ok(())
    }
}
