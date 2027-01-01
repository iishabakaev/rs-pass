use std::time::Duration;

use anyhow::Context as _;
use clap::{Subcommand, ValueEnum};
use rs_pass_model::UrlRule;
use rs_pass_vault::{Settings, Vault};

use crate::session::Context;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum Key {
    /// Minutes of inactivity before the desktop app locks; 0 = never.
    AutoLock,
    /// Seconds before a copied secret is cleared; 0 = never.
    ClipboardClear,
    /// Seconds in the background before the phone app locks; 0 = at once, `never`.
    BackgroundLock,
    /// 1 = suggest this vault's logins while locked (mobile autofill, default), 0 = only after
    /// unlocking. This device.
    SuggestWhileLocked,
    /// Match rule of URLs added without one: domain (default), host, starts-with, exact,
    /// regex, never. This device.
    DefaultUrlRule,
}

#[derive(Debug, Clone, Subcommand)]
pub(crate) enum SettingsCommand {
    /// Print one setting, or all as `key value` lines.
    Get {
        /// Setting to print; all when omitted.
        key: Option<Key>,
        /// JSON object `{key: value}`, numbers as numbers (`docs/product/cli.md` § Output).
        #[arg(long)]
        json: bool,
    },
    /// Change one setting.
    Set {
        /// Setting to change.
        key: Key,
        /// New value: a number, `never` for `background-lock`, or a URL rule name for
        /// `default-url-rule`.
        value: String,
    },
}

pub(crate) fn run(ctx: &mut Context, command: SettingsCommand) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    let mut settings = vault.settings()?;
    match command {
        SettingsCommand::Get { key, json: true } => {
            let keys = key.map_or_else(|| Key::value_variants().to_vec(), |k| vec![k]);
            let mut out = serde_json::Map::new();
            for key in keys {
                let value = get(&vault, &mut settings, key)?;
                let value = value
                    .parse::<u64>()
                    .map_or_else(|_| value.into(), serde_json::Value::from);
                out.insert(name(key), value);
            }
            crate::view::json(&out)?;
        }
        SettingsCommand::Get {
            key: None,
            json: false,
        } => {
            for key in Key::value_variants() {
                outln!("{} {}", name(*key), get(&vault, &mut settings, *key)?)?;
            }
        }
        SettingsCommand::Get {
            key: Some(key),
            json: false,
        } => {
            outln!("{}", get(&vault, &mut settings, key)?)?;
        }
        SettingsCommand::Set { key, value } => match key {
            Key::SuggestWhileLocked => vault.set_suggest_while_locked(number(&value)? != 0)?,
            Key::DefaultUrlRule => vault.set_default_url_rule(
                UrlRule::from_name(&value)
                    .with_context(|| format!("unknown URL rule {value:?}"))?,
            )?,
            Key::BackgroundLock if value.trim() == NEVER => {
                settings.background_lock_seconds = Settings::BACKGROUND_LOCK_NEVER;
                vault.set_settings(&settings)?;
            }
            Key::AutoLock | Key::ClipboardClear | Key::BackgroundLock => {
                if let Some(stored) = key.slot(&mut settings) {
                    *stored = number(&value)?;
                }
                vault.set_settings(&settings)?;
            }
        },
    }
    Ok(())
}

/// `background-lock` value for [`Settings::BACKGROUND_LOCK_NEVER`].
const NEVER: &str = "never";

fn name(key: Key) -> String {
    key.to_possible_value()
        .map_or_else(String::new, |v| v.get_name().to_owned())
}

fn number(value: &str) -> anyhow::Result<u32> {
    value
        .trim()
        .parse()
        .with_context(|| format!("expected a number, got {value:?}"))
}

fn get(vault: &Vault, settings: &mut Settings, key: Key) -> anyhow::Result<String> {
    Ok(match key {
        Key::SuggestWhileLocked => u8::from(vault.suggest_while_locked()?).to_string(),
        Key::DefaultUrlRule => vault.default_url_rule()?.name().to_owned(),
        Key::BackgroundLock if settings.background_lock().is_none() => NEVER.to_owned(),
        _ => key
            .slot(settings)
            .map(|v| v.to_string())
            .unwrap_or_default(),
    })
}

impl Key {
    /// The `Settings` value of `self`; `None` for one stored apart.
    fn slot(self, settings: &mut Settings) -> Option<&mut u32> {
        match self {
            Self::AutoLock => Some(&mut settings.auto_lock_minutes),
            Self::ClipboardClear => Some(&mut settings.clipboard_clear_seconds),
            Self::BackgroundLock => Some(&mut settings.background_lock_seconds),
            Self::SuggestWhileLocked | Self::DefaultUrlRule => None,
        }
    }
}

/// `None` = keep the copy (setting 0).
pub(crate) fn clipboard_clear(vault: &Vault) -> anyhow::Result<Option<Duration>> {
    let seconds = vault.settings()?.clipboard_clear_seconds;
    Ok((seconds > 0).then(|| Duration::from_secs(seconds.into())))
}
