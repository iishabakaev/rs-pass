use anyhow::{Context as _, ensure};
use clap::Args;
use rs_pass_generator::{PasswordRules, password};
use rs_pass_model::{Item, ItemId, ItemKind};
use secrecy::ExposeSecret;

use super::{Usage, now};
use crate::field::{self, item_fields};
use crate::kind::{self, KindArg};
use crate::session::Context;

/// Field flags shared by `add` and `edit`. Secret fields are never flags,
/// except `--otpauth`.
#[derive(Debug, Args)]
pub(crate) struct ItemFlags {
    /// Title. With `add`: plain fields come from flags only, secret fields are prompted.
    #[arg(long)]
    pub(crate) title: Option<String>,
    /// Login username.
    #[arg(long)]
    pub(crate) username: Option<String>,
    /// Repeat for several; replaces the list. `<url>::<rule>` picks its match rule (domain,
    /// host, starts-with, exact, regex, never); without one, the vault's default
    /// (`settings default-url-rule`).
    #[arg(long = "url", value_name = "URL[::RULE]")]
    pub(crate) urls: Vec<String>,
    /// Repeat for several; replaces the list.
    #[arg(long = "tag")]
    pub(crate) tags: Vec<String>,
    /// Plain field by name, e.g. `--set holder="Jane Doe"`.
    #[arg(long = "set", value_name = "FIELD=VALUE")]
    pub(crate) sets: Vec<String>,
    /// Any field, secret ones included, from a file (multi-line keys), e.g.
    /// `--from-file private_key=~/.ssh/id_ed25519`.
    #[arg(long = "from-file", value_name = "FIELD=PATH")]
    pub(crate) files: Vec<String>,
    /// `otpauth://` URI (login TOTP or totp item).
    #[arg(long)]
    pub(crate) otpauth: Option<String>,
    /// The `otpauth://` URI from a QR code screenshot (PNG), instead of `--otpauth`.
    #[arg(long, value_name = "PNG", conflicts_with = "otpauth")]
    pub(crate) otpauth_qr: Option<std::path::PathBuf>,
    /// Generate the login password, or a new Ed25519 key for `ssh_key`.
    #[arg(long)]
    pub(crate) generate: bool,
    /// Custom field; KIND: text (default), hidden, url, email, phone, date, totp. Hidden and
    /// totp values are prompted (no `=VALUE`). Repeatable; an existing label is changed.
    #[arg(long = "custom", value_name = "LABEL[:KIND][=VALUE]")]
    pub(crate) customs: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct AddArgs {
    /// Item type.
    kind: KindArg,
    #[command(flatten)]
    flags: ItemFlags,
    /// Mark as favorite.
    #[arg(long)]
    favorite: bool,
}

pub(crate) fn run(ctx: &mut Context, args: AddArgs) -> anyhow::Result<()> {
    let interactive = args.flags.title.is_none();
    if interactive && !ctx.input.is_terminal() {
        return Err(Usage("--title is required with --password-stdin".into()).into());
    }
    let mut vault = ctx.unlock()?;
    let created = now()?;
    let mut item = Item {
        id: ItemId::new_random(),
        vault_id: vault.id(),
        title: String::new(),
        tags: Vec::new(),
        favorite: args.favorite,
        notes: None,
        custom: Vec::new(),
        created,
        modified: created,
        kind: ItemKind::blank(args.kind.item_type()),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    };
    // Secret custom values are left to the prompts below.
    let custom = field::custom::apply(&mut item, &args.flags.customs)?;
    let mut given = apply(&mut item, args.flags, vault.default_url_rule()?)?;
    given.extend(custom.given);
    let mut hinted = false;
    for (name, secret) in field_names(&item) {
        if given.contains(&field::normalize(&name)) || !(secret || interactive) {
            continue;
        }
        let optional = !required(&item, &name);
        if optional && !hinted && ctx.input.is_terminal() {
            eprintln!("Enter keeps a field empty.");
            hinted = true;
        }
        let label = field::prompt_label(&name, optional);
        let value = if secret {
            ctx.input.secret(&label)?
        } else {
            ctx.input.text(&label, None)?
        };
        field::set(&mut item, &name, value)?;
    }
    ensure!(!item.title.trim().is_empty(), "title is required");
    kind::validate(&mut item.kind)?;
    let id = item.id;
    vault.put(item)?;
    vault.record_activity(
        rs_pass_vault::ActivityAction::Created,
        rs_pass_vault::ActivitySource::Cli,
        id,
    );
    outln!("{id}")?;
    Ok(())
}

/// Apply flags (URLs without a rule get `default_rule`); returns the field names they set.
pub(crate) fn apply(
    item: &mut Item,
    flags: ItemFlags,
    default_rule: rs_pass_model::UrlRule,
) -> anyhow::Result<Vec<String>> {
    let mut given = Given(Vec::new());
    if let Some(title) = flags.title {
        given.put(item, "title", title)?;
    }
    if let Some(username) = flags.username {
        given.put(item, "username", username)?;
    }
    if !flags.urls.is_empty() {
        let urls: Vec<String> = flags
            .urls
            .iter()
            .map(|entry| match crate::field::split_rule(entry) {
                (url, Some(rule)) => format!("{url}::{}", rule.name()),
                (url, None) => format!("{url}::{}", default_rule.name()),
            })
            .collect();
        given.put(item, "urls", urls.join(","))?;
    }
    if !flags.tags.is_empty() {
        given.put(item, "tags", flags.tags.join(","))?;
    }
    if let Some(uri) = flags.otpauth {
        given.put(item, "otpauth", uri)?;
    }
    if let Some(path) = flags.otpauth_qr {
        let png = zeroize::Zeroizing::new(
            std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?,
        );
        let uri = rs_pass_otp::uri_from_qr_png(&png)?;
        given.put(item, "otpauth", uri.expose().to_owned())?;
    }
    if flags.generate {
        given.generate(item)?;
    }
    given.sets(item, flags.sets)?;
    given.files(item, flags.files)?;
    Ok(given.0)
}

/// Normalized names of the fields the flags set.
struct Given(Vec<String>);

impl Given {
    fn put(&mut self, item: &mut Item, name: &str, value: String) -> anyhow::Result<()> {
        field::set(item, name, Some(value))?;
        self.0.push(field::normalize(name));
        Ok(())
    }

    /// `--generate`: a new Ed25519 key for SSH key items, else a password.
    fn generate(&mut self, item: &mut Item) -> anyhow::Result<()> {
        if matches!(item.kind, ItemKind::SshKey(_)) {
            let key = rs_pass_ssh_agent::generate_ed25519(&item.title)?;
            self.put(item, "private_key", key.private_openssh.to_string())?;
            self.put(item, "public_key", key.public_openssh)?;
            self.put(item, "fingerprint", key.fingerprint)?;
            self.put(item, "algorithm", "ssh-ed25519".to_owned())
        } else {
            let generated = password(&PasswordRules::default())?;
            self.put(item, "password", generated.expose_secret().to_owned())
        }
    }

    /// `--set FIELD=VALUE`: secret fields are refused (they are prompted).
    fn sets(&mut self, item: &mut Item, sets: Vec<String>) -> anyhow::Result<()> {
        for pair in sets {
            let (name, value) = pair
                .split_once('=')
                // The argument is not echoed: it may be a secret typed without its field name.
                .ok_or_else(|| {
                    Usage("--set expects FIELD=VALUE (the argument has no '=')".into())
                })?;
            if field::is_secret(item, name) {
                return Err(Usage(format!(
                    "{name} is secret; it is prompted (or read with --password-stdin)"
                ))
                .into());
            }
            self.put(item, name, value.to_owned())?;
        }
        Ok(())
    }

    /// `--from-file FIELD=PATH`: the file's text without trailing line breaks.
    fn files(&mut self, item: &mut Item, files: Vec<String>) -> anyhow::Result<()> {
        for pair in files {
            let (name, path) = pair
                .split_once('=')
                .ok_or_else(|| Usage(format!("--from-file expects FIELD=PATH, got {pair:?}")))?;
            let mut value =
                std::fs::read_to_string(path).with_context(|| format!("cannot read {path}"))?;
            let end = value.trim_end_matches(['\r', '\n']).len();
            value.truncate(end);
            self.put(item, name, value)?;
        }
        Ok(())
    }
}

/// Names and secrecy of all fields, in prompt order.
pub(crate) fn field_names(item: &Item) -> Vec<(String, bool)> {
    item_fields(item)
        .into_iter()
        .map(|f| (f.name.into_owned(), f.secret))
        .collect()
}

/// Fields an item cannot be saved without: the title, a TOTP item's URI.
fn required(item: &Item, name: &str) -> bool {
    name == "title" || (name == "otpauth" && matches!(item.kind, ItemKind::Totp(_)))
}
