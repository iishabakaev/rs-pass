//! Explicit item and command grants loaded at unlock. MCP never obtains the session keys.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::Context as _;
use rs_pass_bridge::{AgentItem, AgentSearchResult, AgentValues, Call, ErrorCode, RunInput};
use rs_pass_crypto::Kek;
use rs_pass_model::{FieldRef, Item, ItemId, ItemType, Reference, VaultId};
use rs_pass_vault::guard::{SecretGuard, Verdict};
use rs_pass_vault::{Scope, Vault};
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::Context;
use crate::commands::mcp::tools::shell_words;

const MAX_POLICY: u64 = 64 * 1024;
const MAX_INPUTS: usize = 20;
const MAX_VALUE_BYTES: usize = 64 * 1024;

#[derive(Deserialize, Serialize)]
pub(crate) struct SessionPolicy {
    path: PathBuf,
    vault: String,
    no_keystore: bool,
    policy: Policy,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    items: BTreeSet<String>,
    #[serde(default)]
    commands: Vec<CommandGrant>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CommandGrant {
    command: Vec<String>,
    cwd: PathBuf,
    #[serde(default)]
    env: BTreeMap<String, Binding>,
    #[serde(default)]
    file: Option<Binding>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    item: String,
    field: String,
}

impl SessionPolicy {
    pub(crate) fn load(policy_path: &Path, ctx: &Context, vault: &Vault) -> anyhow::Result<Self> {
        let mut bytes = Vec::new();
        std::fs::File::open(policy_path)
            .context("cannot open MCP policy")?
            .take(MAX_POLICY + 1)
            .read_to_end(&mut bytes)
            .context("cannot read MCP policy")?;
        anyhow::ensure!(
            bytes.len() as u64 <= MAX_POLICY,
            "MCP policy exceeds 64 KiB"
        );
        let policy: Policy = serde_json::from_slice(&bytes).context("invalid MCP policy")?;
        for item in &policy.items {
            let id = item_id(item).map_err(|_| anyhow::anyhow!("invalid MCP policy item UUID"))?;
            anyhow::ensure!(active(vault, id), "MCP policy item {id} is unavailable");
        }
        for grant in &policy.commands {
            grant.validate(&policy.items, vault)?;
        }
        Ok(Self {
            path: ctx
                .path
                .canonicalize()
                .context("cannot resolve the vault path")?,
            vault: vault.id().to_string(),
            no_keystore: ctx.store.is_none(),
            policy,
        })
    }

    fn open(&self, kek: &Kek) -> Result<Vault, ErrorCode> {
        let context = Context::new(
            Some(self.path.clone()),
            false,
            self.no_keystore,
            None,
            false,
        )
        .map_err(|_| ErrorCode::Internal)?;
        let vault = context.open_guarded(&self.path, kek).map_err(|error| {
            if matches!(
                error.downcast_ref::<rs_pass_vault::Error>(),
                Some(rs_pass_vault::Error::Unlock)
            ) {
                ErrorCode::Locked
            } else {
                ErrorCode::Internal
            }
        })?;
        if vault.id().to_string() != self.vault {
            return Err(ErrorCode::Locked);
        }
        Ok(vault)
    }

    pub(crate) fn answer(
        &self,
        kek: &Kek,
        guard: &SecretGuard,
        call: Call,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
        match call {
            Call::AgentSearch { query } => encode(&self.search(&self.open(kek)?, &query)?),
            Call::AgentRun {
                command,
                cwd,
                inputs,
            } => {
                let bindings = self.authorize(&command, &cwd, &inputs)?;
                let values = read_values(&self.open(kek)?, guard, &bindings)?;
                encode(&AgentValues { values })
            }
            _ => Err(ErrorCode::InvalidRequest),
        }
    }

    fn search(&self, vault: &Vault, query: &str) -> Result<AgentSearchResult, ErrorCode> {
        let hits = vault
            .search(query, Scope::Active)
            .map_err(|_| ErrorCode::Internal)?;
        let vault_name = vault.name().map_err(|_| ErrorCode::Internal)?;
        let items = hits
            .into_iter()
            .filter(|tier| self.policy.items.contains(&tier.id.to_string()))
            .take(50)
            .filter_map(|tier| {
                let item = vault.get(tier.id).ok()?;
                let fields = item
                    .kind
                    .fields()
                    .into_iter()
                    .map(|(field, _)| field.key)
                    .filter(|key| *key != "totp" && populated(&item, key))
                    .chain(populated(&item, "totp").then_some("totp"))
                    .map(str::to_owned)
                    .collect();
                Some(AgentItem {
                    id: tier.id.to_string(),
                    vault: self.vault.clone(),
                    vault_name: vault_name.clone(),
                    title: tier.title,
                    kind: crate::kind::name(tier.item_type).to_owned(),
                    username: tier.username.filter(|user| !user.is_empty()),
                    websites: tier.urls.into_iter().map(|url| url.url).collect(),
                    tags: tier.tags,
                    fields,
                })
            })
            .collect();
        Ok(AgentSearchResult { items })
    }

    fn authorize(
        &self,
        command: &str,
        cwd: &str,
        inputs: &[RunInput],
    ) -> Result<Vec<Binding>, ErrorCode> {
        if inputs.is_empty() || inputs.len() > MAX_INPUTS {
            return Err(ErrorCode::InvalidRequest);
        }
        let bindings = inputs
            .iter()
            .map(|input| self.binding(&input.reference))
            .collect::<Result<Vec<_>, _>>()?;
        let mut names = BTreeSet::new();
        if !inputs.iter().all(|input| names.insert(&input.name)) {
            return Err(ErrorCode::InvalidRequest);
        }
        if self
            .policy
            .commands
            .iter()
            .any(|grant| grant.matches(command, cwd, inputs, &bindings))
        {
            Ok(bindings)
        } else {
            Err(ErrorCode::Denied)
        }
    }

    fn binding(&self, reference: &str) -> Result<Binding, ErrorCode> {
        let reference = Reference::parse(reference).ok_or(ErrorCode::InvalidRequest)?;
        let vault = reference
            .vault
            .parse::<VaultId>()
            .map_err(|_| ErrorCode::InvalidRequest)?;
        if vault.to_string() != self.vault {
            return Err(ErrorCode::VaultNotAllowed);
        }
        Ok(Binding {
            item: item_id(&reference.item)?.to_string(),
            field: crate::field::normalize(&reference.field),
        })
    }
}

impl CommandGrant {
    fn validate(&self, items: &BTreeSet<String>, vault: &Vault) -> anyhow::Result<()> {
        let n = self.env.len() + usize::from(self.file.is_some());
        anyhow::ensure!(
            self.command
                .first()
                .is_some_and(|exe| Path::new(exe).is_absolute())
                && self.cwd.is_absolute(),
            "MCP policy requires an absolute executable path and working directory",
        );
        anyhow::ensure!(
            (1..=MAX_INPUTS).contains(&n)
                && self
                    .env
                    .keys()
                    .all(|key| rs_pass_bridge::env_name_allowed(key)),
            "MCP policy requires 1 to {MAX_INPUTS} allowed input bindings per command",
        );
        for binding in self.env.values().chain(self.file.as_ref()) {
            anyhow::ensure!(
                items.contains(&binding.item),
                "MCP binding item must appear in items"
            );
            let item = vault.get(
                item_id(&binding.item).map_err(|_| anyhow::anyhow!("invalid MCP binding item"))?,
            )?;
            anyhow::ensure!(
                binding.field == crate::field::normalize(&binding.field)
                    && populated(&item, &binding.field),
                "MCP binding must name a populated built-in field using its canonical name",
            );
        }
        Ok(())
    }

    fn matches(&self, command: &str, cwd: &str, inputs: &[RunInput], bindings: &[Binding]) -> bool {
        self.cwd.as_os_str() == cwd
            && shell_words(&self.command) == command
            && self.env.len() + usize::from(self.file.is_some()) == inputs.len()
            && inputs.iter().zip(bindings).all(|(input, binding)| {
                let granted = match input.name.as_deref() {
                    Some(name) => self.env.get(name),
                    None => self.file.as_ref(),
                };
                granted == Some(binding)
            })
    }
}

fn item_id(id: &str) -> Result<ItemId, ErrorCode> {
    id.parse::<ItemId>()
        .ok()
        .filter(|parsed| parsed.to_string() == id)
        .ok_or(ErrorCode::InvalidRequest)
}

fn active(vault: &Vault, item: ItemId) -> bool {
    vault
        .tier(item)
        .is_some_and(|tier| tier.deleted_at.is_none())
}

fn populated(item: &Item, key: &str) -> bool {
    if key == "notes" || (item.kind.item_type() == ItemType::Note && key == "body") {
        return false;
    }
    if key == "totp" {
        return crate::kind::otpauth(&item.kind).is_some_and(|uri| !uri.expose().is_empty());
    }
    if item.kind.item_type() == ItemType::Totp && key == "uri" {
        return false;
    }
    match item.kind.field(key) {
        Some(FieldRef::Text(value)) => value.is_some_and(|v| !v.is_empty()),
        Some(FieldRef::Secret(value)) => value.is_some_and(|v| !v.expose().is_empty()),
        Some(FieldRef::List(value)) => !value.is_empty(),
        Some(FieldRef::Urls(value)) => !value.is_empty(),
        None => false,
    }
}

fn read_values(
    vault: &Vault,
    guard: &SecretGuard,
    bindings: &[Binding],
) -> Result<Vec<Zeroizing<String>>, ErrorCode> {
    let mut counted = BTreeSet::new();
    let mut remaining = MAX_VALUE_BYTES;
    let mut values = Vec::with_capacity(bindings.len());
    for binding in bindings {
        let id = item_id(&binding.item)?;
        if !active(vault, id) {
            return Err(ErrorCode::NotFound);
        }
        if counted.insert(id) && guard.check(id, Instant::now()) != Verdict::Allow {
            return Err(ErrorCode::Locked);
        }
        let item = vault.get(id).map_err(|_| ErrorCode::NotFound)?;
        if !populated(&item, &binding.field) {
            return Err(ErrorCode::NotFound);
        }
        let value = crate::commands::get::field_value(&item, &binding.field)
            .map_err(|_| ErrorCode::NotFound)?;
        let text = value.expose_secret();
        remaining = remaining
            .checked_sub(text.len())
            .ok_or(ErrorCode::InvalidRequest)?;
        values.push(Zeroizing::new(text.to_owned()));
    }
    Ok(values)
}

fn encode(result: &impl Serialize) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    #[derive(Serialize)]
    struct Reply<'a, T> {
        result: &'a T,
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(rs_pass_bridge::MAX_FRAME + 4));
    bytes.write_all(&[0; 4]).map_err(|_| ErrorCode::Internal)?;
    serde_json::to_writer(&mut *bytes, &Reply { result }).map_err(|_| ErrorCode::Internal)?;
    let length = bytes.len() - 4;
    if length > rs_pass_bridge::MAX_FRAME {
        return Err(ErrorCode::InvalidRequest);
    }
    let length = u32::try_from(length).map_err(|_| ErrorCode::Internal)?;
    bytes[..4].copy_from_slice(&length.to_le_bytes());
    Ok(bytes)
}
