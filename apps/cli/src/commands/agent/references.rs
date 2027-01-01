//! Bounded fresh service-account reference reads shared by agent delivery modes.

use std::collections::HashSet;

use anyhow::{Context as _, bail};
use rs_pass_model::Reference;
use rs_pass_vault::ServiceAccount;
use secrecy::{ExposeSecret as _, SecretString};
use zeroize::Zeroizing;

use super::{Binding, MAX_BYTES};
use crate::commands::Usage;
use crate::commands::service::{Reader, TOKEN_ENV, TokenArgs};

pub(super) const MAX_TOKEN_BYTES: usize = 64 * 1024;

pub(super) fn bindings(fields: &[String]) -> anyhow::Result<Vec<Binding>> {
    let invalid = || {
        Usage("agent expects 1–64 unique NAME=REFERENCE bindings; names use [A-Za-z_][A-Za-z0-9_]{0,127}, references at most 4096 bytes".into())
    };
    if fields.is_empty() || fields.len() > 64 {
        return Err(invalid().into());
    }
    let mut seen = HashSet::new();
    fields
        .iter()
        .map(|field| {
            let (name, reference) = field.split_once('=').ok_or_else(invalid)?;
            if name.is_empty()
                || name.len() > 128
                || !name.bytes().enumerate().all(|(i, b)| {
                    b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())
                })
                || !seen.insert(name)
                || reference.len() > 4096
                || Reference::parse(reference).is_none()
            {
                return Err(invalid().into());
            }
            Ok(Binding {
                name: name.to_owned(),
                reference: reference.to_owned(),
            })
        })
        .collect()
}

pub(super) fn account(token: &TokenArgs) -> anyhow::Result<ServiceAccount> {
    let bytes = if let Some(path) = &token.token_file {
        read_token(path)?
    } else {
        Zeroizing::new(
            std::env::var(TOKEN_ENV)
                .map_err(|_| {
                    anyhow::anyhow!(
                        "agent needs a UTF-8 token from --token-file or RS_PASS_SERVICE_TOKEN"
                    )
                })?
                .into_bytes(),
        )
    };
    if bytes.len() > MAX_TOKEN_BYTES {
        bail!("agent token exceeds 64 KiB");
    }
    ServiceAccount::parse(std::str::from_utf8(&bytes).context("agent token is not UTF-8")?)
        .map_err(|_| anyhow::anyhow!("agent token is invalid"))
}

pub(super) fn values(token: &TokenArgs, fields: &[Binding]) -> anyhow::Result<Vec<SecretString>> {
    let mut reader = Reader::from_account(account(token)?);
    let mut total = 0usize;
    let mut values: Vec<SecretString> = Vec::with_capacity(fields.len());
    for field in fields {
        let mut resolved = reader
            .values(std::slice::from_ref(&field.reference))
            .map_err(|_| anyhow::anyhow!("agent could not refresh every field"))?;
        let value = resolved.pop().context("agent field has no value")?;
        total = total
            .checked_add(value.expose_secret().len())
            .filter(|n| *n <= MAX_BYTES)
            .context("agent values exceed 16 MiB")?;
        values.push(value);
    }
    Ok(values)
}

fn read_token(path: &std::path::Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    super::snapshot::read_regular(path, MAX_TOKEN_BYTES)
}
