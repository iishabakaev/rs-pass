//! Literal substitution without expression evaluation or intermediate plaintext strings.

use std::path::Path;

use anyhow::Context as _;
use secrecy::{ExposeSecret as _, SecretString};
use zeroize::Zeroizing;

use super::{Binding, MAX_BYTES, read_regular, values};
use crate::commands::service::TokenArgs;

mod placeholder;

enum Part<'a> {
    Text(&'a str),
    Field(usize),
}

impl<'a> Part<'a> {
    fn text(self, values: &'a [SecretString]) -> &'a str {
        match self {
            Self::Text(text) => text,
            Self::Field(index) => values[index].expose_secret(),
        }
    }
}

pub(super) fn render(
    path: &Path,
    token: &TokenArgs,
    fields: &[Binding],
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let input = read_regular(path, MAX_BYTES).context("agent cannot read template")?;
    let text = std::str::from_utf8(&input).context("agent template is not UTF-8")?;
    // Validate the complete source before reading credentials or contacting a server.
    walk(text, fields, |_| Ok(()))?;
    let values = values(token, fields)?;
    substitute(text, fields, &values)
}

fn substitute(
    text: &str,
    fields: &[Binding],
    values: &[SecretString],
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut size = 0usize;
    walk(text, fields, |part| {
        size = size
            .checked_add(part.text(values).len())
            .filter(|n| *n <= MAX_BYTES)
            .context("agent rendered template exceeds 16 MiB")?;
        Ok(())
    })?;
    // Exact capacity avoids leaving plaintext in allocations replaced by vector growth.
    let mut output = Zeroizing::new(Vec::with_capacity(size));
    walk(text, fields, |part| {
        output.extend_from_slice(part.text(values).as_bytes());
        Ok(())
    })?;
    Ok(output)
}

fn walk(
    text: &str,
    fields: &[Binding],
    mut visit: impl FnMut(Part<'_>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    for part in placeholder::parts(text) {
        let part = match part.map_err(anyhow::Error::msg)? {
            placeholder::Part::Text(text) => Part::Text(text),
            placeholder::Part::Field(name) => Part::Field(
                fields
                    .iter()
                    .position(|field| field.name == name)
                    .context("agent template has an unknown or invalid placeholder")?,
            ),
        };
        visit(part)?;
    }
    Ok(())
}
