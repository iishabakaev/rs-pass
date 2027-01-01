//! Input selection and bounded repository-file decryption for one refresh cycle.

use std::path::PathBuf;

use anyhow::{Context as _, bail};
use rs_pass_devsecrets::Format;
use zeroize::Zeroizing;

use super::{Binding, MAX_BYTES, OUTPUT, account, bindings, read_regular, render, template};
use crate::commands::Usage;
use crate::commands::agent::AgentArgs;
use crate::commands::secrets::service::ServiceRing;
use crate::commands::service::TokenArgs;

pub(super) enum Source {
    Fields(Vec<Binding>),
    Template {
        fields: Vec<Binding>,
        path: PathBuf,
    },
    File {
        path: PathBuf,
        format: Format,
        resolve: bool,
    },
}

impl Source {
    pub(super) fn new(args: &AgentArgs) -> anyhow::Result<Self> {
        let Some(path) = &args.secrets_file else {
            let fields = bindings(&args.fields)?;
            return if let Some(path) = &args.template {
                if path.as_os_str() == "-" {
                    return Err(
                        Usage("agent requires a regular template file, not stdin".into()).into(),
                    );
                }
                Ok(Self::Template {
                    fields,
                    path: path.clone(),
                })
            } else {
                Ok(Self::Fields(fields))
            };
        };
        if path.as_os_str() == "-" {
            return Err(Usage("agent requires a regular secret file, not stdin".into()).into());
        }
        let format = args
            .format
            .map_or_else(|| Format::from_name(&path.to_string_lossy()), Into::into);
        Ok(Self::File {
            path: path.clone(),
            format,
            resolve: args.resolve,
        })
    }

    pub(super) fn output_name(&self) -> &'static str {
        match self {
            Self::Template { .. } => "secrets.txt",
            Self::Fields(_)
            | Self::File {
                format: Format::Json,
                ..
            } => OUTPUT,
            Self::File {
                format: Format::Yaml,
                ..
            } => "secrets.yaml",
            Self::File {
                format: Format::Toml,
                ..
            } => "secrets.toml",
            Self::File {
                format: Format::Env,
                ..
            } => "secrets.env",
            Self::File {
                format: Format::Ini,
                ..
            } => "secrets.ini",
            Self::File { .. } => "secrets.bin",
        }
    }

    pub(super) fn render(&self, token: &TokenArgs) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Fields(fields) => render(token, fields),
            Self::Template { fields, path } => template::render(path, token, fields),
            Self::File {
                path,
                format,
                resolve,
            } => {
                let ring = ServiceRing::for_agent(account(token)?);
                let input =
                    read_regular(path, MAX_BYTES).context("agent cannot read secret file")?;
                let plain = rs_pass_devsecrets::decrypt(&input, *format, &ring, *resolve).map_err(
                    |_| anyhow::anyhow!("agent could not decrypt every secret file value"),
                )?;
                if plain.len() > MAX_BYTES {
                    bail!("agent decrypted output exceeds 16 MiB");
                }
                Ok(plain)
            }
        }
    }
}
