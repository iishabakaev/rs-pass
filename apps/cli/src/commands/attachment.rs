use std::fs::File;
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand};
use rs_pass_model::{AttachmentError, read_attachment};
use rs_pass_vault::Scope;

use crate::lookup::resolve;
use crate::session::{Context, agent};

#[derive(Debug, Args)]
pub(crate) struct AttachmentArgs {
    /// Item title or ID.
    item: String,
    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// List filenames and sizes in bytes.
    List,
    /// Attach a file, optionally under a different filename.
    Add {
        /// Local file to attach.
        file: PathBuf,
        /// Filename to store in the attachment.
        #[arg(long)]
        name: Option<String>,
    },
    /// Write a named attachment to a new private file.
    Save {
        /// Stored attachment filename.
        name: String,
        /// New local file to write.
        file: PathBuf,
    },
    /// Remove the file from the current revision.
    Remove {
        /// Stored attachment filename.
        name: String,
    },
}

pub(crate) fn run(ctx: &mut Context, args: AttachmentArgs) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    let id = resolve(&vault, &args.item, Scope::Active)?;
    match args.action {
        Action::Add { file, name } => {
            let name = name
                .or_else(|| file.file_name()?.to_str().map(str::to_owned))
                .context("provide a UTF-8 filename with --name")?;
            let bytes = read_attachment(File::open(file)?)?;
            vault.add_attachment(id, name, bytes)?;
        }
        Action::Remove { name } => vault.remove_attachment(id, &name)?,
        Action::List => {
            let item = active_item(&vault, id)?;
            for (name, data) in item.attachments.iter() {
                println!("{}\t{name}", data.expose().len());
            }
        }
        Action::Save { name, file } => {
            let item = active_item(&vault, id)?;
            agent::reveal(id, false)?;
            let data = item
                .attachments
                .get(&name)
                .ok_or(AttachmentError::Missing)?;
            crate::secret_file::create(&file, data.expose())?;
        }
    }
    Ok(())
}

fn active_item(
    vault: &rs_pass_vault::Vault,
    id: rs_pass_model::ItemId,
) -> anyhow::Result<rs_pass_model::Item> {
    let item = vault.get(id)?;
    if item.deleted_at.is_some() {
        bail!("restore the item to access its attachments");
    }
    Ok(item)
}
