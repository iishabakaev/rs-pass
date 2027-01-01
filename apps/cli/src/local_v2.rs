//! Standalone signed notes and logins. No account context or session credentials.

use std::io::{BufRead as _, IsTerminal as _, Read as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, ensure};
use clap::{Args, Subcommand};
use rs_pass_crypto::SecretKey;
use rs_pass_diagnostics::Step;
use rs_pass_model::{Attachments, Item, ItemId, ItemKind, ItemType, SecretText};
use rs_pass_vault::{EmergencyKitV2, Error, LocalVaultV2, RootPinV2, Scope, VaultProfile};
use secrecy::{ExposeSecret as _, SecretString};
use zeroize::Zeroizing;

use crate::commands::{JsonArg, Usage, now};
use crate::input::Input;
use crate::{diagnose, view};

pub(crate) const HELP: &str = "\
Use a new file outside the account. Save the kit offline and check the exit status.
  rs-pass --vault ./notes.rspass local-v2 init
  id=$(rs-pass --vault ./notes.rspass local-v2 add)
  login_id=$(rs-pass --vault ./notes.rspass local-v2 add --login)
  rs-pass --vault ./notes.rspass local-v2 list
  rs-pass --vault ./notes.rspass local-v2 edit \"$id\"
  rs-pass --vault ./notes.rspass local-v2 edit \"$login_id\" --login
  rs-pass --vault ./notes.rspass local-v2 backup create ./backup.rspass
  rs-pass --vault ./recovered.rspass local-v2 backup restore ./backup.rspass
  rs-pass --vault ./recovered.rspass local-v2 get \"$id\" --reveal
  rs-pass --vault ./recovered.rspass local-v2 history \"$id\" --reveal

Hidden prompts or private --password-stdin lines in order (1 MiB per answer)
  init        new master password (repeat only at the terminal)
  all others  master password, then Secret Key and Root Pin from the independent kit
After the Root Pin, add and edit also ask for
  by default  note title and single-line body
  --login     login title, username (empty for none) and password
Titles cannot be blank. Passwords must be nonempty and keep all spaces.
Only get and history with --reveal show passwords and note bodies.
V2 refuses --accept-rollback, --secret-key-file and --yubikey.
No account, sync, migration, keystore or unlock session.
Restore to a new --vault path with the original kit. Edit only one copy.
Keep any -creating reservation with the file for inspection. It blocks V2 access.
The Root Pin does not detect an older valid copy after a restart.";

const WRONG_CREDENTIALS: &str = "wrong password, Secret Key or Root Pin";

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Create a new local V2 file. Save the only Emergency Kit from stdout.
    Init,
    /// Add a note (title and body) or login and print its ID.
    Add {
        /// Enter a login title, username (empty for none) and nonempty password.
        #[arg(long)]
        login: bool,
    },
    /// Edit a note's title and body or a login's fields, retaining earlier versions.
    Edit {
        /// Full item ID from add or list.
        id: ItemId,
        /// Required for logins. Enter title, username (empty to clear) and nonempty password.
        #[arg(long)]
        login: bool,
    },
    /// List active notes and logins without bodies or passwords.
    List(JsonArg),
    /// Show the current note or login, masking secrets by default.
    Get(Show),
    /// Show earlier versions newest first, masking secrets by default.
    History(Show),
    /// Verify and copy an encrypted V2 file with its full available history.
    #[command(subcommand)]
    Backup(Backup),
}

#[derive(Debug, Subcommand)]
pub(crate) enum Backup {
    /// Verify --vault with the original password and kit and save an encrypted copy.
    Create {
        /// New backup path. Must not exist.
        file: PathBuf,
    },
    /// Verify a backup with the original password and kit and restore to a new
    /// --vault path. Never replaces a file. Continue editing only one copy.
    /// After a restart the Root Pin cannot detect an older valid copy.
    /// See local-v2 --help for recovery conditions.
    Restore {
        /// Encrypted V2 backup to read.
        file: PathBuf,
    },
}

impl Backup {
    fn paths<'a>(&'a self, vault: &'a Path) -> (&'a Path, &'a Path) {
        match self {
            Self::Create { file } => (vault, file),
            Self::Restore { file } => (file, vault),
        }
    }

    fn run(&self, path: &Path, input: &mut Input) -> anyhow::Result<()> {
        let (from, to) = self.paths(path);
        let (password, secret, pin) = diagnose::unlocking(|| credentials(input))?;
        // A fresh CLI process has no open session. Authenticate the source read-only.
        match LocalVaultV2::recover_to(from, to, &password, &secret, &pin) {
            Err(Error::Unlock) => diagnose::unlocking(|| anyhow::bail!(WRONG_CREDENTIALS)),
            result => result.map(drop).context(
                "V2 copy failed. Keep any installed file, -creating reservation and journals for inspection",
            ),
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct Show {
    /// Full note or login ID from add or list.
    id: ItemId,
    /// Print secrets, including passwords and note bodies, in clear text.
    #[arg(long)]
    reveal: bool,
}

impl Command {
    pub(crate) const fn step(&self) -> Step {
        match self {
            Self::Init => Step::Init,
            Self::Add { .. } => Step::Add,
            Self::Edit { .. } => Step::Edit,
            Self::List(_) => Step::List,
            Self::Get(_) => Step::Get,
            Self::History(_) => Step::History,
            Self::Backup(_) => Step::Backup,
        }
    }

    pub(crate) fn check_path(&self, path: &Path, log: Option<&Path>) -> anyhow::Result<()> {
        let log_target = log
            .filter(|file| file.is_symlink())
            .map(Path::canonicalize)
            .transpose()
            .map_err(|_| Usage("cannot resolve the log file symlink".into()))?;
        let log = log_target.as_deref().or(log);
        let (source, destination) = match self {
            Self::Init => (None, Some(path)),
            Self::Backup(backup) => {
                let (from, to) = backup.paths(path);
                (Some(from), Some(to))
            }
            _ => (Some(path), None),
        };
        if let Some(path) = source {
            check_location(path, log)?;
            ensure!(
                VaultProfile::inspect(path)? == VaultProfile::V2,
                "local-v2 requires a V2 file"
            );
        }
        if let Some(path) = destination {
            check_location(path, log)?;
            ensure!(!path.try_exists()?, Error::Exists(path.to_owned()));
        }
        if let Some(log) = log
            && log.is_file()
            && VaultProfile::inspect(log).is_ok()
        {
            return Err(Usage("the log file must be separate from the vault".into()).into());
        }
        Ok(())
    }

    pub(crate) fn run(&self, path: &Path, password_stdin: bool) -> anyhow::Result<()> {
        if password_stdin && std::io::stdin().is_terminal() {
            return Err(Usage(
                "use a private pipe or omit --password-stdin for hidden prompts".into(),
            )
            .into());
        }
        let mut input = Input::new(password_stdin);
        let open = |input: &mut Input| diagnose::unlocking(|| unlock(path, input));
        match self {
            Self::Init => create(path, &mut input),
            Self::Add { login } => add(&mut open(&mut input)?, &mut input, *login),
            Self::Edit { id, login } => {
                let mut vault = open(&mut input)?;
                vault.edit_current(*id, |item| fill_fields(item, &mut input, *login))
            }
            Self::List(options) => {
                let mut rows = open(&mut input)?.list(Scope::Active)?;
                rows.retain(|row| supported(row.item_type));
                view::rows(&rows, options.json)
            }
            Self::Get(show) => {
                let item = open(&mut input)?.get(show.id)?;
                check_item(&item)?;
                view::item(&item, show.reveal, false)
            }
            Self::History(show) => history(&open(&mut input)?, show),
            Self::Backup(backup) => backup.run(path, &mut input),
        }
    }
}

fn check_location(path: &Path, log: Option<&Path>) -> anyhow::Result<()> {
    let dir = directory(path).context("cannot locate the vault directory")?;
    let name = path.file_name().context("expected a vault file name")?;
    if let Some(data) = rs_pass_vault::default_data_dir()
        && data.try_exists()?
    {
        let personal = dir == data.canonicalize()? && name.eq_ignore_ascii_case("vault.rspass");
        let group = data.join("vaults");
        if personal || (group.try_exists()? && dir.starts_with(group.canonicalize()?)) {
            return Err(
                Usage("choose a separate file outside the account for local-v2".into()).into(),
            );
        }
    }
    let sibling = |suffix: &str| {
        let mut file = name.to_owned();
        file.push(suffix);
        file
    };
    if dir.join(sibling("-creating")).try_exists()? {
        anyhow::bail!(
            "V2 access blocked. Keep the -creating reservation and vault together for inspection"
        );
    }
    if let Some(log) = log
        && dir == directory(log)?
        && let Some(output) = log.file_name()
        && ["", "-creating", "-journal", "-wal", "-shm"]
            .iter()
            .any(|suffix| output.eq_ignore_ascii_case(sibling(suffix)))
    {
        return Err(
            Usage("the log file must be separate from the vault and its sidecars".into()).into(),
        );
    }
    Ok(())
}

fn directory(path: &Path) -> std::io::Result<PathBuf> {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
}

fn create(path: &Path, input: &mut Input) -> anyhow::Result<()> {
    let password = answer(input, "New master password")?;
    if input.is_terminal() {
        let repeat = answer(input, "Repeat master password")?;
        ensure!(
            repeat.expose_secret() == password.expose_secret(),
            "passwords differ"
        );
    }
    LocalVaultV2::create_with_kit_delivery(path, &password, |kit| {
        deliver(kit, crate::write_required_stdout)
    })
    .context("V2 creation failed. Keep any file and kit until you verify them")?;
    Ok(())
}

fn deliver(
    kit: &EmergencyKitV2,
    output: impl FnOnce(&[u8]) -> std::io::Result<()>,
) -> rs_pass_vault::Result<()> {
    let text = kit.to_text();
    output(text.expose_secret().as_bytes()).map_err(|source| Error::Io {
        op: "deliver kit",
        source,
    })
}

fn credentials(input: &mut Input) -> anyhow::Result<(SecretString, SecretKey, RootPinV2)> {
    let password = answer(input, "Master password")?;
    let secret = SecretKey::parse(answer(input, "Secret Key")?.expose_secret())?;
    let pin = RootPinV2::parse(answer(input, "Root Pin")?.expose_secret())
        .map_err(|_| anyhow::anyhow!("invalid Root Pin"))?;
    Ok((password, secret, pin))
}

fn unlock(path: &Path, input: &mut Input) -> anyhow::Result<LocalVaultV2> {
    let (password, secret, pin) = credentials(input)?;
    match LocalVaultV2::unlock(path, &password, &secret, &pin) {
        Err(Error::Unlock) => anyhow::bail!(WRONG_CREDENTIALS),
        result => Ok(result?),
    }
}

fn add(vault: &mut LocalVaultV2, input: &mut Input, login: bool) -> anyhow::Result<()> {
    let item_type = if login {
        ItemType::Login
    } else {
        ItemType::Note
    };
    let created = now()?;
    let id = ItemId::new_random();
    let mut item = Item {
        id,
        vault_id: vault.id(),
        title: String::new(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created,
        modified: created,
        kind: ItemKind::blank(item_type),
        deleted_at: None,
        attachments: Attachments::default(),
    };
    fill_fields(&mut item, input, login)?;
    vault.put(item)?;
    outln!("{id}")?;
    Ok(())
}

fn fill_fields(item: &mut Item, input: &mut Input, as_login: bool) -> anyhow::Result<()> {
    check_item(item)?;
    match (as_login, &mut item.kind) {
        (false, ItemKind::Note(note)) => {
            item.title = title(input, "Note title")?;
            note.body = SecretText::new(answer(input, "Note body")?);
        }
        (true, ItemKind::Login(login)) => {
            item.title = title(input, "Login title")?;
            login.username = username(input)?;
            login.password = Some(SecretText::new(answer(input, "Login password")?));
        }
        (false, _) => anyhow::bail!("use --login to edit a login"),
        (true, _) => anyhow::bail!("--login requires an active login"),
    }
    Ok(())
}

fn title(input: &mut Input, label: &str) -> anyhow::Result<String> {
    let title = read_answer(input, label, 1)?;
    ensure!(!title.trim().is_empty(), "title is required");
    Ok(title.to_string())
}

fn username(input: &mut Input) -> anyhow::Result<Option<String>> {
    let name = read_answer(input, "Username (empty for none)", 0)?;
    Ok((!name.is_empty()).then(|| name.to_string()))
}

fn supported(item_type: ItemType) -> bool {
    matches!(item_type, ItemType::Note | ItemType::Login)
}

fn check_item(item: &Item) -> anyhow::Result<()> {
    ensure!(
        supported(item.kind.item_type()) && item.deleted_at.is_none(),
        "expected an active note or login"
    );
    Ok(())
}

fn history(vault: &LocalVaultV2, show: &Show) -> anyhow::Result<()> {
    check_item(&vault.get(show.id)?)?;
    let history = vault.history(show.id)?;
    for rev in &history {
        check_item(&rev.item)?;
    }
    for rev in history {
        outln!("revision  {}.{}", rev.hlc.wall_ms(), rev.hlc.counter())?;
        view::item(&rev.item, show.reveal, false)?;
    }
    Ok(())
}

fn answer(input: &mut Input, label: &str) -> anyhow::Result<SecretString> {
    Ok(SecretString::from(read_answer(input, label, 1)?.as_str()))
}

fn read_answer(
    input: &mut Input,
    label: &str,
    min_bytes: usize,
) -> anyhow::Result<Zeroizing<String>> {
    // Reserve room for CRLF so a growing stdin buffer never drops an uncleared copy.
    const LIMIT: usize = 1024 * 1024;
    let value = match input {
        Input::Terminal => Zeroizing::new(input.secret(label)?.unwrap_or_default()),
        Input::Stdin(lines) => {
            let mut line = Zeroizing::new(String::with_capacity(LIMIT + 2));
            lines
                .take((LIMIT + 2) as u64)
                .read_line(&mut line)
                .with_context(|| format!("cannot read {label} from stdin"))?;
            let end = line.strip_suffix('\n').map_or(line.len(), |answer| {
                answer.strip_suffix('\r').unwrap_or(answer).len()
            });
            line.truncate(end);
            line
        }
    };
    ensure!(
        (min_bytes..=LIMIT).contains(&value.len()),
        "{label} must contain {min_bytes} to {LIMIT} bytes"
    );
    Ok(value)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use super::*;

    struct FlushFails;

    impl Write for FlushFails {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }

    #[test]
    fn kit_flush_failure_cancels_installation() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("notes");
        let error = LocalVaultV2::create_with_kit_delivery_for_tests(
            &path,
            &SecretString::from("fixture"),
            |kit| deliver(kit, |bytes| crate::write_and_flush(FlushFails, bytes)),
        )
        .expect_err("flush failure");
        assert!(matches!(
            error,
            Error::Io {
                op: "deliver kit",
                ..
            }
        ));
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }
}
