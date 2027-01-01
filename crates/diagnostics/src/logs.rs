//! One `tracing` subscriber setup for the binaries (`docs/tech/diagnostics.md` § Logs).

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Layer as _, fmt};

/// Level or `tracing` directives; a bare level applies to rs-pass crates only.
pub const ENV: &str = "RS_PASS_LOG";
/// Failures and their causes, a few lifecycle lines; dependencies only warnings.
const DEFAULT: &str = "warn,rs_pass=info";
/// Days of app log files kept (one file per day).
const KEPT_DAYS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{ENV}: {0}")]
    Filter(String),
    #[error("log file: {0}")]
    Io(#[from] io::Error),
    #[error("log files: {0}")]
    Rolling(#[from] tracing_appender::rolling::InitError),
}

/// Log folder of the apps in the data dir.
#[must_use]
pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("logs")
}

/// Desktop app, native host: `<dir>/<name>.<yyyy-mm-dd>.log`, the last [`KEPT_DAYS`] kept
/// (pruned by prefix: no `name` may start another binary's name); also stderr in debug builds.
/// The folder is owner-only (Unix). Panics are logged by location.
///
/// # Errors
/// Folder or file not writable; logs then go to stderr ([`init_stderr`]). An invalid
/// `RS_PASS_LOG` falls back to the default.
pub fn init_files(dir: &Path, name: &str) -> Result<(), Error> {
    let files = private_dir(dir).map_err(Error::from).and_then(|()| {
        Ok(RollingFileAppender::builder()
            .rotation(Rotation::DAILY)
            .filename_prefix(name)
            .filename_suffix("log")
            .max_log_files(KEPT_DAYS)
            .build(dir)?)
    });
    let files = match files {
        Ok(files) => files,
        Err(e) => {
            init_stderr();
            return Err(e);
        }
    };
    let file = fmt::layer()
        .with_ansi(false)
        .with_writer(files)
        .with_filter(app_filter());
    let stderr = cfg!(debug_assertions).then(|| {
        fmt::layer()
            .with_writer(io::stderr)
            .with_filter(app_filter())
    });
    // Err: a subscriber is already set (tests); it keeps logging.
    let _ = tracing_subscriber::registry()
        .with(file)
        .with(stderr)
        .try_init();
    log_panics();
    Ok(())
}

/// Stderr only: an app whose log folder is unavailable still reports its failures.
pub fn init_stderr() {
    let _ = tracing_subscriber::registry()
        .with(
            fmt::layer()
                .with_writer(io::stderr)
                .with_filter(app_filter()),
        )
        .try_init();
    log_panics();
}

fn app_filter() -> EnvFilter {
    filter(std::env::var(ENV).ok().as_deref()).unwrap_or_else(|_| default())
}

fn private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        // An existing folder keeps its mode otherwise.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

/// CLI: logs only with `file` (appended) or `RS_PASS_LOG` set (to stderr without `file`).
///
/// # Errors
/// Invalid `RS_PASS_LOG`, file not writable.
pub fn init_cli(file: Option<&Path>) -> Result<(), Error> {
    let env = std::env::var(ENV).ok();
    if file.is_none() && env.is_none() {
        return Ok(());
    }
    let filter = filter(env.as_deref())?;
    let layer = fmt::layer().with_ansi(false);
    let _ = match file {
        Some(path) => {
            let file = append(path)?;
            tracing_subscriber::registry()
                .with(layer.with_writer(Mutex::new(file)).with_filter(filter))
                .try_init()
        }
        None => tracing_subscriber::registry()
            .with(layer.with_writer(io::stderr).with_filter(filter))
            .try_init(),
    };
    Ok(())
}

/// New files owner-only (Unix); an existing file keeps its mode (the user's choice).
fn append(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn filter(env: Option<&str>) -> Result<EnvFilter, Error> {
    let Some(value) = env.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default());
    };
    let directives = match value.parse::<LevelFilter>() {
        Ok(LevelFilter::OFF) => "off".to_owned(),
        Ok(level) => format!("warn,rs_pass={level}"),
        Err(_) => value.to_owned(),
    };
    EnvFilter::builder()
        .parse(directives)
        .map_err(|e| Error::Filter(e.to_string()))
}

fn default() -> EnvFilter {
    EnvFilter::new(DEFAULT)
}

/// Panic location and a literal message only: a formatted message may hold values.
fn log_panics() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = info.payload().downcast_ref::<&str>().copied().unwrap_or("");
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        tracing::error!(%location, message, "panic");
        previous(info);
    }));
}
