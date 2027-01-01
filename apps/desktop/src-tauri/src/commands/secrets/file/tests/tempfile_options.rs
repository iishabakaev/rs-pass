use super::*;
use crate::commands::secrets::SecretFileCommand;
#[cfg(any(unix, windows))]
use crate::commands::secrets::SecretFileEditor;

fn request() -> SecretFileOptions {
    SecretFileOptions {
        format: Some(SecretFileFormat::Binary),
        action: SecretFileAction::ExecFile,
        recipients: String::new(),
        resolve: false,
        cross_vault: false,
        editor: None,
        command: Some(SecretFileCommand {
            program: std::env::current_exe()
                .expect("test executable")
                .to_str()
                .expect("UTF-8 path")
                .to_owned(),
            args: vec!["--config={}".to_owned()],
        }),
    }
}

#[test]
#[cfg(any(unix, windows))]
fn file_execution_requires_a_literal_argument_placeholder_and_separate_command_authority() {
    assert!(Transform::parse(&request()).is_ok());
    for args in [Vec::new(), vec!["literal {file}".to_owned()]] {
        let mut missing = request();
        missing.command.as_mut().expect("command").args = args;
        assert_eq!(
            Transform::parse(&missing).err(),
            Some(ErrorCode::InvalidInput.into())
        );
    }
    let mut executable_only = request();
    let executable = std::env::current_exe().expect("test executable");
    executable_only.command = Some(SecretFileCommand {
        program: executable
            .parent()
            .expect("executable directory")
            .join("{}")
            .join(executable.file_name().expect("executable filename"))
            .display()
            .to_string(),
        args: Vec::new(),
    });
    assert_eq!(
        Transform::parse(&executable_only).err(),
        Some(ErrorCode::InvalidInput.into())
    );
    let mut missing = request();
    missing.command = None;
    assert_eq!(
        Transform::parse(&missing).err(),
        Some(ErrorCode::InvalidInput.into())
    );
    let mut editor = request();
    editor.editor = Some(SecretFileEditor {
        program: std::env::current_exe()
            .expect("test executable")
            .display()
            .to_string(),
        args: Vec::new(),
    });
    assert_eq!(
        Transform::parse(&editor).err(),
        Some(ErrorCode::InvalidInput.into())
    );
    let mut recipients = request();
    recipients.recipients = "rspk1-untrusted".to_owned();
    assert_eq!(
        Transform::parse(&recipients).err(),
        Some(ErrorCode::InvalidInput.into())
    );
}

#[test]
#[cfg(any(unix, windows))]
fn file_execution_accepts_whole_file_and_only_explicit_reference_permissions() {
    for (resolve, cross_vault, accepted) in [
        (false, false, true),
        (true, false, true),
        (true, true, true),
        (false, true, false),
    ] {
        let mut options = request();
        options.resolve = resolve;
        options.cross_vault = cross_vault;
        assert_eq!(Transform::parse(&options).is_ok(), accepted);
    }
}

#[test]
#[cfg(not(any(unix, windows)))]
fn file_execution_is_refused_on_unsupported_platforms() {
    assert_eq!(
        Transform::parse(&request()).err(),
        Some(ErrorCode::InvalidInput.into())
    );
}

#[test]
#[cfg(unix)]
fn fifo_execution_requires_explicit_command_and_placeholder_authority() {
    let mut options = request();
    options.action = SecretFileAction::ExecFifo;
    assert!(Transform::parse(&options).is_ok());
    options.resolve = true;
    options.cross_vault = true;
    assert!(Transform::parse(&options).is_ok());
    options.resolve = false;
    assert_eq!(
        Transform::parse(&options).err(),
        Some(ErrorCode::InvalidInput.into())
    );
    options.cross_vault = false;
    options.command.as_mut().expect("command").args.clear();
    assert_eq!(
        Transform::parse(&options).err(),
        Some(ErrorCode::InvalidInput.into())
    );
    options.command = None;
    assert_eq!(
        Transform::parse(&options).err(),
        Some(ErrorCode::InvalidInput.into())
    );
    options = request();
    options.action = SecretFileAction::ExecFifo;
    options.recipients = "rspk1-untrusted".to_owned();
    assert_eq!(
        Transform::parse(&options).err(),
        Some(ErrorCode::InvalidInput.into())
    );
}

#[test]
#[cfg(not(unix))]
fn fifo_execution_is_refused_before_native_pickers() {
    let mut options = request();
    options.action = SecretFileAction::ExecFifo;
    assert_eq!(
        Transform::parse(&options).err(),
        Some(ErrorCode::InvalidInput.into())
    );
}

#[test]
#[cfg(windows)]
fn windows_file_execution_requires_an_exe_and_substitutes_only_literal_argument_slots() {
    for program in [
        r"C:\tools\reader.cmd",
        r"C:\tools\reader.bat",
        r"C:\tools\reader",
    ] {
        let mut options = request();
        options.command.as_mut().expect("command").program = program.to_owned();
        assert_eq!(
            Transform::parse(&options).err(),
            Some(ErrorCode::InvalidInput.into())
        );
    }
    let mut options = request();
    options.command.as_mut().expect("command").args = vec![
        "--config={}".to_owned(),
        "{}::{}".to_owned(),
        "literal ; $HOME {other}".to_owned(),
    ];
    let parsed = Transform::parse(&options).expect("supported Windows request");
    let command = parsed.command.expect("explicit command");
    let path = Path::new(r"C:\private dir\{literal}\secrets.bin");
    let launched = command
        .command_with_file(path)
        .expect("literal substitution");
    assert_eq!(
        launched.get_program(),
        std::ffi::OsStr::new(&options.command.expect("requested command").program)
    );
    assert_eq!(
        launched.get_args().collect::<Vec<_>>(),
        [
            format!("--config={}", path.display()),
            format!("{0}::{0}", path.display()),
            "literal ; $HOME {other}".to_owned(),
        ]
        .iter()
        .map(std::ffi::OsStr::new)
        .collect::<Vec<_>>()
    );
}
