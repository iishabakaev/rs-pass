use super::*;
use crate::commands::secrets::{SecretFileCommand, SecretFileEditor};

fn request() -> SecretFileOptions {
    SecretFileOptions {
        format: None,
        action: SecretFileAction::ExecEnv,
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
            args: vec!["literal $HOME; argument".to_owned()],
        }),
    }
}

#[test]
fn execution_authority_is_required_and_cannot_be_reused_by_other_actions() {
    assert!(Transform::parse(&request()).is_ok());
    for action in [
        SecretFileAction::Encrypt,
        SecretFileAction::Decrypt,
        SecretFileAction::Rotate,
        SecretFileAction::ImportAnsible,
        SecretFileAction::ReplaceRecipients,
        SecretFileAction::Edit,
    ] {
        let mut options = request();
        options.action = action;
        assert_eq!(
            Transform::parse(&options).err(),
            Some(ErrorCode::InvalidInput.into())
        );
    }
    let mut missing = request();
    missing.command = None;
    assert_eq!(
        Transform::parse(&missing).err(),
        Some(ErrorCode::InvalidInput.into())
    );
    let mut editor = request();
    editor.editor = Some(SecretFileEditor {
        program: "/untrusted/editor".to_owned(),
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
fn execution_cross_vault_permission_requires_explicit_reference_resolution() {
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
