use super::*;
use crate::commands::secrets::SecretFileEditor;

#[test]
fn editor_authority_cannot_be_reused_by_other_actions_or_expand_reference_access() {
    let legacy: SecretFileOptions = serde_json::from_str(
        r#"{"format":null,"action":"decrypt","recipients":"","resolve":false}"#,
    )
    .expect("old client request");
    assert!(Transform::parse(&legacy).is_ok());
    let request = || SecretFileOptions {
        format: None,
        action: SecretFileAction::Edit,
        editor: Some(SecretFileEditor {
            program: std::env::current_exe()
                .expect("test executable")
                .to_str()
                .expect("UTF-8 path")
                .to_owned(),
            args: vec!["--wait".to_owned(), "literal $HOME; argument".to_owned()],
        }),
        command: None,
        recipients: String::new(),
        resolve: false,
        cross_vault: false,
    };
    let refused = |options: &SecretFileOptions| {
        assert_eq!(
            Transform::parse(options).err(),
            Some(ErrorCode::InvalidInput.into())
        );
    };
    assert!(Transform::parse(&request()).is_ok());
    let key = rs_pass_crypto::UserKeyset::generate()
        .expect("keyset")
        .public_key()
        .expect("key")
        .to_text();
    let mut approved = request();
    approved.recipients = key.clone();
    assert_eq!(
        Transform::parse(&approved)
            .expect("explicit user")
            .users
            .len(),
        1
    );
    approved.recipients = format!("{key}\n{key}");
    refused(&approved);
    approved.recipients = " ".repeat(64 * 1024 + 1);
    refused(&approved);
    for action in [
        SecretFileAction::Encrypt,
        SecretFileAction::Decrypt,
        SecretFileAction::Rotate,
        SecretFileAction::ImportAnsible,
        SecretFileAction::ReplaceRecipients,
        SecretFileAction::ExecEnv,
    ] {
        let mut options = request();
        options.action = action;
        refused(&options);
    }
    let mut missing = request();
    missing.editor = None;
    refused(&missing);
    for (recipients, resolve, cross_vault) in [
        ("rspk1-untrusted", false, false),
        ("", true, false),
        ("", false, true),
        ("", true, true),
    ] {
        let mut options = request();
        options.recipients = recipients.to_owned();
        options.resolve = resolve;
        options.cross_vault = cross_vault;
        refused(&options);
    }
}
