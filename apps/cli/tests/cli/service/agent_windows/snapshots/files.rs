//! Existing file formats use the same native private publication path.

use std::path::PathBuf;

use rs_pass_crypto::{DataKey, UserPublicKey};
use rs_pass_devsecrets::{Error, Format, KeyRing, Recipients, Result};
use rs_pass_model::VaultId;
use rs_pass_vault::ServiceAccount;
use zeroize::Zeroizing;

use super::{Setup, Snapshot, command, service_reads, setup};

struct NoKeys;

impl KeyRing for NoKeys {
    fn vault_id(&self) -> Option<VaultId> {
        None
    }

    fn wrap_for_vault(&self, _: &DataKey, _: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        Err(Error::NoRecipient)
    }

    fn unwrap_from_vault(&self, _: VaultId, _: u32, _: &[u8], _: &[u8; 16]) -> Result<DataKey> {
        Err(Error::NoRecipient)
    }

    fn user(&self) -> Option<UserPublicKey> {
        None
    }

    fn open_for_user(&self, _: &[u8], _: &[u8; 16]) -> Result<DataKey> {
        Err(Error::NoRecipient)
    }

    fn resolve(&self, _: &str) -> Result<Zeroizing<String>> {
        Err(Error::NoRecipient)
    }
}

fn encrypted(setup: &Setup, extension: &str, plain: &[u8], format: Format) -> PathBuf {
    let account = ServiceAccount::parse(&std::fs::read_to_string(&setup.token).expect("token"))
        .expect("service account");
    let recipients = Recipients {
        vault: false,
        users: vec![account.member_key().expect("member key").public],
    };
    let bytes =
        rs_pass_devsecrets::encrypt(plain, format, &recipients, &NoKeys).expect("encrypted file");
    let path = setup.dir.path().join(format!("app.rs-pass.{extension}"));
    std::fs::write(&path, bytes).expect("source file");
    path
}

#[test]
fn all_six_inline_formats_publish_without_server_reads_and_corruption_removes_output() {
    let setup = setup();
    let formats: [(&str, Format, &[u8], &[u8]); 6] = [
        (
            "json",
            Format::Json,
            br#"{"KEY":"private-file-value","COUNT":7}"#,
            b"{\n  \"KEY\": \"private-file-value\",\n  \"COUNT\": 7\n}\n",
        ),
        (
            "yaml",
            Format::Yaml,
            b"KEY: private-file-value\nCOUNT: 7\n",
            b"KEY: private-file-value\nCOUNT: 7\n",
        ),
        (
            "toml",
            Format::Toml,
            b"KEY = \"private-file-value\"\nCOUNT = 7\n",
            b"KEY = \"private-file-value\"\nCOUNT = 7\n",
        ),
        (
            "env",
            Format::Env,
            b"KEY=private-file-value\nCOUNT=7\n",
            b"KEY=private-file-value\nCOUNT=7\n",
        ),
        (
            "ini",
            Format::Ini,
            b"[app]\nKEY=private-file-value\nCOUNT=7\n",
            b"[app]\nKEY=private-file-value\nCOUNT=7\n",
        ),
        (
            "bin",
            Format::Binary,
            b"\0private-file-value\xff\n",
            b"\0private-file-value\xff\n",
        ),
    ];
    for (extension, format, plain, expected) in formats {
        let file = encrypted(&setup, extension, plain, format);
        let original = std::fs::read(&file).expect("encrypted source");
        let output = setup.dir.path().join("rendered");
        let mut command = command(&setup, &output);
        command.arg("--secrets-file").arg(&file);
        let mut agent = Snapshot::start(command);
        agent.event("agent: ready");
        assert_eq!(
            std::fs::read(output.join(format!("secrets.{extension}"))).expect("snapshot"),
            expected
        );
        assert_eq!(std::fs::read(&file).expect("preserved source"), original);
        assert_eq!(
            service_reads(&setup.a),
            0,
            "inline files need no server pull"
        );
        std::fs::write(&file, b"private-corrupt-file").expect("corrupt source");
        agent.finish_error();
        assert!(!output.exists());
        for private in ["private-file-value", "private-corrupt-file", "app.rs-pass"] {
            assert!(!agent.stderr.contains(private), "private file input leaked");
        }
    }
    assert!(!setup.dir.path().join("no-local-vault").exists());
}
