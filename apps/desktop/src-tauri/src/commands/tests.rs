//! Fixtures for the command tests.

use std::collections::BTreeMap;

use rs_pass_vault::FileSecretKeyStore;

use crate::item_view::{FieldValue, ItemInput, Kind, SecretInput};
use crate::state::Session;

pub(crate) const PASSWORD: &str = "correct horse battery";
const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

pub(crate) fn session(dir: &tempfile::TempDir) -> Session {
    let keys = Box::new(FileSecretKeyStore::new(dir.path().join("keys")));
    Session::with_key_store(dir.path().join("vault.rspass"), keys)
}

fn secret(value: &str) -> SecretInput {
    serde_json::from_value(serde_json::Value::String(value.to_owned())).expect("string")
}

pub(crate) fn login(password: Option<&str>) -> ItemInput {
    let mut secrets = BTreeMap::new();
    if let Some(p) = password {
        secrets.insert("password".to_owned(), secret(p));
    }
    secrets.insert("totp".to_owned(), secret(SEED));
    ItemInput {
        kind: Kind::Login,
        title: "GitHub".to_owned(),
        tags: vec!["dev".to_owned()],
        favorite: false,
        notes: String::new(),
        fields: BTreeMap::from([
            ("username".to_owned(), FieldValue::Text("octo".to_owned())),
            (
                "urls".to_owned(),
                FieldValue::List(vec!["https://github.com".to_owned()]),
            ),
        ]),
        secrets,
        custom: vec![],
        hide_while_locked: None,
    }
}

/// In-process sync server on a SQLite file; stops with the runtime on drop.
pub(crate) struct Server {
    pub(crate) url: String,
    _runtime: tokio::runtime::Runtime,
}

pub(crate) fn server(dir: &tempfile::TempDir) -> Server {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let config = rs_pass_server::Config {
        database_url: dir.path().join("server.db").display().to_string(),
        ..rs_pass_server::Config::default()
    };
    runtime.spawn(rs_pass_server::serve(listener, config));
    Server {
        url,
        _runtime: runtime,
    }
}

pub(crate) fn personal(s: &Session) -> rs_pass_model::VaultId {
    s.with_vault(|v| Ok(v.id())).expect("unlocked")
}
