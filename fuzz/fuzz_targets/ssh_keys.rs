#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_pass_model::{Item, ItemId, ItemKind, SecretText, SshKey, Timestamp, VaultId};
use rs_pass_ssh_agent::{entry_for, private_key_for};

// SSH key items as imported: OpenSSH private / public text, optional passphrase.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (private, public) = text.split_once("\n\n").unwrap_or((text, text));
    let item = Item {
        id: ItemId::from_bytes([0; 16]),
        vault_id: VaultId::from_bytes([0; 16]),
        title: String::new(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(0),
        modified: Timestamp(0),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::SshKey(SshKey {
            private_key: SecretText::from(private.to_owned()),
            public_key: public.to_owned(),
            fingerprint: String::new(),
            algorithm: String::new(),
            passphrase: Some(SecretText::from("fuzz".to_owned())),
            hosts: vec!["*.example.com".to_owned()],
        }),
    };
    let _ = entry_for(&item);
    let _ = private_key_for(&item);
});
