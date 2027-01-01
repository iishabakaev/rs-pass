//! Envelope versions (`docs/tech/formats.md`): newer versions and kinds are refused as
//! `NewerFormat`, never as malformed; unknown map fields are ignored.

use rs_pass_crypto::SigningKey;
use rs_pass_model::{DeviceId, Hlc, Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_sync_proto::{Error, ItemState, Result, Stamp, log_header, read_log};

fn note() -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: VaultId::new_random(),
        title: "n".into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(0),
        modified: Timestamp(0),
        kind: ItemKind::Note(Note {
            body: SecretText::from("b".to_owned()),
        }),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    }
}

#[test]
fn newer_log_header_is_newer_format() -> Result<()> {
    let key = SigningKey::generate()?.verifying_key();
    let mut log = log_header().to_vec();
    if let Some(v) = log.get_mut(4) {
        *v = 3; // Full logs use version 1 and compacted logs use version 2.
    }
    let read = read_log(
        &log,
        &key,
        VaultId::new_random(),
        DeviceId::new_random(),
        None,
    );
    assert!(matches!(read, Err(Error::NewerFormat("log"))));
    let read = read_log(
        b"XXXX\x01",
        &key,
        VaultId::new_random(),
        DeviceId::new_random(),
        None,
    );
    assert!(matches!(read, Err(Error::Format { .. })));
    Ok(())
}

#[test]
fn newer_item_state_is_refused_not_rewritten() -> Result<()> {
    let item = note();
    let (index, _) = item.split();
    let stamp = Stamp {
        hlc: Hlc::new(1, 0),
        device: DeviceId::new_random(),
    };
    let mut state = ItemState::new(item, stamp);
    let bytes = state.to_cbor()?;
    assert!(ItemState::from_cbor(&bytes, &index).is_ok());
    state.format = Some(4); // Version 3 carries HOTP authority state.
    let bytes = state.to_cbor()?;
    assert!(matches!(
        ItemState::from_cbor(&bytes, &index),
        Err(Error::NewerFormat("item state"))
    ));
    Ok(())
}
