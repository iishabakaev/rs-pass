//! Secrets must not leave unzeroized copies in freed heap memory. A growing or shrinking
//! `Vec`/`String` reallocates and frees its old buffer without zeroizing it, so each secret
//! path here must run without any reallocation on the calling thread.

use rs_pass_crypto::signature_v2::{SignerId, SigningKey};
use rs_pass_crypto::{
    Aad, ItemKey, KdfParams, Kek, RecipientSecret, Result, Revision, Salt, SecretKey, SymmetricKey,
    UserKeyset, VaultKey, derive_kek, open, open_vault_key, seal, seal_vault_key, unwrap_key,
    wrap_key,
};
use rs_pass_heap_probe::{Counting, reallocs};
use secrecy::{ExposeSecret, SecretString};

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const REV: Revision = Revision {
    wall_ms: 1,
    counter: 0,
    device: [3; 16],
};

#[test]
fn open_and_unwrap_move_no_plaintext() -> Result<()> {
    let key = ItemKey::generate()?;
    let aad = Aad::item_secret(&[1; 16], &[2; 16], &REV);
    let blob = seal(&key, &[0xa5; 100], &aad)?;
    let (opened, moves) = reallocs(|| open(&key, &blob, &aad));
    assert_eq!(opened?.expose_secret(), [0xa5; 100].as_slice());
    assert_eq!(moves, 0, "open reallocated the plaintext");

    let vault = VaultKey::generate()?;
    let aad = Aad::item_key(&[1; 16], &[2; 16], &REV);
    let wrapped = wrap_key(&vault, &key, &aad)?;
    let (back, moves) = reallocs(|| unwrap_key::<ItemKey>(&vault, &wrapped, &aad));
    back?;
    assert_eq!(moves, 0, "unwrap_key reallocated the key");

    let signer = SignerId::Device([7; 16]);
    let kek = Kek::generate()?;
    let signing = SigningKey::generate(signer)?;
    let wrapped = signing.wrap(&kek)?;
    let (back, moves) = reallocs(|| SigningKey::unwrap(&kek, &wrapped, signer));
    assert_eq!(back?.verifying_key(), signing.verifying_key());
    assert_eq!(moves, 0, "v2 signing key unwrap reallocated the seeds");

    let member = UserKeyset::generate()?;
    let shared = seal_vault_key(&member.public_key()?, &vault, &[1; 16], &[3; 16])?;
    let (back, moves) = reallocs(|| open_vault_key(&member, &shared, &[1; 16], &[3; 16]));
    back?;
    assert_eq!(moves, 0, "HPKE open reallocated the vault key");
    Ok(())
}

#[test]
fn v2_recipient_wrap_and_open_keep_secret_buffers_fixed() -> Result<()> {
    let kek = Kek::generate()?;
    let recipient = RecipientSecret::generate()?;
    let (wrapped, moves) = reallocs(|| recipient.wrap(&kek, &[3; 16]));
    let wrapped = wrapped?;
    assert_eq!(moves, 0, "recipient wrap grew a buffer");
    let (reopened, moves) = reallocs(|| RecipientSecret::unwrap(&kek, &wrapped, &[3; 16]));
    let reopened = reopened?;
    assert_eq!(moves, 0, "recipient unwrap moved the seed");
    let public = recipient.public_key()?;
    assert_eq!(reopened.public_key()?, public);
    let shared = public.seal_vault_key(&VaultKey::generate()?, &[1; 16], &[3; 16])?;
    let (opened, moves) = reallocs(|| reopened.open_vault_key(&shared, &[1; 16], &[3; 16]));
    opened?;
    assert_eq!(moves, 0, "HPKE open moved the vault key");
    Ok(())
}

#[test]
fn secret_key_parse_moves_no_text() -> Result<()> {
    let key = SecretKey::generate()?;
    let text = key.to_text();
    let (parsed, moves) = reallocs(|| SecretKey::parse(text.expose_secret()));
    parsed?;
    assert_eq!(moves, 0, "Secret Key text was reallocated");
    Ok(())
}

#[test]
fn kdf_moves_no_normalized_password() -> Result<()> {
    // U+3333: 3 bytes in, 12 after NFKC (four chars, within the normalizer's inline buffer;
    // longer expansions spill there, inside `unicode-normalization`).
    let password = SecretString::from("\u{3333}".repeat(4));
    let (secret_key, salt) = (SecretKey::generate()?, Salt::generate()?);
    let params = KdfParams::insecure_for_tests();
    let (kek, moves) = reallocs(|| derive_kek(&password, &secret_key, &salt, &params));
    let _: Kek = kek?;
    assert_eq!(moves, 0, "normalized password was reallocated");
    Ok(())
}
