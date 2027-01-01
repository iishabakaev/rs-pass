//! Secrets must not leave unzeroized copies in freed heap memory. Writing a service account
//! token (user keyset + device seed): no reallocation on the calling thread while it runs.
//! Joining from a pairing package: no block freed on the calling thread holds the Secret Key.

use base32ct::{Base32Unpadded, Encoding};
use rs_pass_crypto::{SigningKey, UserKeyset};
use rs_pass_heap_probe::{Counting, frees_copy_of, reallocs};
use rs_pass_model::{DeviceId, Timestamp, VaultId};
use rs_pass_sync_proto::{DeviceCert, DeviceLabel};
use rs_pass_vault::{Error, P2pSettings, PeerAddr, Result, ServiceAccount, Vault};
use secrecy::{ExposeSecret, SecretString};

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn cbor<E: std::fmt::Debug>(e: E) -> Error {
    Error::KeyStore(format!("{e:?}"))
}

/// A token as `create_service_account` writes it (wire: `service.rs` `TokenWire`).
fn token(vault: VaultId, token_user: [u8; 16]) -> Result<String> {
    let keyset = UserKeyset::generate()?;
    let device = SigningKey::generate()?;
    let (user_id, device_id) = ([3; 16], DeviceId::new_random());
    let cert = DeviceCert::issue_as(
        keyset.signing_key(),
        Some(user_id),
        device_id,
        &device.verifying_key(),
        Timestamp(1),
        DeviceLabel {
            name: None,
            platform: None,
        },
    )?
    .to_cbor()?;
    let mut e = minicbor::Encoder::new(Vec::new());
    e.map(7).map_err(cbor)?;
    e.u8(0).and_then(|e| e.bytes(&token_user)).map_err(cbor)?;
    e.u8(1)
        .and_then(|e| e.bytes(keyset.to_seeds().as_slice()))
        .map_err(cbor)?;
    e.u8(2).and_then(|e| e.encode(device_id)).map_err(cbor)?;
    e.u8(3)
        .and_then(|e| e.bytes(device.transport_seed().as_slice()))
        .map_err(cbor)?;
    e.u8(4)
        .and_then(|e| e.str("https://sync.test"))
        .map_err(cbor)?;
    e.u8(5).and_then(|e| e.encode(vec![vault])).map_err(cbor)?;
    e.u8(6).and_then(|e| e.bytes(&cert)).map_err(cbor)?;
    Ok(format!(
        "rsst1-{}",
        Base32Unpadded::encode_string(&e.into_writer())
    ))
}

#[test]
fn service_token_requires_the_member_named_in_its_device_certificate() -> Result<()> {
    let token = token(VaultId::new_random(), [4; 16])?;
    assert!(matches!(ServiceAccount::parse(&token), Err(Error::Format)));
    Ok(())
}

#[test]
fn service_token_is_written_without_reallocation() -> Result<()> {
    let vault = VaultId::new_random();
    let account = ServiceAccount::parse(&token(vault, [3; 16])?)?;
    let identity = account.member_key()?;
    let (token, moves) = reallocs(|| account.to_text());
    let token = token?;
    assert_eq!(moves, 0, "token buffers were reallocated");
    let back = ServiceAccount::parse(token.as_str())?;
    assert_eq!(back.vaults(), [vault]);
    assert_eq!(back.member_key()?.public, identity.public);
    let body = token.get(6..30).ok_or(Error::Format)?;
    assert!(!format!("{back:?}").contains(body));
    Ok(())
}

#[test]
fn joining_from_a_pairing_package_frees_no_copy_of_the_secret_key() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("correct horse");
    let (offering, kit) = Vault::create_for_tests(&dir.path().join("a.rspass"), &password)?;
    let package = offering.pairing_package(&kit.secret_key)?;
    let text = kit.secret_key.to_text();
    // Test key only: leaked so the allocator hook can borrow it without allocating.
    let watched: &'static [u8] = Box::leak(Box::from(text.expose_secret().as_bytes()));
    let offerer = PeerAddr {
        id: offering.p2p_id(),
        addrs: Vec::new(),
        relay: None,
    };
    let (joined, leaked) = frees_copy_of(watched, || {
        Vault::join_p2p(
            &package,
            offering.id(),
            offerer,
            &dir.path().join("b.rspass"),
            &password,
            &P2pSettings::default(),
        )
    });
    let (joined, key) = joined?;
    assert!(!leaked, "a freed block still held the Secret Key text");
    assert_eq!(joined.id(), offering.id());
    assert_eq!(key.to_text().expose_secret(), text.expose_secret());
    Ok(())
}
