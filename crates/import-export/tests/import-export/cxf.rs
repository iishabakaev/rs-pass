//! CXF import/export: spec example (Appendix A of CXF v1.0 RD 2025-03-13), round trip of
//! every mapped item type, passkeys that still sign, malformed input.

mod examples;
mod limits;
mod round_trip;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rs_pass_import_export::{Error, Format, ImportOptions, Imported, import};
use rs_pass_model::{
    CustomField, CustomFieldId, CustomKind, Item, ItemId, ItemKind, Passkey, SecretText, SshKey,
    Timestamp, VaultId,
};
use rs_pass_passkey::{create, get, origin_of};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{HashAlg, LineEnding, PrivateKey};

pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(crate) const FIXTURE: &[u8] = include_bytes!("../fixtures/cxf.json");
pub(crate) const VAULT: VaultId = VaultId::from_bytes([3; 16]);
pub(crate) const TOTP_URI: &str = "otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60&issuer=ACME";

pub(crate) fn options() -> ImportOptions<'static> {
    ImportOptions {
        vault_id: VAULT,
        now: Timestamp(5_000),
        password: None,
        keyfile: None,
    }
}

pub(crate) fn run(bytes: &[u8]) -> Result<Imported, Error> {
    import(Format::Cxf, bytes, &options())
}

pub(crate) fn s(v: &str) -> SecretText {
    SecretText::from(v.to_owned())
}

pub(crate) fn base(title: &str, kind: ItemKind) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: VAULT,
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1_700_000_000_000),
        modified: Timestamp(1_700_000_100_000),
        kind,
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    }
}

pub(crate) fn field(
    label: &str,
    kind: CustomKind,
    value: &str,
    section: Option<&str>,
) -> CustomField {
    CustomField {
        label: label.into(),
        kind,
        value: s(value),
        section: section.map(str::to_owned),
        id: Some(CustomFieldId::new_random()),
    }
}

pub(crate) fn find<'a>(items: &'a [Item], title: &str) -> Result<&'a Item, String> {
    items
        .iter()
        .find(|i| i.title == title)
        .ok_or_else(|| format!("no item {title:?}"))
}

pub(crate) fn has_warning(imported: &Imported, item: &str, part: &str) -> bool {
    imported
        .warnings
        .iter()
        .any(|w| w.item == item && w.kind.to_string().contains(part))
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

pub(crate) fn unb64(v: &Value) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let s = v.as_str().ok_or("not a string")?;
    Ok(Base64UrlUnpadded::decode_vec(s).map_err(|e| e.to_string())?)
}

/// Public key of a P-256 PKCS#8 private key.
pub(crate) fn public_of(pkcs8: &[u8]) -> Result<VerifyingKey, Box<dyn std::error::Error>> {
    let info = sec1::pkcs8::PrivateKeyInfo::try_from(pkcs8).map_err(|e| e.to_string())?;
    let ec = sec1::EcPrivateKey::try_from(info.private_key).map_err(|e| e.to_string())?;
    Ok(*SigningKey::from_slice(ec.private_key)?.verifying_key())
}

/// Signs a `navigator.credentials.get` request with `passkey` and verifies it with `public`.
pub(crate) fn assert_signs(
    passkey: &mut Passkey,
    origin: &str,
    public: &VerifyingKey,
) -> TestResult {
    let request = json!({
        "challenge": b64(b"cxf-challenge"),
        "rpId": passkey.rp_id,
        "allowCredentials": [{"type": "public-key", "id": b64(&passkey.credential_id)}],
        "userVerification": "preferred",
    });
    let json = get(&origin_of(origin)?, &request.to_string(), passkey, true)?;
    let response: Value = serde_json::from_str(&json)?;
    let mut signed = unb64(&response["response"]["authenticatorData"])?;
    signed.extend(Sha256::digest(unb64(
        &response["response"]["clientDataJSON"],
    )?));
    let signature = Signature::from_der(&unb64(&response["response"]["signature"])?)?;
    public.verify(&signed, &signature)?;
    Ok(())
}

pub(crate) fn new_passkey(now: Timestamp) -> Result<Passkey, Box<dyn std::error::Error>> {
    let options = json!({
        "rp": {"name": "Example", "id": "example.com"},
        "user": {"id": b64(b"user-1"), "name": "alice@example.com", "displayName": "Alice"},
        "challenge": b64(b"registration"),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "authenticatorSelection": {"residentKey": "required"},
    });
    let origin = origin_of("https://login.example.com")?;
    Ok(create(&origin, &options.to_string(), &[], true, now)?.0)
}

pub(crate) fn ed25519_key(comment: &str) -> Result<SshKey, Box<dyn std::error::Error>> {
    let private = PrivateKey::new(
        KeypairData::from(Ed25519Keypair::from_seed(&[7; 32])),
        comment,
    )?;
    let public = private.public_key();
    Ok(SshKey {
        private_key: s(&private.to_openssh(LineEnding::LF)?),
        public_key: public.to_openssh()?,
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        algorithm: "ssh-ed25519".into(),
        passphrase: None,
        hosts: Vec::new(),
    })
}

pub(crate) fn fixture_key(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let fixture: Value = serde_json::from_slice(FIXTURE)?;
    fixture["accounts"][0]["items"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|i| i["credentials"].as_array().into_iter().flatten())
        .find_map(|c| c[name].as_str().map(str::to_owned))
        .ok_or_else(|| "fixture key missing".into())
}
