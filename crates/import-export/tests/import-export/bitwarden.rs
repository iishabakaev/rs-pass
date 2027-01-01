//! Bitwarden JSON passkeys (`login.fido2Credentials`): imported keys still sign.

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rs_pass_import_export::{Format, ImportOptions, Imported, WarningKind, import};
use rs_pass_model::{ItemKind, Login, Passkey, Timestamp, VaultId};
use rs_pass_passkey::{create, get, origin_of};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const GUID: &str = "5f3c1a2b-9d4e-4f60-8a71-0b2c3d4e5f60";

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(v: &Value) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let s = v.as_str().ok_or("not a string")?;
    Ok(Base64UrlUnpadded::decode_vec(s).map_err(|e| e.to_string())?)
}

/// A fresh P-256 passkey, generated as the browser extension does.
fn generated() -> Result<Passkey, Box<dyn std::error::Error>> {
    let options = json!({
        "rp": {"name": "Example", "id": "example.com"},
        "user": {"id": b64url(b"user-1"), "name": "alice@example.com", "displayName": "Alice"},
        "challenge": b64url(b"registration"),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
    });
    let origin = origin_of("https://example.com")?;
    Ok(create(&origin, &options.to_string(), &[], true, Timestamp(1))?.0)
}

fn public_of(pkcs8: &[u8]) -> Result<VerifyingKey, Box<dyn std::error::Error>> {
    let info = sec1::pkcs8::PrivateKeyInfo::try_from(pkcs8).map_err(|e| e.to_string())?;
    let ec = sec1::EcPrivateKey::try_from(info.private_key).map_err(|e| e.to_string())?;
    Ok(*SigningKey::from_slice(ec.private_key)?.verifying_key())
}

/// `Fido2CredentialExport` as Bitwarden writes it: every value a string.
fn credential(id: &str, key_value: &str, user_handle: Option<&str>, curve: &str) -> Value {
    json!({
        "credentialId": id, "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": curve,
        "keyValue": key_value, "rpId": "example.com", "userHandle": user_handle,
        "userName": "alice@example.com", "counter": "7", "rpName": "Example",
        "userDisplayName": "Alice", "discoverable": "true",
        "creationDate": "2024-03-01T12:00:00.000Z",
    })
}

fn run(credentials: &[Value]) -> Result<Imported, Box<dyn std::error::Error>> {
    let export = json!({
        "encrypted": false,
        "items": [{
            "id": "i1", "type": 1, "name": "Example", "favorite": false,
            "login": {
                "uris": [{"match": null, "uri": "https://example.com"}],
                "username": "alice@example.com", "password": "hunter2", "totp": null,
                "fido2Credentials": credentials,
            },
            "creationDate": "2024-01-01T00:00:00.000Z",
        }],
    });
    let options = ImportOptions {
        vault_id: VaultId::from_bytes([3; 16]),
        now: Timestamp(5_000),
        password: None,
        keyfile: None,
    };
    Ok(import(
        Format::BitwardenJson,
        export.to_string().as_bytes(),
        &options,
    )?)
}

fn login(imported: &Imported) -> Result<&Login, &'static str> {
    match imported.items.first().map(|i| &i.kind) {
        Some(ItemKind::Login(l)) => Ok(l),
        _ => Err("no login"),
    }
}

fn assert_signs(passkey: &Passkey, public: &VerifyingKey) -> TestResult {
    let request = json!({
        "challenge": b64url(b"bitwarden-challenge"),
        "rpId": passkey.rp_id,
        "allowCredentials": [{"type": "public-key", "id": b64url(&passkey.credential_id)}],
    });
    let origin = origin_of("https://example.com")?;
    let response: Value =
        serde_json::from_str(&get(&origin, &request.to_string(), passkey, true)?)?;
    let mut signed = unb64(&response["response"]["authenticatorData"])?;
    signed.extend(Sha256::digest(unb64(
        &response["response"]["clientDataJSON"],
    )?));
    let signature = Signature::from_der(&unb64(&response["response"]["signature"])?)?;
    public.verify(&signed, &signature)?;
    Ok(())
}

#[test]
fn ed25519_import_checks_the_declared_curve_and_preserves_the_key_through_cxf() -> TestResult {
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    let signer = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
    let der = signer.to_pkcs8_der()?;
    let mut source = credential(GUID, &b64url(der.as_bytes()), None, "Ed25519");
    let incompatible = run(std::slice::from_ref(&source))?;
    assert!(login(&incompatible)?.passkeys.is_empty());
    assert!(
        incompatible
            .warnings
            .iter()
            .any(|w| w.kind == WarningKind::PasskeyUnsupported)
    );
    source["keyAlgorithm"] = json!("EdDSA");
    source["counter"] = json!("0");
    let imported = run(&[source])?;
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    let exported = rs_pass_import_export::export_cxf(&imported.items, Timestamp(2))?;
    let restored = super::cxf::run(&exported.bytes)?;
    let [key] = login(&restored)?.passkeys.as_slice() else {
        return Err("missing Ed25519 key".into());
    };
    let hash = [9; 32];
    let assertion = rs_pass_passkey::get_with_client_hash("example.com", &hash, key, true)?;
    let mut message = assertion.authenticator_data;
    message.extend_from_slice(&hash);
    signer.verifying_key().verify_strict(
        &message,
        &ed25519_dalek::Signature::from_slice(&assertion.signature)?,
    )?;
    Ok(())
}

#[test]
fn guid_credential_imports_with_its_fields_and_signs() -> TestResult {
    let source = generated()?;
    let key = Base64::encode_string(source.private_key.expose());
    let imported = run(&[credential(GUID, &key, Some(&b64url(b"user-1")), "P-256")])?;
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    let l = login(&imported)?;
    assert_eq!(
        l.password.as_ref().map(rs_pass_model::SecretText::expose),
        Some("hunter2")
    );
    let [p] = l.passkeys.as_slice() else {
        return Err("expected one passkey".into());
    };
    assert_eq!(
        p.credential_id,
        [
            0x5f, 0x3c, 0x1a, 0x2b, 0x9d, 0x4e, 0x4f, 0x60, 0x8a, 0x71, 0x0b, 0x2c, 0x3d, 0x4e,
            0x5f, 0x60
        ]
    );
    assert_eq!(p.rp_id, "example.com");
    assert_eq!(p.user_handle, b"user-1");
    assert_eq!(p.user_name, "alice@example.com");
    assert_eq!(p.user_display_name.as_deref(), Some("Alice"));
    assert_eq!(p.private_key.expose(), source.private_key.expose());
    assert_eq!(p.sign_count, 7);
    assert!(p.discoverable);
    assert_eq!(p.created, Timestamp(1_709_294_400_000));
    assert_signs(p, &public_of(source.private_key.expose())?)
}

#[test]
fn b64_credential_id_and_missing_user_handle_import() -> TestResult {
    let source = generated()?;
    let id = [0xfb_u8, 0xff, 1, 2, 3];
    let mut c = credential(
        &format!("b64.{}", b64url(&id)),
        &b64url(source.private_key.expose()),
        None,
        "P-256",
    );
    c["discoverable"] = json!("false");
    c["counter"] = json!("");
    c["creationDate"] = Value::Null;
    let imported = run(&[c])?;
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    let [p] = login(&imported)?.passkeys.as_slice() else {
        return Err("expected one passkey".into());
    };
    assert_eq!(p.credential_id, id);
    assert_eq!(p.user_handle, b"");
    assert!(!p.discoverable);
    assert_eq!(p.sign_count, 0);
    assert_eq!(p.created, Timestamp(1_704_067_200_000));
    assert_signs(p, &public_of(source.private_key.expose())?)
}

#[test]
fn unusable_credentials_are_skipped_with_a_warning_and_the_login_kept() -> TestResult {
    let source = generated()?;
    let key = b64url(source.private_key.expose());
    let imported = run(&[
        credential(GUID, &key, None, "P-384"),
        credential(GUID, "bm90IGEga2V5", None, "P-256"),
        credential("not-a-guid", &key, None, "P-256"),
        credential(GUID, &key, None, "P-256"),
    ])?;
    let l = login(&imported)?;
    assert_eq!(l.passkeys.len(), 1);
    assert_eq!(l.username.as_deref(), Some("alice@example.com"));
    assert_eq!(imported.warnings.len(), 3);
    assert!(
        imported
            .warnings
            .iter()
            .all(|w| w.item == "Example" && w.kind == WarningKind::PasskeyUnsupported)
    );
    Ok(())
}
