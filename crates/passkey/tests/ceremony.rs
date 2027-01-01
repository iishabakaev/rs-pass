//! Registration and assertion checked by an independent relying-party verifier: attestation
//! object and COSE key parsed with `ciborium`, ES256 verified with `p256`, hashes with `sha2`.

use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::Value;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use proptest::prelude::*;
use rs_pass_model::Timestamp;
use rs_pass_passkey::{
    Error, Origin, OsCreation, allowed_credential_ids, create, create_for_os, get,
    get_with_client_hash, origin_of, rp_id_for,
};
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const UP: u8 = 1;
const UV: u8 = 1 << 2;
const BE: u8 = 1 << 3;
const BS: u8 = 1 << 4;
const AT: u8 = 1 << 6;
/// rs-pass's provider id, fixed for good: sites map it to the name "rs-pass".
const AAGUID: u128 = 0x591c_26d4_8cb4_4009_a113_4d54_a4de_e2c1;

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(v: &Json) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let s = v.as_str().ok_or("not a string")?;
    Ok(Base64UrlUnpadded::decode_vec(s).map_err(|e| e.to_string())?)
}

fn creation(rp_id: Option<&str>, challenge: &[u8], user: &[u8], extra: &Json) -> String {
    let mut options = json!({
        "rp": {"name": "Example"},
        "user": {"id": b64(user), "name": "alice@example.com", "displayName": "Alice"},
        "challenge": b64(challenge),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}],
        "authenticatorSelection": {"residentKey": "required", "userVerification": "preferred"},
        "attestation": "none",
        "extensions": {"credProps": true},
    });
    if let Some(id) = rp_id {
        options["rp"]["id"] = json!(id);
    }
    merge(&mut options, extra);
    options.to_string()
}

fn request(rp_id: &str, challenge: &[u8], allow: &[&[u8]], extra: &Json) -> String {
    let allow: Vec<Json> = allow
        .iter()
        .map(|id| json!({"type": "public-key", "id": b64(id)}))
        .collect();
    let mut options = json!({
        "challenge": b64(challenge),
        "rpId": rp_id,
        "allowCredentials": allow,
        "userVerification": "preferred",
    });
    merge(&mut options, extra);
    options.to_string()
}

fn merge(into: &mut Json, extra: &Json) {
    if let (Some(into), Some(extra)) = (into.as_object_mut(), extra.as_object()) {
        into.extend(extra.clone());
    }
}

/// What the RP stores after verifying a registration.
struct Registered {
    key: VerifyingKey,
    credential_id: Vec<u8>,
    counter: u32,
}

struct AuthData {
    rp_id_hash: Vec<u8>,
    flags: u8,
    counter: u32,
    rest: Vec<u8>,
}

fn auth_data(bytes: &[u8]) -> Result<AuthData, Box<dyn std::error::Error>> {
    let rp_id_hash = bytes.get(..32).ok_or("short authData")?.to_vec();
    let flags = *bytes.get(32).ok_or("short authData")?;
    let counter = u32::from_be_bytes(bytes.get(33..37).ok_or("short authData")?.try_into()?);
    let rest = bytes.get(37..).ok_or("short authData")?.to_vec();
    Ok(AuthData {
        rp_id_hash,
        flags,
        counter,
        rest,
    })
}

fn check_client_data(
    response: &Json,
    ty: &str,
    challenge: &[u8],
    origin: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let raw = unb64(&response["response"]["clientDataJSON"])?;
    let data: Json = serde_json::from_slice(&raw)?;
    assert_eq!(data["type"], ty);
    assert_eq!(data["challenge"], b64(challenge));
    assert_eq!(data["origin"], origin);
    assert_eq!(data["crossOrigin"], false);
    Ok(Sha256::digest(&raw).to_vec())
}

fn map_get<'a>(map: &'a [(Value, Value)], key: &Value) -> Option<&'a Value> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn int(i: i64) -> Value {
    Value::Integer(i.into())
}

/// `WebAuthn` § 7.1 steps an RP runs on a `none` attestation.
fn verify_registration(
    json: &str,
    rp_id: &str,
    challenge: &[u8],
    origin: &str,
) -> Result<Registered, Box<dyn std::error::Error>> {
    let response: Json = serde_json::from_str(json)?;
    assert_eq!(response["type"], "public-key");
    assert_eq!(response["id"], response["rawId"]);
    assert_eq!(response["response"]["publicKeyAlgorithm"], -7);
    check_client_data(&response, "webauthn.create", challenge, origin)?;
    let (stored, flags) = verify_attestation(
        &unb64(&response["response"]["attestationObject"])?,
        rp_id,
        Some(&unb64(&response["response"]["authenticatorData"])?),
    )?;
    assert_eq!(flags & UP, UP);
    assert_eq!(stored.credential_id, unb64(&response["rawId"])?);
    Ok(stored)
}

/// `none` attestation object: authenticator data for `rp_id` (equal to `auth_data` if given)
/// with the attested ES256 key. Returns the key and the flags.
fn verify_attestation(
    object: &[u8],
    rp_id: &str,
    auth_data_field: Option<&[u8]>,
) -> Result<(Registered, u8), Box<dyn std::error::Error>> {
    let object: Value = ciborium::from_reader(object)?;
    let object = object.as_map().ok_or("attestationObject not a map")?;
    assert_eq!(
        map_get(object, &Value::Text("fmt".into())),
        Some(&Value::Text("none".into()))
    );
    assert_eq!(
        map_get(object, &Value::Text("attStmt".into())),
        Some(&Value::Map(Vec::new()))
    );
    let raw = map_get(object, &Value::Text("authData".into()))
        .and_then(Value::as_bytes)
        .ok_or("no authData")?;
    if let Some(field) = auth_data_field {
        assert_eq!(raw.as_slice(), field);
    }

    let data = auth_data(raw)?;
    assert_eq!(data.rp_id_hash, Sha256::digest(rp_id.as_bytes()).to_vec());
    assert_eq!(data.flags & (AT | BE | BS), AT | BE | BS);
    let aaguid = u128::from_be_bytes(data.rest.get(..16).ok_or("short")?.try_into()?);
    assert_eq!(aaguid, AAGUID);
    let id_len = usize::from(u16::from_be_bytes(
        data.rest.get(16..18).ok_or("short")?.try_into()?,
    ));
    let credential_id = data.rest.get(18..18 + id_len).ok_or("short")?.to_vec();

    let cose: Value = ciborium::from_reader(data.rest.get(18 + id_len..).ok_or("short")?)?;
    let cose = cose.as_map().ok_or("COSE key not a map")?;
    assert_eq!(map_get(cose, &int(1)), Some(&int(2)), "kty EC2");
    assert_eq!(map_get(cose, &int(3)), Some(&int(-7)), "alg ES256");
    assert_eq!(map_get(cose, &int(-1)), Some(&int(1)), "crv P-256");
    assert!(map_get(cose, &int(-4)).is_none(), "no private scalar");
    let mut sec1 = vec![4];
    for label in [-2, -3] {
        sec1.extend(
            map_get(cose, &int(label))
                .and_then(Value::as_bytes)
                .ok_or("no coordinate")?,
        );
    }
    let stored = Registered {
        key: VerifyingKey::from_sec1_bytes(&sec1)?,
        credential_id,
        counter: data.counter,
    };
    Ok((stored, data.flags))
}

/// `WebAuthn` § 7.2 steps, incl. step 21: a counter of 0 on both sides means "not
/// supported"; otherwise it must increase.
fn verify_assertion(
    json: &str,
    stored: &mut Registered,
    rp_id: &str,
    challenge: &[u8],
    origin: &str,
) -> Result<u8, Box<dyn std::error::Error>> {
    let response: Json = serde_json::from_str(json)?;
    assert_eq!(unb64(&response["rawId"])?, stored.credential_id);
    let client_hash = check_client_data(&response, "webauthn.get", challenge, origin)?;
    let raw = unb64(&response["response"]["authenticatorData"])?;
    let data = auth_data(&raw)?;
    assert_eq!(data.rp_id_hash, Sha256::digest(rp_id.as_bytes()).to_vec());
    assert_eq!(data.flags & UP, UP);
    let unsupported = data.counter == 0 && stored.counter == 0;
    assert!(
        unsupported || data.counter > stored.counter,
        "sign count must increase"
    );
    stored.counter = data.counter;

    let signature = Signature::from_der(&unb64(&response["response"]["signature"])?)?;
    let mut signed = raw;
    signed.extend(client_hash);
    stored.key.verify(&signed, &signature)?;
    Ok(data.flags)
}

fn origin() -> Result<Origin, Error> {
    origin_of("https://login.example.com/signin?next=/")
}

const ORIGIN: &str = "https://login.example.com";

#[test]
fn registration_and_assertions_verify_with_a_constant_zero_counter() -> TestResult {
    let origin = origin()?;
    let options = creation(
        Some("example.com"),
        b"registration-challenge",
        b"user-1",
        &json!({}),
    );
    let (passkey, json) = create(&origin, &options, &[], true, Timestamp(9))?;
    let response: Json = serde_json::from_str(&json)?;
    assert_eq!(response["clientExtensionResults"]["credProps"]["rk"], true);
    let mut stored = verify_registration(&json, "example.com", b"registration-challenge", ORIGIN)?;
    assert_eq!(stored.counter, 0);
    assert_eq!(
        (
            passkey.rp_id.as_str(),
            passkey.user_name.as_str(),
            passkey.user_handle.as_slice()
        ),
        ("example.com", "alice@example.com", &b"user-1"[..])
    );
    assert_eq!(passkey.credential_id, stored.credential_id);
    assert!(passkey.discoverable);
    assert_eq!((passkey.sign_count, passkey.created), (0, Timestamp(9)));

    for (round, challenge) in [b"first-assertion!", b"second-assertion"]
        .into_iter()
        .enumerate()
    {
        let req = request(
            "example.com",
            challenge,
            &[&passkey.credential_id],
            &json!({}),
        );
        let json = get(&origin, &req, &passkey, true)?;
        let flags = verify_assertion(&json, &mut stored, "example.com", challenge, ORIGIN)?;
        assert_eq!(flags & UV, UV);
        assert_eq!(
            (passkey.sign_count, round),
            (0, round),
            "counter stays 0 (not supported)"
        );
        let response: Json = serde_json::from_str(&json)?;
        assert_eq!(unb64(&response["response"]["userHandle"])?, b"user-1");
    }
    Ok(())
}

#[test]
fn discoverable_passkey_signs_with_empty_allow_list() -> TestResult {
    let origin = origin()?;
    let (passkey, json) = create(
        &origin,
        &creation(None, b"c", b"u", &json!({})),
        &[],
        true,
        Timestamp(1),
    )?;
    let mut stored = verify_registration(&json, "login.example.com", b"c", ORIGIN)?;
    let json = get(
        &origin,
        &request("login.example.com", b"c2", &[], &json!({})),
        &passkey,
        true,
    )?;
    verify_assertion(&json, &mut stored, "login.example.com", b"c2", ORIGIN)?;
    Ok(())
}

#[test]
fn non_discoverable_passkey_needs_allow_list() -> TestResult {
    let origin = origin()?;
    let selection = json!({"authenticatorSelection": {"residentKey": "discouraged"}});
    let (passkey, _) = create(
        &origin,
        &creation(None, b"c", b"u", &selection),
        &[],
        true,
        Timestamp(1),
    )?;
    assert!(!passkey.discoverable);
    let empty = request("login.example.com", b"c", &[], &json!({}));
    assert!(matches!(
        get(&origin, &empty, &passkey, true),
        Err(Error::NotFound)
    ));
    let other = request(
        "login.example.com",
        b"c",
        &[b"other-credential"],
        &json!({}),
    );
    assert!(matches!(
        get(&origin, &other, &passkey, true),
        Err(Error::NotFound)
    ));
    assert_eq!(passkey.sign_count, 0);
    Ok(())
}

#[test]
fn excluded_credential_fails_with_exists() -> TestResult {
    let origin = origin()?;
    let options = creation(Some("example.com"), b"c", b"u", &json!({}));
    let (existing, _) = create(&origin, &options, &[], true, Timestamp(1))?;
    let exclude =
        json!({"excludeCredentials": [{"type": "public-key", "id": b64(&existing.credential_id)}]});
    let again = creation(Some("example.com"), b"c", b"u", &exclude);
    assert!(matches!(
        create(&origin, &again, &[&existing], true, Timestamp(2)),
        Err(Error::Exists)
    ));
    // Same id, but stored for another RP: not excluded.
    let mut elsewhere = existing.clone();
    elsewhere.rp_id = "other.example".into();
    assert!(create(&origin, &again, &[&elsewhere], true, Timestamp(2)).is_ok());
    Ok(())
}

#[test]
fn rp_id_must_fit_origin() -> TestResult {
    let origin = origin()?;
    for rp in [
        "com",
        "evil.com",
        "other.example.com",
        "ample.com",
        "example.com.evil.net",
    ] {
        let options = creation(Some(rp), b"c", b"u", &json!({}));
        assert!(
            matches!(
                create(&origin, &options, &[], true, Timestamp(1)),
                Err(Error::UrlMismatch)
            ),
            "{rp}"
        );
        assert!(
            matches!(rp_id_for(&origin, &options), Err(Error::UrlMismatch)),
            "{rp}"
        );
    }
    let (passkey, _) = create(
        &origin,
        &creation(Some("example.com"), b"c", b"u", &json!({})),
        &[],
        true,
        Timestamp(1),
    )?;
    let foreign = request("evil.com", b"c", &[], &json!({}));
    assert!(matches!(
        get(&origin, &foreign, &passkey, true),
        Err(Error::UrlMismatch)
    ));
    let narrower = request(
        "login.example.com",
        b"c",
        &[&passkey.credential_id.clone()],
        &json!({}),
    );
    assert!(matches!(
        get(&origin, &narrower, &passkey, true),
        Err(Error::NotFound)
    ));

    let ip = origin_of("http://127.0.0.1:8080/")?;
    let options = creation(None, b"c", b"u", &json!({}));
    assert_eq!(
        create(&ip, &options, &[], true, Timestamp(1))?.0.rp_id,
        "127.0.0.1"
    );
    let options = creation(Some("0.0.1"), b"c", b"u", &json!({}));
    assert!(matches!(
        create(&ip, &options, &[], true, Timestamp(1)),
        Err(Error::UrlMismatch)
    ));
    Ok(())
}

#[test]
fn sites_register_and_verify_ed25519_with_their_preferred_cose_label() -> TestResult {
    use ed25519_dalek::pkcs8::DecodePublicKey as _;
    let origin = origin()?;
    for label in [-8, -19] {
        let offered = json!({"pubKeyCredParams": [
            {"type": "public-key", "alg": -257},
            {"type": "public-key", "alg": label},
            {"type": "public-key", "alg": -7},
        ]});
        let options = creation(Some("example.com"), b"create", b"account", &offered);
        let (key, registration) = create(&origin, &options, &[], true, Timestamp(1))?;
        let registration: Json = serde_json::from_str(&registration)?;
        let response = &registration["response"];
        assert_eq!(response["publicKeyAlgorithm"], label);
        let public =
            ed25519_dalek::VerifyingKey::from_public_key_der(&unb64(&response["publicKey"])?)?;
        let auth = auth_data(&unb64(&response["authenticatorData"])?)?;
        let cose: Value = ciborium::from_reader(&auth.rest[18 + key.credential_id.len()..])?;
        let cose = cose.as_map().ok_or("invalid COSE public key")?;
        assert_eq!(map_get(cose, &int(1)), Some(&int(1)), "OKP");
        assert_eq!(map_get(cose, &int(3)), Some(&int(label)));
        assert_eq!(map_get(cose, &int(-1)), Some(&int(6)), "Ed25519");
        assert_eq!(
            map_get(cose, &int(-2)),
            Some(&Value::Bytes(public.to_bytes().to_vec()))
        );
        assert!(map_get(cose, &int(-4)).is_none());
        let bytes = minicbor::to_vec(&key)?;
        let restored = minicbor::decode(&bytes)?;
        let challenge = b"assertion";
        let req = request("example.com", challenge, &[], &json!({}));
        let assertion: Json = serde_json::from_str(&get(&origin, &req, &restored, true)?)?;
        let mut signed = unb64(&assertion["response"]["authenticatorData"])?;
        signed.extend(check_client_data(
            &assertion,
            "webauthn.get",
            challenge,
            ORIGIN,
        )?);
        let signature =
            ed25519_dalek::Signature::from_slice(&unb64(&assertion["response"]["signature"])?)?;
        public.verify_strict(&signed, &signature)?;
    }
    Ok(())
}

#[test]
fn algorithm_and_verification_requirements_are_enforced() -> TestResult {
    let origin = origin()?;
    let rsa_only = json!({"pubKeyCredParams": [{"type": "public-key", "alg": -257}]});
    let options = creation(None, b"c", b"u", &rsa_only);
    assert!(matches!(
        create(&origin, &options, &[], true, Timestamp(1)),
        Err(Error::Unsupported)
    ));
    let unknown = json!({"pubKeyCredParams": [{"type": "public-key", "alg": 1_234_567}]});
    let options = creation(None, b"c", b"u", &unknown);
    assert!(matches!(
        create(&origin, &options, &[], true, Timestamp(1)),
        Err(Error::Unsupported)
    ));
    let any = creation(None, b"c", b"u", &json!({"pubKeyCredParams": []}));
    assert!(create(&origin, &any, &[], true, Timestamp(1)).is_ok());

    let required = json!({"authenticatorSelection": {"userVerification": "required"}});
    let options = creation(None, b"c", b"u", &required);
    assert!(matches!(
        create(&origin, &options, &[], false, Timestamp(1)),
        Err(Error::UserVerification)
    ));

    let (passkey, json) = create(
        &origin,
        &creation(None, b"c", b"u", &json!({})),
        &[],
        false,
        Timestamp(1),
    )?;
    let mut stored = verify_registration(&json, "login.example.com", b"c", ORIGIN)?;
    let req = request(
        "login.example.com",
        b"c",
        &[&passkey.credential_id.clone()],
        &json!({}),
    );
    let flags = verify_assertion(
        &get(&origin, &req, &passkey, false)?,
        &mut stored,
        "login.example.com",
        b"c",
        ORIGIN,
    )?;
    assert_eq!(flags & UV, 0, "UV only when verified");
    let strict = request(
        "login.example.com",
        b"c",
        &[&passkey.credential_id.clone()],
        &json!({"userVerification": "required"}),
    );
    assert!(matches!(
        get(&origin, &strict, &passkey, false),
        Err(Error::UserVerification)
    ));
    Ok(())
}

#[test]
fn malformed_options_are_invalid() -> TestResult {
    let origin = origin()?;
    for options in ["", "{}", "[]", r#"{"rp":{"name":"x"},"challenge":"!!"}"#] {
        assert!(
            matches!(
                create(&origin, options, &[], true, Timestamp(1)),
                Err(Error::Invalid(_))
            ),
            "{options}"
        );
    }
    let empty_user = creation(None, b"c", b"", &json!({}));
    assert!(matches!(
        create(&origin, &empty_user, &[], true, Timestamp(1)),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        allowed_credential_ids(&request("example.com", b"c", &[b"one", b"two"], &json!({})))?,
        [b"one".to_vec(), b"two".to_vec()]
    );
    Ok(())
}

#[test]
fn debug_never_shows_private_key() -> TestResult {
    let (passkey, _) = create(
        &origin()?,
        &creation(None, b"c", b"u", &json!({})),
        &[],
        true,
        Timestamp(1),
    )?;
    let debug = format!("{passkey:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(&format!("{:?}", passkey.private_key.expose())));
    Ok(())
}

/// Shape the extension relays to the page (`browser-extension.md` § Passkeys).
#[test]
fn responses_have_the_json_shape_the_extension_expects() -> TestResult {
    let origin = origin()?;
    let options = creation(None, b"c", b"u", &json!({"extensions": {}}));
    let (passkey, json) = create(&origin, &options, &[], true, Timestamp(1))?;
    let reg: Json = serde_json::from_str(&json)?;
    assert_eq!(reg["type"], "public-key");
    assert_eq!(reg["authenticatorAttachment"], "platform");
    assert_eq!(reg["clientExtensionResults"], json!({}));
    assert_eq!(reg["response"]["transports"], json!(["internal"]));
    assert_eq!(reg["response"]["publicKeyAlgorithm"], -7);
    let mut b64_fields = vec![&reg["id"], &reg["rawId"]];
    for key in [
        "clientDataJSON",
        "attestationObject",
        "authenticatorData",
        "publicKey",
    ] {
        b64_fields.push(&reg["response"][key]);
    }
    let req = request("login.example.com", b"c", &[], &json!({}));
    let auth: Json = serde_json::from_str(&get(&origin, &req, &passkey, true)?)?;
    assert_eq!(auth["clientExtensionResults"], json!({}));
    for key in [
        "clientDataJSON",
        "authenticatorData",
        "signature",
        "userHandle",
    ] {
        b64_fields.push(&auth["response"][key]);
    }
    for value in b64_fields {
        let s = value.as_str().ok_or("missing field")?;
        assert!(
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "not unpadded base64url: {s}"
        );
        assert_ne!(unb64(value)?, Vec::<u8>::new());
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn any_challenge_and_user_round_trips(
        challenge in prop::collection::vec(any::<u8>(), 16..64),
        user in prop::collection::vec(any::<u8>(), 1..=64),
        sub in "[a-z][a-z0-9]{0,8}",
    ) {
        let origin = origin_of(&format!("https://{sub}.example.co.uk/")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let page = origin.as_str().to_owned();
        let run = || -> Result<(), Box<dyn std::error::Error>> {
            let (passkey, json) = create(&origin, &creation(Some("example.co.uk"), &challenge, &user, &json!({})), &[], true, Timestamp(1))?;
            let mut stored = verify_registration(&json, "example.co.uk", &challenge, &page)?;
            let id = passkey.credential_id.clone();
            let json = get(&origin, &request("example.co.uk", &challenge, &[&id], &json!({})), &passkey, true)?;
            verify_assertion(&json, &mut stored, "example.co.uk", &challenge, &page)?;
            assert_eq!(passkey.user_handle, user);
            Ok(())
        };
        run().map_err(|e| TestCaseError::fail(e.to_string()))?;
    }
}

#[test]
fn client_hash_assertion_verifies_and_checks_rp_and_hash() -> TestResult {
    let options = creation(
        Some("example.com"),
        b"registration-challenge",
        b"user-1",
        &json!({}),
    );
    let (passkey, json) = create(&origin()?, &options, &[], true, Timestamp(1))?;
    let stored = verify_registration(&json, "example.com", b"registration-challenge", ORIGIN)?;
    let hash = Sha256::digest(b"os-built clientDataJSON");
    for (verified, uv) in [(true, UV), (false, 0)] {
        let out = get_with_client_hash("example.com", &hash, &passkey, verified)?;
        assert_eq!(out.credential_id, stored.credential_id);
        assert_eq!(out.user_handle, b"user-1");
        let data = auth_data(&out.authenticator_data)?;
        assert_eq!(data.rp_id_hash, Sha256::digest(b"example.com").to_vec());
        assert_eq!(data.flags, UP | BE | BS | uv);
        assert_eq!(data.counter, 0);
        let mut signed = out.authenticator_data.clone();
        signed.extend_from_slice(&hash);
        stored
            .key
            .verify(&signed, &Signature::from_der(&out.signature)?)?;
    }
    assert!(matches!(
        get_with_client_hash("other.com", &hash, &passkey, true),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        get_with_client_hash("example.com", &hash[..31], &passkey, true),
        Err(Error::Invalid(_))
    ));
    Ok(())
}

#[test]
fn os_creation_registers_a_passkey_that_signs_and_honours_the_request() -> TestResult {
    let excluded = vec![b"other-credential".to_vec()];
    let request = OsCreation {
        rp_id: "example.com",
        user_handle: b"user-1",
        user_name: "alice@example.com",
        algorithms: &[-7, -8],
        excluded: &excluded,
        user_verification_required: false,
        user_present: true,
        user_verified: true,
    };
    let (passkey, out) = create_for_os(&request, &[], Timestamp(1))?;
    let (stored, flags) = verify_attestation(&out.attestation_object, "example.com", None)?;
    assert_eq!(flags, UP | UV | BE | BS | AT);
    assert_eq!(stored.credential_id, out.credential_id);
    assert_eq!(passkey.credential_id, out.credential_id);
    assert!(passkey.discoverable);
    assert_eq!(passkey.user_handle, b"user-1");

    let hash = Sha256::digest(b"os-built clientDataJSON");
    let assertion = get_with_client_hash("example.com", &hash, &passkey, true)?;
    let mut signed = assertion.authenticator_data.clone();
    signed.extend_from_slice(&hash);
    stored
        .key
        .verify(&signed, &Signature::from_der(&assertion.signature)?)?;

    // Conditional create (passkey upgrade): no user present or verified now.
    let upgrade = OsCreation {
        user_present: false,
        ..request
    };
    let (_, out) = create_for_os(&upgrade, &[], Timestamp(1))?;
    let (_, flags) = verify_attestation(&out.attestation_object, "example.com", None)?;
    assert_eq!(flags, BE | BS | AT);
    let required = OsCreation {
        user_verification_required: true,
        ..upgrade
    };
    assert!(matches!(
        create_for_os(&required, &[], Timestamp(1)),
        Err(Error::UserVerification)
    ));

    let held = OsCreation {
        excluded: std::slice::from_ref(&passkey.credential_id),
        ..request
    };
    assert!(matches!(
        create_for_os(&held, &[&passkey], Timestamp(1)),
        Err(Error::Exists)
    ));
    let rs256_only = OsCreation {
        algorithms: &[-257],
        ..request
    };
    assert!(matches!(
        create_for_os(&rs256_only, &[], Timestamp(1)),
        Err(Error::Unsupported)
    ));
    Ok(())
}

#[test]
fn embedded_assertions_sign_the_browser_supplied_top_origin() -> TestResult {
    let origin = origin()?;
    let options = creation(Some("example.com"), b"create", b"alice", &json!({}));
    let (key, json) = create(&origin, &options, &[], true, Timestamp(1))?;
    let stored = verify_registration(&json, "example.com", b"create", ORIGIN)?;
    for top in ["https://shop.test", ORIGIN] {
        // The outermost site can match the leaf while an intermediate frame does not.
        let frame = origin.clone().with_top_origin(top)?;
        let options = request("example.com", b"frame", &[], &json!({}));
        let response: Json = serde_json::from_str(&get(&frame, &options, &key, true)?)?;
        let raw = unb64(&response["response"]["clientDataJSON"])?;
        let data: Json = serde_json::from_slice(&raw)?;
        assert_eq!(data["origin"], ORIGIN);
        assert_eq!(data["topOrigin"], top);
        assert_eq!(data["crossOrigin"], true);
        let signature = Signature::from_der(&unb64(&response["response"]["signature"])?)?;
        let mut signed = unb64(&response["response"]["authenticatorData"])?;
        signed.extend(Sha256::digest(&raw));
        stored.key.verify(&signed, &signature)?;
    }
    assert!(origin.with_top_origin("http://insecure.test").is_err());
    Ok(())
}
