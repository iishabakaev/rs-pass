//! HOTP exchange retains the next counter and never consumes it.

use rs_pass_crypto::KdfParams;
use rs_pass_import_export::{
    Format, ImportOptions, WarningKind, export_csv, export_cxf, export_native, import,
};
use rs_pass_model::{CustomKind, ItemKind, Timestamp, VaultId};
use secrecy::SecretString;
use serde_json::json;

const URI: &str =
    "otpauth://hotp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=42&issuer=ACME";

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn hotp_import_and_exports_keep_counter_without_consumption() -> TestResult {
    let options = ImportOptions {
        vault_id: VaultId::from_bytes([3; 16]),
        now: Timestamp(5_000),
        password: None,
        keyfile: None,
    };
    let source = json!({"encrypted": false, "items": [{
        "type": 1, "name": "HOTP", "login": {"totp": URI}
    }]})
    .to_string();
    let imported = import(Format::BitwardenJson, source.as_bytes(), &options)?;
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    let item = imported.items.first().ok_or("missing item")?;
    let ItemKind::Login(login) = &item.kind else {
        return Err("not login".into());
    };
    assert_eq!(login.totp.as_ref().ok_or("missing HOTP")?.expose(), URI);

    let password = SecretString::from("export-password");
    let encrypted = export_native(
        &imported.items,
        &password,
        &KdfParams::insecure_for_tests(),
        options.now,
    )?;
    let restored = import(
        Format::RsPassNative,
        &encrypted,
        &ImportOptions {
            password: Some(&password),
            ..options
        },
    )?;
    let ItemKind::Login(login) = &restored.items.first().ok_or("missing item")?.kind else {
        return Err("not login".into());
    };
    assert_eq!(login.totp.as_ref().ok_or("missing HOTP")?.expose(), URI);
    let csv = export_csv(&imported.items)?;
    assert!(std::str::from_utf8(&csv)?.contains(URI));

    let cxf = export_cxf(&imported.items, options.now)?;
    assert!(matches!(
        cxf.warnings.first().map(|w| &w.kind),
        Some(WarningKind::TotpExportedAsCustomField { .. })
    ));
    let restored = import(Format::Cxf, &cxf.bytes, &options)?;
    assert!(
        restored
            .items
            .iter()
            .flat_map(|item| &item.custom)
            .any(|field| field.kind == CustomKind::Hidden && field.value.expose() == URI)
    );
    assert_eq!(
        rs_pass_otp::hotp_next(login.totp.as_ref().ok_or("missing HOTP")?)?
            .0
            .counter,
        42
    );
    Ok(())
}
