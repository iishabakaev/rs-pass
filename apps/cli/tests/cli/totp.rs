use predicates::prelude::*;

use crate::{Vault, bare};

/// RFC 6238 Appendix B, SHA-1, 8 digits: code `94287082` at T = 59.
const RFC: &str =
    "otpauth://totp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=ACME";

#[test]
fn uri_code_matches_rfc_vector() {
    bare()
        .args(["totp", RFC, "--at", "59"])
        .assert()
        .success()
        .stdout("94287082\n")
        .stderr(predicate::str::contains("1s remaining"));
}

/// `-` keeps the seed out of argv and shell history.
#[test]
fn totp_uri_from_stdin() {
    bare()
        .args(["--password-stdin", "totp", "-", "--at", "59"])
        .write_stdin(format!("{RFC}\n"))
        .assert()
        .success()
        .stdout("94287082\n");
}

#[test]
fn invalid_uri_error_hides_secret() {
    let uri = "otpauth://totp/x?secret=NOT*BASE32";
    bare()
        .args(["totp", uri])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("NOT*BASE32").not());
}

#[test]
fn stored_totp_item_gives_code() {
    let vault = Vault::init();
    vault
        .cmd(&["add", "totp", "--title", "ACME", "--otpauth", RFC], &[])
        .assert()
        .success();
    assert_eq!(
        vault.out(&["totp", "ACME", "--at", "59"], &[]),
        "94287082\n"
    );
    let shown = vault.out(&["get", "ACME"], &[]);
    assert!(shown.contains("alice") && !shown.contains("GEZDGNBV"));
}

#[test]
fn bare_base32_secret_is_stored_as_totp_uri() {
    let vault = Vault::init();
    vault
        .cmd(
            &[
                "add",
                "totp",
                "--title",
                "ACME",
                "--otpauth",
                "gezd gnbv gy3t qojq gezd gnbv gy3t qojq",
            ],
            &[],
        )
        .assert()
        .success();
    assert_eq!(vault.out(&["totp", "ACME", "--at", "59"], &[]), "287082\n");
}

/// `text` as a QR code PNG (8 px per module, quiet zone 4).
fn qr_png(text: &str) -> Vec<u8> {
    let code = qrcode::QrCode::new(text).expect("qr");
    let (modules, scale, quiet) = (code.width(), 8, 4);
    let side = (modules + 2 * quiet) * scale;
    let colors = code.to_colors();
    let grey: Vec<u8> = (0..side * side)
        .map(|i| {
            let (mx, my) = (
                (i % side / scale).wrapping_sub(quiet),
                (i / side / scale).wrapping_sub(quiet),
            );
            let dark = mx < modules
                && my < modules
                && colors.get(my * modules + mx) == Some(&qrcode::Color::Dark);
            if dark { 0 } else { 255 }
        })
        .collect();
    let mut out = Vec::new();
    let side = u32::try_from(side).expect("side");
    let mut encoder = png::Encoder::new(&mut out, side, side);
    encoder.set_color(png::ColorType::Grayscale);
    let mut writer = encoder.write_header().expect("header");
    writer.write_image_data(&grey).expect("image");
    writer.finish().expect("finish");
    out
}

#[test]
fn totp_item_from_a_qr_code_screenshot() {
    let vault = Vault::init();
    let png = vault.dir.path().join("qr.png");
    std::fs::write(&png, qr_png(RFC)).expect("png");
    let png = png.to_str().expect("utf-8 path");
    vault
        .cmd(
            &["add", "totp", "--title", "ACME", "--otpauth-qr", png],
            &[],
        )
        .assert()
        .success();
    assert_eq!(
        vault.out(&["totp", "ACME", "--at", "59"], &[]),
        "94287082\n"
    );
}
