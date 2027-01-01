//! `otpauth://` URI from a QR code screenshot.

use rs_pass_otp::{Error, uri_from_qr_png};

const URI: &str = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example";

/// `text` as a QR code PNG: 8 px per module, 4 modules of quiet zone, RGB.
fn qr_png(text: &str) -> Vec<u8> {
    let code = qrcode::QrCode::new(text).expect("qr");
    let modules = code.width();
    let (scale, quiet) = (8, 4);
    let side = (modules + 2 * quiet) * scale;
    let colors = code.to_colors();
    let mut rgb = Vec::with_capacity(side * side * 3);
    for y in 0..side {
        for x in 0..side {
            let (mx, my) = (
                (x / scale).wrapping_sub(quiet),
                (y / scale).wrapping_sub(quiet),
            );
            let dark = mx < modules
                && my < modules
                && colors.get(my * modules + mx) == Some(&qrcode::Color::Dark);
            rgb.extend_from_slice(if dark { &[0, 0, 0] } else { &[255, 255, 255] });
        }
    }
    let mut out = Vec::new();
    let side = u32::try_from(side).expect("side");
    let mut encoder = png::Encoder::new(&mut out, side, side);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().expect("header");
    writer.write_image_data(&rgb).expect("image");
    writer.finish().expect("finish");
    out
}

#[test]
fn reads_the_otpauth_uri_of_a_qr_screenshot() -> Result<(), Error> {
    assert_eq!(uri_from_qr_png(&qr_png(URI))?.expose(), URI);
    Ok(())
}

#[test]
fn other_codes_and_non_images_are_refused() {
    assert!(matches!(
        uri_from_qr_png(&qr_png("https://example.com")),
        Err(Error::NoQrCode)
    ));
    assert!(matches!(
        uri_from_qr_png(b"not a png"),
        Err(Error::NoQrCode)
    ));
}

#[test]
fn camera_setup_preserves_hotp_counter_and_requires_a_setup_uri() -> Result<(), Error> {
    use rs_pass_model::SecretText;
    use rs_pass_otp::uri_from_qr_text;

    let hotp = "otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=47";
    assert_eq!(
        uri_from_qr_text(&SecretText::from(hotp.to_owned()))?.expose(),
        hotp
    );
    for text in [
        "JBSWY3DPEHPK3PXP",
        "otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP",
    ] {
        assert!(matches!(
            uri_from_qr_text(&SecretText::from(text.to_owned())),
            Err(Error::NoQrCode)
        ));
    }
    Ok(())
}
