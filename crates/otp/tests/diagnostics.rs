//! OTP setup keeps secret inputs and results out of exact diagnostic events.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use rs_pass_model::SecretText;
use rs_pass_otp::{Error, code, normalize, parse_uri};
use secrecy::ExposeSecret;
use tracing::Dispatch;

const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const ISSUER: &str = "Private OTP Issuer";
const ACCOUNT: &str = "private.otp.account@example.test";
const URI: &str = "otpauth://totp/Private:private.otp.account@example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=Private";
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn setup_preserves_labels_uris_and_codes_without_logging_them_or_code_refreshes() {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let normalized = tracing::dispatcher::with_default(&dispatch, || {
        let messy = SecretText::from(format!(" {}==== ", SEED.to_ascii_lowercase()));
        let normalized = normalize(&messy, Some(ISSUER), Some(ACCOUNT)).expect("normalize");
        let parsed = parse_uri(normalized.clone()).expect("parse normalized");
        assert_eq!(parsed.issuer.as_deref(), Some(ISSUER));
        assert_eq!(parsed.account.as_deref(), Some(ACCOUNT));
        assert_eq!(parsed.uri.expose(), normalized.expose());
        let generated = code(&normalized, 59).expect("code");
        assert_eq!(generated.value.expose_secret(), "287082");
        assert_eq!(generated.remaining_secs, 1);
        let original = normalize(&SecretText::from(format!(" {URI} ")), None, None)
            .expect("URI normalization");
        assert_eq!(original.expose(), URI);
        assert_eq!(
            parse_uri(original).expect("parse original").uri.expose(),
            URI
        );
        for seconds in [59, 60, 61] {
            let generated = code(&SecretText::from(URI.to_owned()), seconds).expect("refresh");
            if seconds == 59 {
                assert_eq!(generated.value.expose_secret(), "94287082");
                assert_eq!(generated.remaining_secs, 1);
            }
        }
        normalized
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("normalize", "started", None),
            ("normalize", "succeeded", None),
            ("parse_uri", "started", None),
            ("parse_uri", "succeeded", None),
            ("normalize", "started", None),
            ("normalize", "succeeded", None),
            ("parse_uri", "started", None),
            ("parse_uri", "succeeded", None),
        ],
    );
    assert_private(&text, &[normalized.expose(), "287082", "94287082"]);
}

#[test]
fn invalid_setup_retains_error_variants_without_logging_input_or_error_descriptions() {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let invalid_seed = format!("{ACCOUNT} not base32!");
    let invalid_uri = format!("otpauth://totp/{ACCOUNT}?secret=NOT*BASE32");
    tracing::dispatcher::with_default(&dispatch, || {
        assert!(matches!(
            normalize(
                &SecretText::from(invalid_seed.clone()),
                Some(ISSUER),
                Some(ACCOUNT)
            ),
            Err(Error::InvalidSecret)
        ));
        assert!(matches!(
            normalize(&SecretText::from(invalid_uri.clone()), None, None),
            Err(Error::InvalidUri)
        ));
        assert!(matches!(
            parse_uri(SecretText::from(invalid_uri.clone())),
            Err(Error::InvalidUri)
        ));
        // A failed direct generation call, like periodic refresh, must stay silent.
        assert!(matches!(
            code(&SecretText::from(invalid_uri.clone()), 59),
            Err(Error::InvalidUri)
        ));
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("normalize", "started", None),
            ("normalize", "failed", Some("invalid_secret")),
            ("normalize", "started", None),
            ("normalize", "failed", Some("invalid_uri")),
            ("parse_uri", "started", None),
            ("parse_uri", "failed", Some("invalid_uri")),
        ],
    );
    assert_private(&text, &[&invalid_seed, &invalid_uri]);
}

#[cfg(feature = "qr")]
#[test]
fn qr_reading_keeps_nested_validation_and_failures_without_images_or_decoded_text_in_events() {
    use rs_pass_otp::uri_from_qr_png;

    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let invalid_uri = format!("otpauth://totp/{ACCOUNT}?secret=NOT*BASE32");
    let other_text = format!("https://{ACCOUNT}/private-QR-data");
    tracing::dispatcher::with_default(&dispatch, || {
        assert_eq!(uri_from_qr_png(&qr_png(URI)).expect("QR URI").expose(), URI);
        for bytes in [
            ACCOUNT.as_bytes().to_vec(),
            qr_png(&other_text),
            qr_png(&invalid_uri),
        ] {
            assert!(matches!(uri_from_qr_png(&bytes), Err(Error::NoQrCode)));
        }
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("uri_from_qr_png", "started", None),
            ("normalize", "started", None),
            ("normalize", "succeeded", None),
            ("uri_from_qr_png", "succeeded", None),
            ("uri_from_qr_png", "started", None),
            ("uri_from_qr_png", "failed", Some("no_qr_code")),
            ("uri_from_qr_png", "started", None),
            ("uri_from_qr_png", "failed", Some("no_qr_code")),
            ("uri_from_qr_png", "started", None),
            ("normalize", "started", None),
            ("normalize", "failed", Some("invalid_uri")),
            ("uri_from_qr_png", "failed", Some("no_qr_code")),
        ],
    );
    assert_private(&text, &[&invalid_uri, &other_text]);
}

#[cfg(feature = "qr")]
fn qr_png(text: &str) -> Vec<u8> {
    let qr = qrcode::QrCode::new(text).expect("QR");
    let modules = qr.width();
    let side = (modules + 8) * 4;
    let colors = qr.to_colors();
    let mut pixels = Vec::with_capacity(side * side);
    for y in 0..side {
        for x in 0..side {
            let (mx, my) = ((x / 4).wrapping_sub(4), (y / 4).wrapping_sub(4));
            let dark = mx < modules
                && my < modules
                && colors.get(my * modules + mx) == Some(&qrcode::Color::Dark);
            pixels.push(if dark { 0 } else { 255 });
        }
    }
    let side = u32::try_from(side).expect("side");
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, side, side);
    encoder.set_color(png::ColorType::Grayscale);
    let mut writer = encoder.write_header().expect("header");
    writer.write_image_data(&pixels).expect("pixels");
    writer.finish().expect("PNG");
    bytes
}

fn assert_private(text: &str, extra: &[&str]) {
    for value in [
        SEED,
        ISSUER,
        ACCOUNT,
        URI,
        "invalid otpauth URI",
        "invalid TOTP secret: expected base32",
        "no QR code with an otpauth URI in the image",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    {
        assert!(!text.contains(value), "OTP data entered diagnostics");
    }
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log buffer").write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn dispatch(&self) -> Dispatch {
        let writer = self.clone();
        Dispatch::new(
            tracing_subscriber::fmt()
                .with_env_filter("off,rs_pass_otp=trace")
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 log")
    }
}

fn assert_events(text: &str, events: &[(&str, &str, Option<&str>)]) {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), events.len(), "{text}");
    for (line, (operation, outcome, cause)) in lines.iter().zip(events) {
        let (level, fields) = line
            .split_once("rs_pass_otp::operation_log: ")
            .expect("OTP target");
        assert_eq!(level.trim(), if cause.is_some() { "WARN" } else { "DEBUG" });
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        assert_eq!(
            fields,
            format!("OTP operation {outcome} operation=\"{operation}\"{suffix}")
        );
    }
}
