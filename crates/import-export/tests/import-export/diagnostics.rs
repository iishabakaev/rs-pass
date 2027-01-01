use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use rs_pass_crypto::KdfParams;
use rs_pass_import_export::{
    Error, Format, ImportOptions, Result, export_csv, export_cxf, export_native, export_passkeys,
    import,
};
use rs_pass_model::{ItemKind, Timestamp, VaultId};
use secrecy::SecretString;
use tracing::Dispatch;

const SOURCE: &[u8] = br#"{"items":[{"type":1,"name":"private-title","notes":"private-notes","fields":[{"name":"private-label","value":"private-custom","type":1}],"login":{"username":"private-user","password":"private-password","uris":[{"uri":"https://private.example/path","match":3}]}},{"type":99,"name":"private-warning-title"}]}"#;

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
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 logs")
    }
}

fn options(password: Option<&SecretString>) -> ImportOptions<'_> {
    ImportOptions {
        vault_id: VaultId::from_bytes([73; 16]),
        now: Timestamp(1000),
        password,
        keyfile: Some(b"private-keyfile"),
    }
}

fn assert_private(logged: &str) {
    for private in [
        "private-",
        "private.example",
        &options(None).vault_id.to_string(),
    ] {
        assert!(
            !logged.contains(private),
            "protected fixture entered the log"
        );
    }
}

fn assert_pair(logged: &str, operation: &str, format: Format) {
    let lines: Vec<_> = logged
        .lines()
        .filter(|l| {
            l.contains("rs_pass_import_export")
                && l.contains(&format!("operation=\"{operation}\""))
                && l.contains(&format!("format={format:?}"))
        })
        .collect();
    assert_eq!(lines.len(), 2, "one start and one outcome: {lines:?}");
    assert!(lines.iter().all(|l| l.contains("DEBUG")));
    assert!(lines.iter().any(|l| l.contains("conversion started")));
    assert!(lines.iter().any(|l| l.contains("conversion succeeded")));
}

#[test]
fn conversions_log_outcomes_without_items_credentials_or_warning_details() -> Result<()> {
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        let password = SecretString::from("private-export-password");
        let opts = options(Some(&password));
        let source = import(Format::BitwardenJson, SOURCE, &opts)?;
        assert_eq!(source.items.len(), 1);
        assert_eq!(source.warnings.len(), 1);
        let csv = export_csv(&source.items)?;
        let cxf = export_cxf(&source.items, opts.now)?;
        assert_eq!(cxf.warnings.len(), 1);
        let (_, passkeys) = export_passkeys(&source.items, opts.now)?;
        assert_eq!(passkeys, 0);
        let native = export_native(
            &source.items,
            &password,
            &KdfParams::insecure_for_tests(),
            opts.now,
        )?;
        for (format, bytes) in [
            (Format::RsPassCsv, csv.as_slice()),
            (Format::Cxf, cxf.bytes.as_slice()),
            (Format::RsPassNative, native.as_slice()),
        ] {
            let back = import(format, bytes, &opts)?;
            let [item] = back.items.as_slice() else {
                panic!("one exported item expected");
            };
            assert_eq!(item.title, "private-title");
            let ItemKind::Login(login) = &item.kind else {
                panic!("login expected");
            };
            assert_eq!(
                login
                    .password
                    .as_ref()
                    .map(rs_pass_model::SecretText::expose),
                Some("private-password")
            );
        }
        Ok::<_, Error>(())
    })?;
    let logged = capture.text();
    assert_pair(&logged, "import", Format::BitwardenJson);
    assert_pair(&logged, "export_passkeys", Format::Cxf);
    for format in [Format::RsPassCsv, Format::Cxf, Format::RsPassNative] {
        assert_pair(&logged, "export", format);
        assert_pair(&logged, "import", format);
    }
    assert!(!logged.contains("WARN"));
    assert_private(&logged);
    Ok(())
}

#[test]
fn refused_sources_log_fixed_causes_and_return_original_errors() -> Result<()> {
    let password = SecretString::from("private-export-password");
    let wrong = SecretString::from("private-wrong-password");
    let bytes = export_native(
        &[],
        &password,
        &KdfParams::insecure_for_tests(),
        Timestamp(0),
    )?;
    let mut unsupported = bytes.clone();
    *unsupported.get_mut(4).expect("version") = 255;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(matches!(
            import(
                Format::BitwardenJson,
                br#"{"private-malformed""#,
                &options(None)
            ),
            Err(Error::Parse { .. })
        ));
        assert!(matches!(
            import(
                Format::RsPassNative,
                &unsupported,
                &options(Some(&password))
            ),
            Err(Error::Unsupported { .. })
        ));
        assert!(matches!(
            import(Format::RsPassNative, &bytes, &options(None)),
            Err(Error::PasswordRequired(Format::RsPassNative))
        ));
        assert!(matches!(
            import(Format::RsPassNative, &bytes, &options(Some(&wrong))),
            Err(Error::WrongPassword)
        ));
    });
    let logged = capture.text();
    assert_eq!(
        logged
            .lines()
            .filter(|l| l.contains("conversion started"))
            .count(),
        4
    );
    assert_eq!(
        logged
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("conversion failed"))
            .count(),
        4
    );
    assert!(!logged.contains("conversion succeeded"));
    for cause in [
        "parse",
        "unsupported",
        "password_required",
        "wrong_password",
    ] {
        assert!(logged.contains(&format!("cause=\"{cause}\"")));
    }
    assert_private(&logged);
    Ok(())
}
