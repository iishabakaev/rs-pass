use base64ct::{Base64, Encoding as _};
use secrecy::SecretString;
use tauri_plugin_dialog::FilePath;

use super::scan_result;
use crate::commands::tests::{PASSWORD, session};
use crate::commands::transfer::picked::{content_document, local_screenshot};
use crate::commands::vault;
use crate::error::{CommandResult, ErrorCode};

const URI: &str = "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP";

fn screenshot() -> Vec<u8> {
    // Synthetic 4 px/module QR of URI with four quiet modules, grayscale PNG.
    Base64::decode_vec(concat!(
        "iVBORw0KGgoAAAANSUhEUgAAAJQAAACUCAAAAABQV18IAAABnUlEQVR42u3bQQ7DIAxE0dz/0uk+",
        "Mp4xaSswP5uqKoFXCRFsk+te8LpAgQIFChQoUKA2Rl3JFbUZdpzcM+oXVF/UaJDoezSwaqfGA9UT",
        "9ZyI0WBRm2iCV/oFdS7qObFHi+VUv6COQ2Vt1CIJ6lxU1ulokkdtqg96UD1R2Qb/zefPohlQS6Ps",
        "JMRg0VQL40+zLqCWRGUPXicQUHhQ56KcSTwTjI76BtUblSXE1GZO/cEswQaqJ0ol6dXGrbIIgzoH",
        "5SRdVdtskVRBKqieKKdDZ/K7SQ1Q/VFu4GAnwpJNIajeKBUYOJO/EqiWg1FQW6OcQo86aOMcuADV",
        "G5VNUDcB5hwCKxUhQW2NmjowozZtImECqjfKuikJLGWBURxaBdUPVdn0q98yaDk7DGpb1ExBOxtI",
        "JeC+clgC1NIo96CMU5y8jYM4pSoWqG1RbwqKlYn+6oEMajuU8+KFW9x2i5WgzkSpAzVu8Dm1eIJq",
        "iXISrk6B+29vrYFaBqWSGpWXfarJXFD9UDMvXjhFIfshDqoVaoULFChQoECBAgVqI9QHccRX5tyl",
        "NxAAAAAASUVORK5CYII=",
    ))
    .unwrap()
}

#[test]
fn content_descriptor_is_bounded_and_only_returns_to_the_original_session() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let generation = s.generation();
    let image = dir.path().join("original.png");
    let png = screenshot();
    std::fs::write(&image, &png).unwrap();
    let open = |uri: &str| {
        assert_eq!(uri, "content://example.test/qr");
        Ok(("screen.png".into(), std::fs::File::open(&image).unwrap()))
    };
    let pick = || Some(FilePath::Url("content://example.test/qr".parse().unwrap()));
    assert!(content_document(None, 1, |_| panic!("cancelled"))?.is_none());
    assert!(scan_result(&s, generation, None)?.is_none());
    assert!(content_document(pick(), 8, open).is_err());
    let (_, bytes) = content_document(pick(), super::MAX_QR_FILE, open)?.unwrap();
    assert!(matches!(
        scan_result(&s, generation, Some(&bytes))?.as_deref(),
        Some(URI)
    ));
    s.lock();
    vault::unlock(&s, &pw, None)?;
    assert_eq!(
        scan_result(&s, generation, Some(&bytes)).unwrap_err().code,
        ErrorCode::Locked
    );
    assert_eq!(std::fs::read(image).unwrap(), png);
    Ok(())
}

#[test]
fn only_the_picker_copy_is_removed_on_success_error_overflow_and_lock() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let tmp = dir.path().join("tmp");
    std::fs::create_dir(&tmp).unwrap();
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let generation = s.generation();
    let source = dir.path().join("original.png");
    let copy = tmp.join("copy.png");
    let png = screenshot();
    std::fs::write(&source, &png).unwrap();
    let read = |path: &std::path::Path, limit| {
        local_screenshot(Some(FilePath::Path(path.to_owned())), limit, Some(&tmp))
    };
    assert!(read(&source, 8).is_err());
    assert!(read(&source, super::MAX_QR_FILE)?.is_some());
    assert!(source.exists());
    std::fs::copy(&source, &copy).unwrap();
    assert!(read(&copy, 8).is_err());
    assert!(!copy.exists());
    for (data, locked) in [
        (b"invalid".as_slice(), false),
        (&png[..], false),
        (&png[..], true),
    ] {
        std::fs::write(&copy, data).unwrap();
        if locked {
            s.lock();
            vault::unlock(&s, &pw, None)?;
        }
        let bytes = read(&copy, super::MAX_QR_FILE)?.unwrap();
        let result = scan_result(&s, generation, Some(&bytes));
        if locked {
            assert_eq!(result.unwrap_err().code, ErrorCode::Locked);
        } else if data == png {
            assert!(matches!(result?.as_deref(), Some(URI)));
        } else {
            assert_eq!(result.unwrap_err().code, ErrorCode::NoQrCode);
        }
        assert!(!copy.exists());
    }
    assert_eq!(std::fs::read(source).unwrap(), png);
    Ok(())
}
