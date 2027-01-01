//! HKCU `NativeMessagingHosts` keys; default value = absolute manifest path.

use std::io;
use std::path::Path;

use windows_registry::CURRENT_USER;

use super::BrowserFamily;
use crate::HOST_NAME;

/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`.
const NOT_FOUND: i32 = 0x8007_0002_u32.cast_signed();

/// Chrome's key also serves its channels and Vivaldi; Edge's its channels.
fn bases(family: BrowserFamily) -> &'static [&'static str] {
    match family {
        BrowserFamily::Chromium => &[
            r"Software\Google\Chrome\NativeMessagingHosts",
            r"Software\Chromium\NativeMessagingHosts",
            r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
            r"Software\Microsoft\Edge\NativeMessagingHosts",
            r"Software\Yandex\YandexBrowser\NativeMessagingHosts",
        ],
        BrowserFamily::Firefox => &[r"Software\Mozilla\NativeMessagingHosts"],
    }
}

fn keys(family: BrowserFamily) -> impl Iterator<Item = String> {
    bases(family)
        .iter()
        .map(|base| format!(r"{base}\{HOST_NAME}"))
}

pub(super) fn register(family: BrowserFamily, manifest: &Path) -> io::Result<usize> {
    let manifest = manifest
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "manifest path not UTF-8"))?;
    let mut count = 0;
    for key in keys(family) {
        CURRENT_USER.create(&key)?.set_string("", manifest)?;
        count += 1;
    }
    Ok(count)
}

pub(super) fn unregister(family: BrowserFamily) -> io::Result<()> {
    for key in keys(family) {
        match CURRENT_USER.remove_tree(&key) {
            Err(e) if e.code().0 != NOT_FOUND => return Err(e.into()),
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn registered(family: BrowserFamily, manifest: &Path) -> bool {
    manifest.is_file()
        && keys(family).any(|key| {
            CURRENT_USER
                .open(&key)
                .and_then(|k| k.get_string(""))
                .is_ok_and(|value| Path::new(&value) == manifest)
        })
}
