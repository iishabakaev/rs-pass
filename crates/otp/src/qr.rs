//! `otpauth://` URI from a QR code screenshot (PNG). Buffers holding the image or the
//! decoded text are zeroized: either reveals the TOTP secret.

use std::io::Cursor;

use rs_pass_model::SecretText;
use zeroize::Zeroizing;

use crate::{Error, Result, normalize, operation_log};

/// Largest image accepted, in pixels (a 4K screenshot is about 8.3 M).
const MAX_PIXELS: usize = 40_000_000;

/// The first QR code in the PNG `png` whose text is a valid `otpauth://` URI (checked as
/// [`normalize`] does).
///
/// # Errors
/// [`Error::NoQrCode`] if `png` is not a PNG within [`MAX_PIXELS`] or holds no such code.
pub fn uri_from_qr_png(png: &[u8]) -> Result<SecretText> {
    operation_log::run("uri_from_qr_png", || {
        let (width, height, grey) = greyscale(png).ok_or(Error::NoQrCode)?;
        let mut image = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
            grey.get(y * width + x).copied().unwrap_or(255)
        });
        for grid in image.detect_grids() {
            let mut text = Zeroizing::new(Vec::new());
            if grid.decode_to(&mut *text).is_err() {
                continue;
            }
            let Ok(text) = std::str::from_utf8(&text) else {
                continue;
            };
            if let Ok(uri) = uri_from_qr_text(&SecretText::from(text.to_owned())) {
                return Ok(uri);
            }
        }
        Err(Error::NoQrCode)
    })
}

/// Reads a setup URI from decoded camera or screenshot text without consuming a counter.
///
/// # Errors
/// [`Error::NoQrCode`] for an unrelated QR or an invalid setup URI.
pub fn uri_from_qr_text(text: &SecretText) -> Result<SecretText> {
    if !text.expose().trim_start().starts_with("otpauth://") {
        return Err(Error::NoQrCode);
    }
    normalize(text, None, None).map_err(|_| Error::NoQrCode)
}

/// Width, height and one luma byte per pixel.
fn greyscale(png: &[u8]) -> Option<(usize, usize, Zeroizing<Vec<u8>>)> {
    let mut decoder = png::Decoder::new(Cursor::new(png));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().ok()?;
    let info = reader.info();
    let (width, height) = (
        usize::try_from(info.width).ok()?,
        usize::try_from(info.height).ok()?,
    );
    if width.checked_mul(height)? > MAX_PIXELS {
        return None;
    }
    let mut buf = Zeroizing::new(vec![0; reader.output_buffer_size()?]);
    let frame = reader.next_frame(&mut buf).ok()?;
    let channels = frame.color_type.samples();
    let grey = buf
        .get(..frame.buffer_size())?
        .chunks_exact(channels)
        .map(|px| match px {
            // Luma from RGB (integer BT.601 weights); alpha ignored.
            [r, g, b, ..] => {
                let luma = (u32::from(*r) * 299 + u32::from(*g) * 587 + u32::from(*b) * 114) / 1000;
                u8::try_from(luma).unwrap_or(u8::MAX)
            }
            [v, ..] => *v,
            [] => u8::MAX,
        })
        .collect();
    Some((width, height, Zeroizing::new(grey)))
}
