/// Largest icon kept (bytes); bigger answers are dropped, not truncated. Leaves room for the
/// cache entry header within the vault's 32 KiB local blob limit.
pub const MAX_ICON_BYTES: usize = 32 * 1024 - 64;

/// A raster image, type checked by its magic bytes (no SVG: it can carry scripts).
#[derive(Clone, PartialEq, Eq)]
pub struct Icon {
    pub mime: &'static str,
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for Icon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Icon({}, {} bytes)", self.mime, self.bytes.len())
    }
}

impl Icon {
    /// `None` unless `bytes` is a non-empty ICO, PNG, GIF, JPEG or WebP within the size cap.
    #[must_use]
    pub fn sniff(bytes: Vec<u8>) -> Option<Self> {
        if bytes.len() > MAX_ICON_BYTES {
            return None;
        }
        let mime = Self::kind(&bytes)?;
        Some(Self { mime, bytes })
    }

    fn kind(bytes: &[u8]) -> Option<&'static str> {
        Some(match bytes {
            [0, 0, 1, 0, n, ..] if *n > 0 => "image/x-icon",
            [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, ..] => "image/png",
            [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => "image/gif",
            [0xff, 0xd8, 0xff, ..] => "image/jpeg",
            [
                b'R',
                b'I',
                b'F',
                b'F',
                _,
                _,
                _,
                _,
                b'W',
                b'E',
                b'B',
                b'P',
                ..,
            ] => "image/webp",
            _ => return None,
        })
    }

    /// `data:` URL for an `<img>`.
    #[must_use]
    pub fn data_url(&self) -> String {
        use base64ct::{Base64, Encoding};
        format!(
            "data:{};base64,{}",
            self.mime,
            Base64::encode_string(&self.bytes)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Icon, MAX_ICON_BYTES};

    #[test]
    fn accepts_small_raster_images_only() {
        let png = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0].to_vec();
        assert_eq!(Icon::sniff(png).map(|i| i.mime), Some("image/png"));
        assert_eq!(
            Icon::sniff(vec![0, 0, 1, 0, 1, 0]).map(|i| i.mime),
            Some("image/x-icon")
        );
        assert!(Icon::sniff(b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec()).is_none());
        assert!(Icon::sniff(b"<!doctype html>".to_vec()).is_none());
        let mut big = vec![0, 0, 1, 0, 1];
        big.resize(MAX_ICON_BYTES + 1, 0);
        assert!(Icon::sniff(big).is_none());
    }

    #[test]
    fn data_url_is_base64() {
        let icon = Icon::sniff(vec![b'G', b'I', b'F', b'8', b'9', b'a', 1]).expect("gif");
        assert_eq!(icon.data_url(), "data:image/gif;base64,R0lGODlhAQ==");
    }
}
