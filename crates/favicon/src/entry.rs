//! Cached answer for one site, as stored in the vault's local blob store.

use crate::icon::Icon;

/// A fetched icon is kept this long, a "no icon" answer shorter.
const ICON_TTL_MS: i64 = 30 * 24 * 3600 * 1000;
const NONE_TTL_MS: i64 = 7 * 24 * 3600 * 1000;

/// Blob name prefix in the vault's local store (names there are stored only as keyed hashes).
pub const BLOB_PREFIX: &str = "favicon:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Unix ms of the fetch.
    pub fetched_ms: i64,
    /// `None`: the site had no usable icon.
    pub icon: Option<Icon>,
}

impl Entry {
    /// Whether the answer is recent enough to skip a fetch at `now_ms`.
    #[must_use]
    pub fn fresh(&self, now_ms: i64) -> bool {
        let ttl = if self.icon.is_some() {
            ICON_TTL_MS
        } else {
            NONE_TTL_MS
        };
        (0..ttl).contains(&now_ms.saturating_sub(self.fetched_ms))
    }

    /// `fetched_ms` (8 bytes, big endian), then the image (empty for "no icon").
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let image = self.icon.as_ref().map_or(&[][..], |i| i.bytes.as_slice());
        [self.fetched_ms.to_be_bytes().as_slice(), image].concat()
    }

    /// `None` for anything [`Self::to_bytes`] did not write.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (time, image) = bytes.split_first_chunk::<8>()?;
        let icon = if image.is_empty() {
            None
        } else {
            Some(Icon::sniff(image.to_vec())?)
        };
        Some(Self {
            fetched_ms: i64::from_be_bytes(*time),
            icon,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Entry;
    use crate::Icon;

    #[test]
    fn round_trips_and_expires() {
        let icon = Icon::sniff(vec![b'G', b'I', b'F', b'8', b'9', b'a', 1]);
        for entry in [
            Entry {
                fetched_ms: 1_000,
                icon,
            },
            Entry {
                fetched_ms: 5,
                icon: None,
            },
        ] {
            assert_eq!(Entry::from_bytes(&entry.to_bytes()), Some(entry.clone()));
        }
        let day = 24 * 3600 * 1000;
        let with = Entry {
            fetched_ms: 0,
            icon: Icon::sniff(vec![0, 0, 1, 0, 1]),
        };
        let without = Entry {
            fetched_ms: 0,
            icon: None,
        };
        assert!(with.fresh(29 * day) && !with.fresh(31 * day));
        assert!(without.fresh(6 * day) && !without.fresh(8 * day));
        assert!(!with.fresh(-1), "clock went back: fetch again");
        assert_eq!(Entry::from_bytes(&[1, 2]), None);
        assert_eq!(Entry::from_bytes(&[0, 0, 0, 0, 0, 0, 0, 0, b'<']), None);
    }
}
