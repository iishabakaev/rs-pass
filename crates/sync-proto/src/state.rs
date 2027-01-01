//! Decrypted item with its field clocks: the secret-tier payload of a synced record.

use minicbor::{CborLen, Decode, Encode};
use rs_pass_model::{DeviceId, IndexTier, Item};
use zeroize::Zeroizing;

use crate::clock::{FieldStamp, ItemClocks, Stamp};
use crate::fields::{VARIANT, decompose};
use crate::hotp::HotpState;
use crate::{Error, Result, format_error};

#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct ItemState {
    #[n(0)]
    pub item: Item,
    #[n(1)]
    pub clocks: ItemClocks,
    /// Envelope version, absent = 1 (`docs/tech/formats.md`). A newer item is never
    /// decoded here, so never rewritten without its new fields.
    #[n(2)]
    pub format: Option<u32>,
    #[n(3)]
    hotp: Option<HotpState>,
}

/// Item state version this build reads and writes.
const STATE_FORMAT: u32 = 3;
const ATTACHMENT_FORMAT: u32 = 2;

impl ItemState {
    /// Freshly created item: every field written at `stamp`.
    #[must_use]
    pub fn new(item: Item, stamp: Stamp) -> Self {
        Self::with_clocks(item, ItemClocks::new(stamp))
    }

    pub(crate) fn with_clocks(item: Item, clocks: ItemClocks) -> Self {
        let format = (!item.attachments.is_empty()).then_some(ATTACHMENT_FORMAT);
        Self {
            item,
            clocks,
            format,
            hotp: None,
        }
    }

    /// Local edit: fields whose value changed get `stamp`, with the replaced stamp as parent.
    ///
    /// # Errors
    /// [`Error::ItemMismatch`] if `next` is another item; [`Error::Format`] on encoding failure.
    pub fn touch(&self, next: Item, stamp: Stamp) -> Result<Self> {
        if next.id != self.item.id {
            return Err(Error::ItemMismatch);
        }
        let (old, new) = (decompose(&self.item)?, decompose(&next)?);
        let mut clocks = self.clocks.clone();
        let variant_changed = old.get(VARIANT) != new.get(VARIANT);
        if variant_changed {
            let parent = Some(clocks.get(VARIANT).stamp);
            clocks.reset_kind(FieldStamp {
                stamp,
                parent: None,
            });
            clocks.set(VARIANT, FieldStamp { stamp, parent });
        }
        let ids: std::collections::BTreeSet<_> =
            old.0.keys().chain(new.0.keys()).copied().collect();
        for field in ids {
            let skip = variant_changed && field.sub.is_some();
            if !skip && field != VARIANT && old.get(field) != new.get(field) {
                let parent = Some(clocks.get(field).stamp);
                clocks.set(field, FieldStamp { stamp, parent });
            }
        }
        let mut next = Self::with_clocks(next, clocks);
        next.set_hotp(self.hotp.clone());
        Ok(next)
    }

    /// The device that wrote the initial, unchanged top-level field clock.
    #[must_use]
    pub fn hotp_origin(&self) -> DeviceId {
        self.clocks.bases().0.stamp.device
    }

    #[must_use]
    pub fn hotp(&self) -> Option<&HotpState> {
        self.hotp.as_ref()
    }

    pub fn set_hotp(&mut self, hotp: Option<HotpState>) {
        self.hotp = hotp;
        self.format = if self.hotp.is_some() {
            Some(STATE_FORMAT)
        } else {
            (!self.item.attachments.is_empty()).then_some(ATTACHMENT_FORMAT)
        };
    }

    pub(crate) fn merge_hotp(&mut self, left: &Self, right: &Self) {
        let hotp = match (&left.hotp, &right.hotp) {
            (Some(left), Some(right)) => Some(left.merge(right)),
            (left, right) => left.as_ref().or(right.as_ref()).cloned(),
        };
        self.set_hotp(hotp);
    }

    /// A copy in a different vault starts its own authority chain at the copying device.
    /// Keep the existing counter floors to avoid going backwards on the copied history.
    pub fn rehome_hotp(&mut self, device: DeviceId) {
        self.clocks.rehome_origin(device);
        if let Some(hotp) = &mut self.hotp {
            hotp.rehome();
        }
    }

    /// Record-level stamp (latest field write).
    #[must_use]
    pub fn stamp(&self) -> Stamp {
        self.clocks.latest()
    }

    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::with_capacity(minicbor::len(self)));
        minicbor::encode(self, &mut *out)
            .map_err(|_| format_error("item state", "encode failed"))?;
        Ok(out)
    }

    /// Decode and check it belongs to the record's `index` tier.
    ///
    /// # Errors
    /// [`Error::Format`] on malformed bytes, [`Error::ItemMismatch`] if ids differ.
    pub fn from_cbor(bytes: &[u8], index: &IndexTier) -> Result<Self> {
        let state: Self =
            minicbor::decode(bytes).map_err(|e| crate::decode_error("item state", &e))?;
        crate::check_version("item state", state.format, STATE_FORMAT)?;
        if !state.item.attachments.is_empty() && state.format.unwrap_or(1) < ATTACHMENT_FORMAT {
            return Err(format_error("item state", "attachments require version 2"));
        }
        if state.hotp.is_some() != (state.format == Some(STATE_FORMAT)) {
            return Err(format_error("item state", "HOTP state requires version 3"));
        }
        if state.item.id != index.id {
            return Err(Error::ItemMismatch);
        }
        Ok(state)
    }
}
