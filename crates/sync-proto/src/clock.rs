//! Stamps and per-field clocks.

use std::collections::BTreeMap;

use minicbor::{CborLen, Decode, Encode};
use rs_pass_model::{DeviceId, Hlc};

/// Unique write identity: HLC with device-ID tiebreak. Total order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode, CborLen)]
#[cbor(array)]
pub struct Stamp {
    #[n(0)]
    pub hlc: Hlc,
    #[n(1)]
    pub device: DeviceId,
}

/// Stamp of a field value plus the stamp of the value it replaced. Ordered by `stamp` first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Encode, Decode, CborLen)]
#[cbor(array)]
pub struct FieldStamp {
    #[n(0)]
    pub stamp: Stamp,
    #[n(1)]
    pub parent: Option<Stamp>,
}

/// Field of an item: key of the `Item` CBOR map, or for `kind` (`sub = Some`) a key of the
/// variant's map. `kind` with `sub = None` is the variant itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode, CborLen)]
#[cbor(array)]
pub struct FieldId {
    #[n(0)]
    pub top: u32,
    #[n(1)]
    pub sub: Option<u32>,
}

/// Per-field stamps: defaults plus explicit entries that differ from them (canonical form).
/// `base` covers top-level fields and the kind variant; `kind_base` covers the variant's
/// sub-fields, which only merge between states of the same variant.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct ItemClocks {
    #[n(0)]
    base: FieldStamp,
    #[n(1)]
    kind_base: FieldStamp,
    #[n(2)]
    fields: BTreeMap<FieldId, FieldStamp>,
}

impl ItemClocks {
    /// Every field written at `stamp` (new item).
    #[must_use]
    pub fn new(stamp: Stamp) -> Self {
        let base = FieldStamp {
            stamp,
            parent: None,
        };
        Self {
            base,
            kind_base: base,
            fields: BTreeMap::new(),
        }
    }

    fn default_for(&self, field: FieldId) -> FieldStamp {
        if field.sub.is_some() {
            self.kind_base
        } else {
            self.base
        }
    }

    #[must_use]
    pub fn get(&self, field: FieldId) -> FieldStamp {
        self.fields
            .get(&field)
            .copied()
            .unwrap_or_else(|| self.default_for(field))
    }

    pub(crate) fn bases(&self) -> (FieldStamp, FieldStamp) {
        (self.base, self.kind_base)
    }

    pub(crate) fn rehome_origin(&mut self, device: DeviceId) {
        self.base.stamp.device = device;
    }

    pub(crate) fn explicit(&self) -> impl Iterator<Item = FieldId> + '_ {
        self.fields.keys().copied()
    }

    /// Latest stamp of any field: the record-level HLC.
    #[must_use]
    pub fn latest(&self) -> Stamp {
        self.fields
            .values()
            .map(|f| f.stamp)
            .fold(self.base.stamp.max(self.kind_base.stamp), Ord::max)
    }

    /// Latest write to any kind sub-field.
    pub(crate) fn latest_sub(&self) -> Stamp {
        self.fields
            .iter()
            .filter(|(f, _)| f.sub.is_some())
            .map(|(_, s)| s.stamp)
            .fold(self.kind_base.stamp, Ord::max)
    }

    pub(crate) fn from_parts(
        base: FieldStamp,
        kind_base: FieldStamp,
        fields: impl IntoIterator<Item = (FieldId, FieldStamp)>,
    ) -> Self {
        let mut clocks = Self {
            base,
            kind_base,
            fields: BTreeMap::new(),
        };
        for (field, stamp) in fields {
            clocks.set(field, stamp);
        }
        clocks
    }

    pub(crate) fn set(&mut self, field: FieldId, stamp: FieldStamp) {
        if stamp == self.default_for(field) {
            self.fields.remove(&field);
        } else {
            self.fields.insert(field, stamp);
        }
    }

    /// New variant: all of its sub-fields are new values written at `stamp`.
    pub(crate) fn reset_kind(&mut self, stamp: FieldStamp) {
        self.kind_base = stamp;
        self.fields.retain(|f, _| f.sub.is_none());
    }
}
