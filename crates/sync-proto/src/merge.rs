//! Per-field last-writer-wins merge, `docs/tech/sync.md` § Field clocks and merge.

use std::collections::BTreeSet;

use rs_pass_model::{Item, ItemId, ItemType};

use crate::clock::{FieldId, FieldStamp, ItemClocks, Stamp};
use crate::fields::{Fields, KIND, VARIANT, Value, compose, decompose, encode};
use crate::state::ItemState;
use crate::{Error, Result};

/// Current state of one item on a device.
#[derive(Debug, Clone)]
pub enum Entry {
    Live(Box<ItemState>),
    /// Purged. Absorbing: beats any live state.
    Tombstone {
        id: ItemId,
        stamp: Stamp,
    },
}

impl Entry {
    #[must_use]
    pub fn id(&self) -> ItemId {
        match self {
            Self::Live(s) => s.item.id,
            Self::Tombstone { id, .. } => *id,
        }
    }
}

/// Same field changed concurrently on two devices; the higher stamp was kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conflict {
    pub field: FieldId,
    /// Secret field: worth asking the user.
    pub secret: bool,
    pub kept: Stamp,
    pub displaced: Stamp,
    /// The displaced value came from the remote side.
    pub displaced_remote: bool,
}

#[derive(Debug, Clone)]
pub struct MergeOutcome {
    pub entry: Entry,
    /// Versions to append to the local item history (local before merge, and the remote
    /// version if it lost a concurrent edit). Empty for tombstones: purge drops history.
    pub history: Vec<Item>,
    pub conflicts: Vec<Conflict>,
}

/// Merge `remote` into `local`. The resulting entry is independent of argument order and
/// of the order in which states are merged (only `history` and conflict sides are relative
/// to `local`).
///
/// # Errors
/// [`Error::ItemMismatch`] if the entries are different items; [`Error::Format`] if an item
/// cannot be re-encoded.
pub fn merge(local: &Entry, remote: &Entry) -> Result<MergeOutcome> {
    if local.id() != remote.id() {
        return Err(Error::ItemMismatch);
    }
    let entry = match (local, remote) {
        (Entry::Tombstone { id, stamp: a }, Entry::Tombstone { stamp: b, .. }) => {
            Entry::Tombstone {
                id: *id,
                stamp: (*a).max(*b),
            }
        }
        (t @ Entry::Tombstone { .. }, Entry::Live(_))
        | (Entry::Live(_), t @ Entry::Tombstone { .. }) => t.clone(),
        (Entry::Live(l), Entry::Live(r)) => return merge_live(l, r),
    };
    Ok(MergeOutcome {
        entry,
        history: Vec::new(),
        conflicts: Vec::new(),
    })
}

struct Side<'a> {
    fields: Fields,
    clocks: &'a ItemClocks,
    remote: bool,
}

impl Side<'_> {
    fn pick(&self, field: FieldId) -> (FieldStamp, Option<&[u8]>) {
        (self.clocks.get(field), self.fields.get(field))
    }
}

/// Higher stamp wins; equal stamps (same write) fall back to bytes for determinism.
fn winner<'s>(a: &'s Side<'_>, b: &'s Side<'_>, field: FieldId) -> (&'s Side<'s>, &'s Side<'s>) {
    let (sa, va) = a.pick(field);
    let (sb, vb) = b.pick(field);
    if (sa.stamp, va) >= (sb.stamp, vb) {
        (a, b)
    } else {
        (b, a)
    }
}

fn merge_live(local: &ItemState, remote: &ItemState) -> Result<MergeOutcome> {
    let l = Side {
        fields: decompose(&local.item)?,
        clocks: &local.clocks,
        remote: false,
    };
    let r = Side {
        fields: decompose(&remote.item)?,
        clocks: &remote.clocks,
        remote: true,
    };
    // Sub-fields only merge between sides holding the same variant write (same stamp),
    // not merely the same variant: Login -> Note -> Login starts a fresh field set.
    let (variant_side, variant_loser) = winner(&l, &r, VARIANT);
    let incarnation = variant_side.pick(VARIANT);
    let same_variant = |s: &Side<'_>| {
        let (stamp, value) = s.pick(VARIANT);
        stamp.stamp == incarnation.0.stamp && value == incarnation.1
    };
    let same = (same_variant(&l), same_variant(&r));
    let (merged, stamps, mut conflicts) = merge_fields(&l, &r, same);
    if !same_variant(variant_loser) {
        conflicts.extend(stale_variant(variant_side, variant_loser));
    }
    let ((lb, lk), (rb, rk)) = (local.clocks.bases(), remote.clocks.bases());
    let kind_base = match same {
        (true, true) => lk.max(rk),
        (true, false) => lk,
        _ => rk,
    };
    let clocks = ItemClocks::from_parts(lb.max(rb), kind_base, stamps);
    let mut state = ItemState::with_clocks(compose(&merged)?, clocks);
    state.merge_hotp(local, remote);
    let history = history(local, remote, &state, &conflicts)?;
    Ok(MergeOutcome {
        entry: Entry::Live(Box::new(state)),
        history,
        conflicts,
    })
}

/// Per-field winner of both sides; `same`: whether each side holds the winning variant write.
fn merge_fields(
    l: &Side<'_>,
    r: &Side<'_>,
    same: (bool, bool),
) -> (Fields, Vec<(FieldId, FieldStamp)>, Vec<Conflict>) {
    let ids: BTreeSet<FieldId> = [l, r]
        .iter()
        .flat_map(|s| s.fields.0.keys().copied().chain(s.clocks.explicit()))
        .collect();
    let mut merged = Fields::default();
    let mut stamps = Vec::new();
    let mut conflicts = Vec::new();
    for field in ids {
        let sub = field.top == KIND && field.sub.is_some();
        // Sub-fields only merge between sides of the winning variant.
        let (win, lose) = match same {
            (true, false) if sub => (l, l),
            (false, true) if sub => (r, r),
            _ => winner(l, r, field),
        };
        let (stamp, value) = win.pick(field);
        if let Some(v) = value {
            merged.0.insert(field, Value::new(v.to_vec()));
        }
        stamps.push((field, stamp));
        if let Some(c) = conflict(field, win, lose) {
            conflicts.push(c);
        }
    }
    (merged, stamps, conflicts)
}

/// Loser edited sub-fields of its variant after the winning variant was written: those
/// edits are dropped with the variant, so report them (and keep the loser in history).
fn stale_variant(win: &Side<'_>, lose: &Side<'_>) -> Option<Conflict> {
    let kept = win.pick(VARIANT).0.stamp;
    let displaced = lose.clocks.latest_sub();
    (displaced > kept).then_some(Conflict {
        field: VARIANT,
        secret: true,
        kept,
        displaced,
        displaced_remote: lose.remote,
    })
}

/// `Item::modified` (map key 8): bookkeeping, changes with every edit; never a conflict.
const MODIFIED: FieldId = FieldId { top: 8, sub: None };

fn conflict(field: FieldId, win: &Side<'_>, lose: &Side<'_>) -> Option<Conflict> {
    if core::ptr::eq(win, lose) || field == MODIFIED {
        return None;
    }
    let (ws, wv) = win.pick(field);
    let (ls, lv) = lose.pick(field);
    let concurrent = Some(ls.stamp) > ws.parent;
    (wv != lv && concurrent).then_some(Conflict {
        field,
        secret: is_secret(field, win),
        kept: ws.stamp,
        displaced: ls.stamp,
        displaced_remote: lose.remote,
    })
}

/// Secret fields by `Item` / kind-variant map key (`model` crate numbering).
fn is_secret(field: FieldId, side: &Side<'_>) -> bool {
    const NOTES: u32 = 5;
    const CUSTOM: u32 = 6;
    const ATTACHMENTS: u32 = 11;
    let Some(k) = field.sub else {
        return matches!(field.top, NOTES | CUSTOM | ATTACHMENTS);
    };
    let variant = side
        .fields
        .get(VARIANT)
        .and_then(|v| minicbor::decode(v).ok());
    match variant {
        Some(ItemType::Login) => matches!(k, 2..=5),
        Some(ItemType::Note | ItemType::Totp | ItemType::AgeKey) => k == 0,
        Some(ItemType::Card) => matches!(k, 1 | 4 | 5),
        Some(ItemType::SshKey) => matches!(k, 0 | 4),
        Some(ItemType::OpenbaoCredential) => matches!(k, 2 | 4..=6),
        Some(ItemType::BankAccount) => matches!(k, 1 | 2 | 5),
        Some(ItemType::SoftwareLicense | ItemType::Wifi | ItemType::IdDocument) => k == 1,
        Some(ItemType::CryptoWallet) => matches!(k, 0 | 2),
        Some(ItemType::ApiCredential) => matches!(k, 0 | 1),
        Some(ItemType::Identity) => false,
        None => true,
    }
}

fn history(
    local: &ItemState,
    remote: &ItemState,
    merged: &ItemState,
    conflicts: &[Conflict],
) -> Result<Vec<Item>> {
    let mut out = Vec::new();
    let merged_bytes = encode(&merged.item)?;
    if *encode(&local.item)? != *merged_bytes {
        out.push(local.item.clone());
    }
    if conflicts.iter().any(|c| c.displaced_remote) && *encode(&remote.item)? != *merged_bytes {
        out.push(remote.item.clone());
    }
    Ok(out)
}
