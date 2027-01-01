//! Membership state from the entry DAG (`docs/tech/sharing.md` § Fold): deterministic order,
//! validity by the signer's role in its causal past, removal wins over concurrent changes.

use std::collections::{BTreeMap, BTreeSet};

use rs_pass_crypto::VerifyingKey;
use rs_pass_model::{DeviceId, VaultId};

use super::entry::{Bound, Entry, EntryHash, KeyEpoch, MemberKey, Op, Role, UserId};

/// A member as of the folded log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub key: MemberKey,
    pub role: Role,
    /// Removed, or its key retired by a succession that did not take effect (two concurrent
    /// successions from one key: someone else holds it) until an owner re-adds it.
    pub removed: bool,
    /// Keys replaced by a succession; their certificates count only within bounds.
    pub old_keys: Vec<VerifyingKey>,
}

/// Folded membership log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roster {
    /// Creator's key at genesis: the trust anchor of the fold.
    pub anchor: Option<VerifyingKey>,
    /// Creator (from the anchored genesis).
    pub genesis_user: UserId,
    pub members: BTreeMap<UserId, Member>,
    /// Highest `accepted_until` per device bounded by an owner (removal, demotion).
    pub bounds: BTreeMap<DeviceId, u64>,
    /// Bounds a member set on its own devices (leave, succession), by member and device:
    /// they count only for that member's certificates; an owner's bound replaces them.
    pub own_bounds: BTreeMap<(UserId, DeviceId), OwnBound>,
    /// Newest key epoch.
    pub keys: Option<KeyEpoch>,
    /// Two different rotations to the same epoch.
    pub epoch_conflict: bool,
    /// Members whose key changed (succession) after the newest rotation: the current keys
    /// still reach their old key.
    pub rekeyed: BTreeSet<UserId>,
    /// Entries ignored: bad signature, missing role, concurrent with the signer's removal,
    /// missing parents, other vault.
    pub invalid: Vec<EntryHash>,
}

impl Roster {
    #[must_use]
    pub fn member(&self, user_id: &UserId) -> Option<&Member> {
        self.members.get(user_id)
    }

    /// Current (not removed) member.
    #[must_use]
    pub fn active(&self, user_id: &UserId) -> Option<&Member> {
        self.member(user_id).filter(|m| !m.removed)
    }
}

/// Bound a member set on one of its own devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnBound {
    pub accepted_until: u64,
    /// The member wrote (owner, editor) when it set the bound: records count within it.
    pub records: bool,
}

pub(super) struct Graph<'a> {
    pub(super) entries: BTreeMap<EntryHash, &'a Entry>,
    pub(super) ancestors: BTreeMap<EntryHash, BTreeSet<EntryHash>>,
    /// Parents first; ties by hash.
    pub(super) order: Vec<EntryHash>,
    /// Succession entries, valid or not.
    successions: Vec<EntryHash>,
}

impl<'a> Graph<'a> {
    /// Entries of `vault_id` whose ancestors are all present.
    pub(super) fn new(all: &'a BTreeMap<EntryHash, Entry>, vault_id: VaultId) -> Self {
        let mut ancestors: BTreeMap<EntryHash, BTreeSet<EntryHash>> = BTreeMap::new();
        let mut pending: Vec<EntryHash> = all
            .iter()
            .filter(|(_, e)| e.vault_id == vault_id)
            .map(|(h, _)| *h)
            .collect();
        // Repeat until no entry resolves: each pass resolves entries whose parents are done.
        loop {
            let before = pending.len();
            pending.retain(|h| {
                let Some(e) = all.get(h) else { return false };
                if !e.parents.iter().all(|p| ancestors.contains_key(p)) {
                    return true;
                }
                let mut set = BTreeSet::new();
                for p in &e.parents {
                    set.insert(*p);
                    set.extend(ancestors.get(p).into_iter().flatten().copied());
                }
                ancestors.insert(*h, set);
                false
            });
            if pending.len() == before {
                break;
            }
        }
        let mut order: Vec<EntryHash> = ancestors.keys().copied().collect();
        order.sort_by_key(|h| (ancestors.get(h).map_or(0, BTreeSet::len), *h));
        let entries: BTreeMap<EntryHash, &Entry> = order
            .iter()
            .filter_map(|h| all.get(h).map(|e| (*h, e)))
            .collect();
        let successions = entries
            .iter()
            .filter(|(_, e)| matches!(e.op, Op::Succession { .. }))
            .map(|(h, _)| *h)
            .collect();
        Self {
            entries,
            ancestors,
            order,
            successions,
        }
    }

    /// `key` was replaced by a succession that `hash` (`None`: any entry) is not part of the
    /// past of. Whoever kept the old key (the reason to rekey) could sign anything outside
    /// that past, so it counts as backdated: a forged genesis, an entry concurrent with the
    /// succession, or a second, concurrent succession.
    pub(super) fn retired(&self, hash: Option<&EntryHash>, key: &VerifyingKey) -> bool {
        self.successions.iter().any(|s| {
            hash.is_none_or(|h| h != s && !self.is_ancestor(h, s))
                && self.entries.get(s).is_some_and(|e| e.verify(key).is_ok())
        })
    }

    pub(super) fn is_ancestor(&self, a: &EntryHash, of: &EntryHash) -> bool {
        self.ancestors.get(of).is_some_and(|s| s.contains(a))
    }
}

/// Replay of valid entries in order.
pub(super) fn replay(
    graph: &Graph<'_>,
    anchor: &VerifyingKey,
    include: &dyn Fn(&EntryHash) -> bool,
) -> Roster {
    let mut roster = Roster {
        anchor: Some(*anchor),
        ..Roster::default()
    };
    let mut removes: BTreeMap<UserId, Vec<EntryHash>> = BTreeMap::new();
    for h in graph.order.iter().filter(|h| include(h)) {
        let Some(e) = graph.entries.get(h) else {
            continue;
        };
        apply(&mut roster, &mut removes, graph, h, e);
    }
    roster
}

/// Bounds of an entry about `user`: an owner's on any device; the member's own (leave,
/// succession) only on its own devices, with records only if it wrote at that point.
fn merge_bounds(roster: &mut Roster, entry: &Entry, user: &UserId, bounds: &[Bound]) {
    if &entry.signer != user {
        for b in bounds {
            let until = roster.bounds.entry(b.device_id).or_insert(b.accepted_until);
            *until = (*until).max(b.accepted_until);
        }
        return;
    }
    let records = roster.active(user).is_some_and(|m| m.role.writes());
    for b in bounds {
        let own = roster
            .own_bounds
            .entry((*user, b.device_id))
            .or_insert(OwnBound {
                accepted_until: b.accepted_until,
                records,
            });
        own.accepted_until = own.accepted_until.max(b.accepted_until);
        own.records &= records;
    }
}

fn apply(
    roster: &mut Roster,
    removes: &mut BTreeMap<UserId, Vec<EntryHash>>,
    graph: &Graph<'_>,
    hash: &EntryHash,
    entry: &Entry,
) {
    match &entry.op {
        Op::Genesis(key) => apply_genesis(roster, key),
        Op::Add(key, role) => {
            let after_removals = removes
                .get(&key.user_id)
                .is_none_or(|rs| rs.iter().all(|r| graph.is_ancestor(r, hash)));
            if after_removals {
                apply_add(roster, graph, key, *role);
            }
        }
        Op::SetRole {
            user_id,
            role,
            bounds,
        } => {
            merge_bounds(roster, entry, user_id, bounds);
            if let Some(m) = roster.members.get_mut(user_id).filter(|m| !m.removed) {
                m.role = *role;
            }
        }
        Op::Remove { user_id, bounds } => {
            merge_bounds(roster, entry, user_id, bounds);
            if let Some(m) = roster.members.get_mut(user_id) {
                m.removed = true;
            }
            removes.entry(*user_id).or_default().push(*hash);
        }
        Op::Rotate(keys) => apply_rotate(roster, keys),
        Op::Succession { key, bounds, .. } => {
            merge_bounds(roster, entry, &key.user_id, bounds);
            apply_succession(roster, key);
        }
    }
}

fn apply_genesis(roster: &mut Roster, key: &MemberKey) {
    roster.genesis_user = key.user_id;
    roster.members.entry(key.user_id).or_insert(Member {
        key: key.clone(),
        role: Role::Owner,
        removed: false,
        old_keys: Vec::new(),
    });
}

fn apply_add(roster: &mut Roster, graph: &Graph<'_>, key: &MemberKey, role: Role) {
    match roster.members.get_mut(&key.user_id) {
        // Removed, or frozen by concurrent successions (its key retired): an owner
        // re-admits it, with the key checked out of band. A new key replaces the old
        // one, whose devices then count only within bounds; the same retired key stays
        // frozen. Never on an active member: no owner swaps another's key.
        Some(m) if m.removed || graph.retired(None, m.key.public.signing()) => {
            m.removed = false;
            m.role = role;
            if m.key.public != key.public {
                m.old_keys.push(*m.key.public.signing());
                m.key = key.clone();
                roster.rekeyed.insert(key.user_id);
            }
        }
        Some(_) => {}
        None => {
            roster.members.insert(
                key.user_id,
                Member {
                    key: key.clone(),
                    role,
                    removed: false,
                    old_keys: Vec::new(),
                },
            );
        }
    }
}

fn apply_rotate(roster: &mut Roster, keys: &KeyEpoch) {
    match &roster.keys {
        Some(cur) if cur.epoch > keys.epoch => {}
        Some(cur) if cur.epoch == keys.epoch => {
            if cur != keys {
                roster.epoch_conflict = true;
            }
        }
        _ => {
            roster.keys = Some(keys.clone());
            roster.rekeyed.clear();
        }
    }
}

fn apply_succession(roster: &mut Roster, key: &MemberKey) {
    if let Some(m) = roster.members.get_mut(&key.user_id) {
        let old = *m.key.public.signing();
        m.old_keys.push(old);
        m.key = key.clone();
        roster.rekeyed.insert(key.user_id);
    }
}

/// Whether `entry` is valid given the replayed state of its valid causal past.
pub(super) fn check(
    graph: &Graph<'_>,
    valid: &BTreeSet<EntryHash>,
    hash: &EntryHash,
    entry: &Entry,
    before: &Roster,
) -> bool {
    if let Op::Genesis(key) = &entry.op {
        return entry.parents.is_empty()
            && Some(*key.public.signing()) == before.anchor
            && entry.signer == key.user_id
            && entry.verify(key.public.signing()).is_ok()
            && !graph.retired(Some(hash), key.public.signing());
    }
    let Some(signer) = before.active(&entry.signer) else {
        return false;
    };
    let key = signer.key.public.signing();
    if entry.parents.is_empty() || entry.verify(key).is_err() || graph.retired(Some(hash), key) {
        return false;
    }
    let owner = signer.role == Role::Owner;
    let creator = before.genesis_user;
    let allowed = match &entry.op {
        Op::Genesis(_) => false,
        Op::Add(..) | Op::Rotate(_) => owner,
        Op::SetRole { user_id, role, .. } => owner && (*user_id != creator || *role == Role::Owner),
        Op::Remove { user_id, .. } => *user_id != creator && (owner || *user_id == entry.signer),
        Op::Succession { key, .. } => key.user_id == entry.signer,
    };
    allowed && !removed_concurrently(graph, valid, hash, &entry.signer)
}

/// A valid removal of `user` neither before nor after `hash` (removal wins).
fn removed_concurrently(
    graph: &Graph<'_>,
    valid: &BTreeSet<EntryHash>,
    hash: &EntryHash,
    user: &UserId,
) -> bool {
    valid.iter().any(|r| {
        r != hash
            && graph
                .entries
                .get(r)
                .is_some_and(|e| matches!(&e.op, Op::Remove { user_id, .. } if user_id == user))
            && !graph.is_ancestor(r, hash)
            && !graph.is_ancestor(hash, r)
    })
}
