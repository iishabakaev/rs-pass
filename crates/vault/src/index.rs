//! Decrypted index tiers of an unlocked vault; list, fuzzy search and URL ranking.

use std::collections::{BTreeSet, HashMap, HashSet};

use nucleo_matcher::pattern::{AtomKind, CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};
use rs_pass_autofill::{ItemUrl, MatchKind};
use rs_pass_model::{IndexTier, ItemId};
use zeroize::Zeroize;

use crate::record::SignedRecord;
use crate::{Result, Scope};

/// Index tier only; secret tiers are never cached. Wiped on drop (lock).
#[derive(Debug, Default)]
pub(crate) struct Index {
    tiers: HashMap<ItemId, Entry>,
    /// Every item by lowercase title, then id: list and search order.
    order: BTreeSet<(String, ItemId)>,
    /// Inserted or removed since the last [`Self::take_changed`] (item times cache).
    changed: HashSet<ItemId>,
}

/// A tier with what search and ranking derive from it, computed once per insert.
#[derive(Debug)]
struct Entry {
    tier: IndexTier,
    /// Searched text (title, username, URLs, tags, passkeys, card brand and last 4 digits,
    /// `OpenBao` address).
    haystack: Haystack,
    /// `tier.urls`, parsed.
    urls: Vec<ItemUrl>,
}

#[derive(Debug)]
enum Haystack {
    Ascii(String),
    /// One char per grapheme, as `Utf32Str::new` makes it.
    Unicode(Vec<char>),
}

impl Haystack {
    fn new(tier: &IndexTier) -> Self {
        let mut text = haystack(tier);
        let mut buf = Vec::new();
        let out = match Utf32Str::new(&text, &mut buf) {
            Utf32Str::Ascii(_) => return Self::Ascii(text),
            Utf32Str::Unicode(chars) => Self::Unicode(chars.to_vec()),
        };
        text.zeroize();
        buf.zeroize();
        out
    }

    fn as_utf32(&self) -> Utf32Str<'_> {
        match self {
            Self::Ascii(text) => Utf32Str::Ascii(text.as_bytes()),
            Self::Unicode(chars) => Utf32Str::Unicode(chars),
        }
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        wipe(&mut self.tier);
        match &mut self.haystack {
            Haystack::Ascii(text) => text.zeroize(),
            Haystack::Unicode(chars) => chars.zeroize(),
        }
    }
}

impl Index {
    pub(crate) fn get(&self, id: ItemId) -> Option<&IndexTier> {
        self.tiers.get(&id).map(|e| &e.tier)
    }

    pub(crate) fn insert(&mut self, tier: IndexTier) {
        let id = tier.id;
        self.remove(id);
        self.order.insert((tier.title.to_lowercase(), id));
        let entry = Entry {
            haystack: Haystack::new(&tier),
            urls: tier.urls.iter().map(ItemUrl::new).collect(),
            tier,
        };
        self.tiers.insert(id, entry);
    }

    /// Index of the tiers `open` returns for `records` (`None`: skip), opened in parallel.
    pub(crate) fn build(
        records: &[SignedRecord],
        open: impl Fn(&SignedRecord) -> Result<Option<IndexTier>> + Sync,
    ) -> Result<Self> {
        let parts = crate::parallel::chunks(records, |chunk| {
            let mut part = Self::default();
            for signed in chunk {
                if let Some(tier) = open(signed)? {
                    part.insert(tier);
                }
            }
            Ok(part)
        })?;
        let mut index = Self::default();
        for part in parts {
            index.absorb(part);
        }
        Ok(index)
    }

    /// Move every entry of `other` into this index (no copies of the plaintext).
    pub(crate) fn absorb(&mut self, mut other: Self) {
        for (id, entry) in other.tiers.drain() {
            self.remove(id);
            self.tiers.insert(id, entry);
        }
        self.order.append(&mut other.order);
        self.changed.extend(other.changed.drain());
    }

    pub(crate) fn remove(&mut self, id: ItemId) {
        self.changed.insert(id);
        if let Some(old) = self.tiers.remove(&id) {
            let mut probe = (old.tier.title.to_lowercase(), id);
            if let Some((mut key, _)) = self.order.take(&probe) {
                key.zeroize();
            }
            probe.0.zeroize();
        }
    }

    /// Items in scope, sorted by title (case-insensitive), then id.
    pub(crate) fn tiers(&self, scope: Scope) -> impl Iterator<Item = &IndexTier> {
        self.entries(scope).map(|e| &e.tier)
    }

    /// [`Self::tiers`], copied.
    pub(crate) fn list(&self, scope: Scope) -> Vec<IndexTier> {
        self.tiers(scope).cloned().collect()
    }

    fn entries(&self, scope: Scope) -> impl Iterator<Item = &Entry> {
        self.order
            .iter()
            .filter_map(|(_, id)| self.tiers.get(id))
            .filter(move |e| in_scope(&e.tier, scope))
    }

    /// Fuzzy match of `query` against [`Entry::haystack`]; best first.
    /// Every word of the query must match somewhere; empty query lists all.
    pub(crate) fn search(&self, query: &str, scope: Scope) -> Vec<IndexTier> {
        if query.trim().is_empty() {
            return self.list(scope);
        }
        // Plain fuzzy words: no fzf operators (`!`, `^`, `'`, `$`) on user input.
        let pattern = Pattern::new(
            query,
            CaseMatching::Ignore,
            Normalization::Smart,
            AtomKind::Fuzzy,
        );
        let mut matcher = Matcher::new(Config::DEFAULT);
        let mut hits: Vec<(u32, &IndexTier)> = self
            .entries(scope)
            .filter_map(|e| {
                let points = pattern.score(e.haystack.as_utf32(), &mut matcher)?;
                Some((points, &e.tier))
            })
            .collect();
        // Stable: equal scores keep title order.
        hits.sort_by_key(|(points, _)| core::cmp::Reverse(*points));
        hits.into_iter().map(|(_, t)| t.clone()).collect()
    }

    /// Active items matching the web page `page`, as [`rs_pass_autofill::rank`] over
    /// [`Self::tiers`], without parsing the item URLs again.
    pub(crate) fn rank(&self, page: &str) -> Vec<(&IndexTier, MatchKind)> {
        let items = self
            .entries(Scope::Active)
            .map(|e| (&e.tier, e.urls.as_slice()));
        rs_pass_autofill::rank_prepared(page, items)
    }

    /// Ids inserted or removed since the previous call.
    pub(crate) fn take_changed(&mut self) -> HashSet<ItemId> {
        std::mem::take(&mut self.changed)
    }

    /// Ids trashed before `cutoff` (unix ms).
    pub(crate) fn trashed_before(&self, cutoff: i64) -> Vec<ItemId> {
        self.tiers
            .values()
            .map(|e| &e.tier)
            .filter(|t| t.deleted_at.is_some_and(|d| d.0 < cutoff))
            .map(|t| t.id)
            .collect()
    }
}

impl Drop for Index {
    fn drop(&mut self) {
        for (mut key, _) in std::mem::take(&mut self.order) {
            key.zeroize();
        }
    }
}

fn in_scope(tier: &IndexTier, scope: Scope) -> bool {
    match scope {
        Scope::Active => tier.deleted_at.is_none(),
        Scope::Trash => tier.deleted_at.is_some(),
        Scope::All => true,
    }
}

fn haystack(tier: &IndexTier) -> String {
    let mut parts: Vec<&str> = vec![tier.title.as_str()];
    parts.extend(tier.username.as_deref());
    parts.extend(tier.urls.iter().map(|u| u.url.as_str()));
    parts.extend(tier.tags.iter().map(String::as_str));
    for p in &tier.passkeys {
        parts.extend([p.rp_id.as_str(), p.user_name.as_str()]);
    }
    // Not SSH fingerprints or age recipients: fuzzy words match almost any random string.
    parts.extend(tier.card_brand.as_deref());
    parts.extend(tier.card_last4.as_deref());
    parts.extend(tier.openbao_address.as_deref());
    parts.join(" ")
}

fn wipe(tier: &mut IndexTier) {
    tier.title.zeroize();
    tier.tags.zeroize();
    tier.urls.iter_mut().for_each(|u| u.url.zeroize());
    tier.username.zeroize();
    tier.card_brand.zeroize();
    tier.card_last4.zeroize();
    tier.ssh_public_key.zeroize();
    tier.ssh_fingerprint.zeroize();
    tier.ssh_hosts.zeroize();
    tier.age_recipient.zeroize();
    tier.openbao_address.zeroize();
    tier.openbao_namespace.zeroize();
    for p in &mut tier.passkeys {
        p.rp_id.zeroize();
        p.user_name.zeroize();
        p.user_display_name.zeroize();
        p.credential_id.zeroize();
    }
}
