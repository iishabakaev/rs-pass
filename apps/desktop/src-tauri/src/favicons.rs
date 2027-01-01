//! Website icons (`docs/tech/favicons.md`): a memory layer for this session in front of the
//! vault's encrypted local store (`commands/favicons.rs`); fetches run in the background,
//! outside the vault lock, a few at a time, one per site.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use rs_pass_favicon::{Fetch, HttpFetcher, Icon, Site};

/// Concurrent fetches; more requests stay `pending` and the UI asks again later.
const MAX_IN_FLIGHT: usize = 4;

type Fetcher = Box<dyn Fetch + Send + Sync>;

/// What this session knows about a site's icon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Known {
    /// `data:` URL, or `None` for a site without a usable icon.
    Answer(Option<String>),
    NotYet,
}

/// A fetch slot taken by [`Favicons::begin`]; [`Favicons::fetch`] releases it.
#[derive(Debug)]
pub struct Started {
    site: Site,
    generation: u64,
}

impl Started {
    pub fn site(&self) -> &Site {
        &self.site
    }
}

#[derive(Default)]
pub struct Favicons {
    memory: Mutex<HashMap<Site, Option<String>>>,
    in_flight: Mutex<HashSet<Site>>,
    /// Bumped by [`Self::clear`]: answers of fetches started before are dropped.
    generation: AtomicU64,
    fetcher: OnceLock<Option<Fetcher>>,
}

impl std::fmt::Debug for Favicons {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Favicons").finish_non_exhaustive()
    }
}

impl Favicons {
    #[cfg(test)]
    pub fn with_fetcher(fetcher: Fetcher) -> Self {
        let out = Self::default();
        let _ = out.fetcher.set(Some(fetcher));
        out
    }

    pub fn known(&self, site: &Site) -> Known {
        let memory = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        memory
            .get(site)
            .cloned()
            .map_or(Known::NotYet, Known::Answer)
    }

    pub fn remember(&self, site: &Site, url: Option<String>) {
        self.memory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(site.clone(), url);
    }

    /// Takes a fetch slot for `site`; `None` while it is already being fetched or all slots
    /// are taken.
    pub fn begin(&self, site: &Site) -> Option<Started> {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if in_flight.len() >= MAX_IN_FLIGHT || !in_flight.insert(site.clone()) {
            return None;
        }
        Some(Started {
            site: site.clone(),
            generation: self.generation.load(Ordering::SeqCst),
        })
    }

    /// Fetches the started site's icon and releases its slot.
    pub fn fetch(&self, started: &Started) -> Option<Icon> {
        let fetcher = self
            .fetcher
            .get_or_init(|| HttpFetcher::new().ok().map(|f| Box::new(f) as Fetcher));
        let icon = fetcher.as_ref().and_then(|f| f.icon(&started.site));
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&started.site);
        icon
    }

    /// `false` once the session forgot its answers after `started` (lock, icons turned off):
    /// its answer must not be kept.
    pub fn is_current(&self, started: &Started) -> bool {
        self.generation.load(Ordering::SeqCst) == started.generation
    }

    /// On lock and when icons are turned off: forget this session's answers.
    pub fn clear(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.memory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}
