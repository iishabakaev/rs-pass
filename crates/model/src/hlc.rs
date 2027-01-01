use minicbor::{CborLen, Decode, Encode};

/// Hybrid logical clock: wall time in ms plus counter. Ordering ties are broken
/// by [`crate::DeviceId`] at merge time.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode, CborLen,
)]
#[cbor(array)]
pub struct Hlc {
    #[n(0)]
    wall_ms: u64,
    #[n(1)]
    counter: u32,
}

impl Hlc {
    #[must_use]
    pub const fn new(wall_ms: u64, counter: u32) -> Self {
        Self { wall_ms, counter }
    }

    #[must_use]
    pub const fn wall_ms(&self) -> u64 {
        self.wall_ms
    }

    #[must_use]
    pub const fn counter(&self) -> u32 {
        self.counter
    }

    /// Next local timestamp, strictly greater than `self` and `>= now_ms`.
    #[must_use]
    pub fn tick(self, now_ms: u64) -> Self {
        if now_ms > self.wall_ms {
            Self::new(now_ms, 0)
        } else if let Some(counter) = self.counter.checked_add(1) {
            Self::new(self.wall_ms, counter)
        } else {
            Self::new(self.wall_ms.saturating_add(1), 0)
        }
    }

    /// Next local timestamp after receiving `remote`; greater than both.
    #[must_use]
    pub fn observe(self, remote: Self, now_ms: u64) -> Self {
        self.max(remote).tick(now_ms)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn tick_is_strictly_monotonic(wall in 0u64..u64::MAX / 2, counter in any::<u32>(), now in 0u64..u64::MAX / 2) {
            let start = Hlc::new(wall, counter);
            prop_assert!(start.tick(now) > start);
        }

        #[test]
        fn observe_exceeds_both(a in any::<(u32, u16)>(), b in any::<(u32, u16)>(), now in any::<u32>()) {
            let local = Hlc::new(a.0.into(), a.1.into());
            let remote = Hlc::new(b.0.into(), b.1.into());
            let next = local.observe(remote, now.into());
            prop_assert!(next > local && next > remote);
        }
    }
}
