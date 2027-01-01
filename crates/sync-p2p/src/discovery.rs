use std::sync::atomic::{AtomicBool, Ordering};

static LAN_DISCOVERY: AtomicBool = AtomicBool::new(!cfg!(target_os = "ios"));

/// iOS app shell reports whether this device build includes the multicast entitlement.
#[cfg(target_os = "ios")]
pub fn set_ios_multicast_enabled(enabled: bool) {
    LAN_DISCOVERY.store(enabled, Ordering::Relaxed);
}

/// Whether this app can open the multicast sockets used by Direct sync and typed pairing.
#[must_use]
pub fn lan_discovery_supported() -> bool {
    LAN_DISCOVERY.load(Ordering::Relaxed)
}
