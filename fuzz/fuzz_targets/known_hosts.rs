#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_pass_ssh_agent::{HostLookup, KnownHostsLookup};

const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let lookup = KnownHostsLookup::parse(text);
    if let Ok(key) = ssh_key::PublicKey::from_openssh(KEY) {
        let _ = lookup.matches(key.key_data(), "*.example.com");
        let _ = lookup.matches(key.key_data(), "host.example");
    }
});
