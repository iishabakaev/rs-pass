#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_pass_crypto::VerifyingKey;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::{Cursor, read_log};

// Ed25519 base point: a valid public key, so parsing gets past key checks.
const USER_KEY: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

fuzz_target!(|data: &[u8]| {
    let Ok(user_key) = VerifyingKey::from_bytes(&USER_KEY) else {
        return;
    };
    let (vault, device) = (VaultId::from_bytes([0; 16]), DeviceId::from_bytes([0; 16]));
    let known = Cursor { seq: 2, hash: [0; 32] };
    let _ = read_log(data, &user_key, vault, device, None);
    let _ = read_log(data, &user_key, vault, device, Some(&known));
});
