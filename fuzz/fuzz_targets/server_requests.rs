#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_pass_crypto::VerifyingKey;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::{self, ChallengeRequest, PushRequest, SessionRequest};
use rs_pass_sync_proto::membership::{Entry, Membership};
use rs_pass_sync_proto::{Cursor, JoinInfo, continue_log, split_frames};

// Ed25519 base point: a valid public key, so parsing gets past key checks.
const USER_KEY: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

// Every decoder `rs-pass-server` runs on request bytes.
fuzz_target!(|data: &[u8]| {
    let _ = server::decode::<ChallengeRequest>(data);
    let _ = server::decode::<SessionRequest>(data);
    let mut entries = JoinInfo::from_cbor(data)
        .map(|join| join.entries)
        .unwrap_or_default();
    entries.extend(Entry::from_cbor(data));
    let _ = split_frames(data);
    let Ok(user_key) = VerifyingKey::from_bytes(&USER_KEY) else {
        return;
    };
    let (vault, device) = (VaultId::from_bytes([0; 16]), DeviceId::from_bytes([0; 16]));
    // Join create and the vault authority fold decoded entries.
    if let Ok(set) = Membership::from_entries(entries) {
        let _ = set.fold(vault, &user_key);
        let _ = set.anchor_for(vault, &[0; 16], &user_key);
    }
    let frames = match server::decode::<PushRequest>(data) {
        Ok(push) => push.frames,
        Err(_) => data.to_vec(),
    };
    let _ = continue_log(&[], &frames, &user_key, vault, device, &Cursor::START);
    // First byte splits frame 1 from the tail for a mid-log push.
    if let Some((&cut, rest)) = frames.split_first() {
        let (first, tail) = rest.split_at(usize::from(cut).min(rest.len()));
        let known = Cursor { seq: 2, hash: [0; 32] };
        let _ = continue_log(first, tail, &user_key, vault, device, &known);
    }
});
