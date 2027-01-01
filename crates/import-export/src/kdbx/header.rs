//! KDF cost check on the unencrypted KDBX / KDB header, before the `keepass` crate derives a key.
//! The file chooses its own KDF parameters; without a cap a hostile file can demand any memory
//! or time.

use crate::{Error, Format, Result};

/// Argon2 memory limit, bytes.
const MAX_ARGON2_MEMORY: u64 = 1 << 30;
/// Argon2 total work limit: memory (bytes) × iterations.
const MAX_ARGON2_WORK: u64 = 16 << 30;
/// Argon2 lanes limit: the crate runs one thread per lane.
const MAX_ARGON2_LANES: u64 = 256;
/// AES-KDF rounds limit (KDBX 3, KDBX 4 with AES-KDF, `KeePass` 1 KDB).
const MAX_AES_ROUNDS: u64 = 500_000_000;

const KDB_ID: u32 = 0xB54B_FB65;
const KDBX_ID: u32 = 0xB54B_FB67;
const VERSION_LEN: usize = 12;
const KDB_ROUNDS_AT: usize = 120;
const COMPRESSION_FLAGS: u8 = 3;
const KDBX3_TRANSFORM_ROUNDS: u8 = 6;
const KDBX3_INNER_STREAM_ID: u8 = 10;
const KDBX4_KDF_PARAMS: u8 = 11;
const HEADER_END: u8 = 0;

/// `VariantDictionary` value types the crate reads with a fixed width.
const DICT_U32: u8 = 0x04;
const DICT_U64: u8 = 0x05;
const DICT_I32: u8 = 0x0C;
const DICT_I64: u8 = 0x0D;

/// KDF cost declared by the header; the highest value wherever a parameter repeats.
#[derive(Debug, Default, PartialEq, Eq)]
struct Cost {
    aes_rounds: Option<u64>,
    argon2_memory: Option<u64>,
    argon2_iterations: Option<u64>,
    argon2_lanes: Option<u64>,
}

fn raise(slot: &mut Option<u64>, value: u64) {
    *slot = Some(slot.map_or(value, |old| old.max(value)));
}

/// Refuse files whose KDF cost exceeds the caps, and fixed-width header fields the crate would
/// read past (it panics on them). Versions the crate does not open pass through.
///
/// # Errors
/// [`Error::KdfLimit`] above a cap; [`Error::Parse`] if the header or its KDF entry is unreadable.
pub(super) fn check_kdf_cost(bytes: &[u8]) -> Result<()> {
    let cost = match read_u32(bytes, 4)? {
        KDB_ID => Cost {
            aes_rounds: Some(u64::from(read_u32(bytes, KDB_ROUNDS_AT)?)),
            ..Cost::default()
        },
        KDBX_ID => match read_u16(bytes, 10)? {
            3 => kdbx3(bytes)?,
            4 => kdbx4(bytes)?,
            _ => return Ok(()),
        },
        _ => return Ok(()),
    };
    if cost == Cost::default() {
        return Err(parse_error("missing key derivation parameters"));
    }
    let memory = cost.argon2_memory.unwrap_or(0);
    let work = memory.checked_mul(cost.argon2_iterations.unwrap_or(1));
    let over = cost.aes_rounds.is_some_and(|r| r > MAX_AES_ROUNDS)
        || memory > MAX_ARGON2_MEMORY
        || work.is_none_or(|w| w > MAX_ARGON2_WORK)
        || cost.argon2_lanes.is_some_and(|l| l > MAX_ARGON2_LANES);
    if over {
        return Err(Error::KdfLimit(Format::KeePass));
    }
    Ok(())
}

/// Outer header entries up to the end marker. `wide`: KDBX 4 u32 lengths, else KDBX 3 u16.
/// Every entry counts: the crate keeps the last of repeated entries, not the first.
fn entries(bytes: &[u8], wide: bool) -> Result<Vec<(u8, &[u8])>> {
    let (len_size, mut at, mut out) = (if wide { 4 } else { 2 }, VERSION_LEN, Vec::new());
    loop {
        let kind = *bytes.get(at).ok_or_else(truncated)?;
        let len = if wide {
            to_usize(read_u32(bytes, at + 1)?)?
        } else {
            usize::from(read_u16(bytes, at + 1)?)
        };
        let value_at = at + 1 + len_size;
        let value = slice(bytes, value_at, len)?;
        if kind == HEADER_END {
            return Ok(out);
        }
        out.push((kind, value));
        at = value_at + len;
    }
}

fn kdbx3(bytes: &[u8]) -> Result<Cost> {
    let mut cost = Cost::default();
    for (kind, value) in entries(bytes, false)? {
        match kind {
            KDBX3_TRANSFORM_ROUNDS => raise(&mut cost.aes_rounds, u64_value(value)?),
            COMPRESSION_FLAGS | KDBX3_INNER_STREAM_ID => at_least(value, 4)?,
            _ => {}
        }
    }
    Ok(cost)
}

fn kdbx4(bytes: &[u8]) -> Result<Cost> {
    let mut cost = Cost::default();
    for (kind, value) in entries(bytes, true)? {
        match kind {
            KDBX4_KDF_PARAMS => kdf_dictionary(value, &mut cost)?,
            COMPRESSION_FLAGS => at_least(value, 4)?,
            _ => {}
        }
    }
    Ok(cost)
}

/// `VariantDictionary`: u16 version, then (type u8, key len u32, key, value len u32, value)
/// until type 0.
fn kdf_dictionary(dict: &[u8], cost: &mut Cost) -> Result<()> {
    if dict.get(1) != Some(&1) {
        return Err(parse_error("unknown key derivation parameter format"));
    }
    let mut at = 2;
    loop {
        let kind = *dict.get(at).ok_or_else(truncated)?;
        if kind == HEADER_END {
            return Ok(());
        }
        let key_len = to_usize(read_u32(dict, at + 1)?)?;
        let key = slice(dict, at + 5, key_len)?;
        let value_at = at + 5 + key_len;
        let value_len = to_usize(read_u32(dict, value_at)?)?;
        let value = slice(dict, value_at + 4, value_len)?;
        match kind {
            DICT_U32 | DICT_I32 => at_least(value, 4)?,
            DICT_U64 | DICT_I64 => at_least(value, 8)?,
            _ => {}
        }
        match key {
            b"R" => raise(&mut cost.aes_rounds, u64_value(value)?),
            b"M" => raise(&mut cost.argon2_memory, u64_value(value)?),
            b"I" => raise(&mut cost.argon2_iterations, u64_value(value)?),
            b"P" => raise(&mut cost.argon2_lanes, uint_value(value)?),
            _ => {}
        }
        at = value_at + 4 + value_len;
    }
}

fn at_least(value: &[u8], len: usize) -> Result<()> {
    if value.len() < len {
        return Err(parse_error("malformed header field"));
    }
    Ok(())
}

fn slice(bytes: &[u8], at: usize, len: usize) -> Result<&[u8]> {
    at.checked_add(len)
        .and_then(|end| bytes.get(at..end))
        .ok_or_else(truncated)
}

fn read_u16(bytes: &[u8], at: usize) -> Result<u16> {
    let raw = slice(bytes, at, 2)?.try_into().map_err(|_| truncated())?;
    Ok(u16::from_le_bytes(raw))
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32> {
    let raw = slice(bytes, at, 4)?.try_into().map_err(|_| truncated())?;
    Ok(u32::from_le_bytes(raw))
}

fn u64_value(value: &[u8]) -> Result<u64> {
    let raw = value
        .try_into()
        .map_err(|_| parse_error("malformed key derivation parameter"))?;
    Ok(u64::from_le_bytes(raw))
}

/// Little-endian u32 or u64.
fn uint_value(value: &[u8]) -> Result<u64> {
    match <[u8; 4]>::try_from(value) {
        Ok(raw) => Ok(u64::from(u32::from_le_bytes(raw))),
        Err(_) => u64_value(value),
    }
}

fn to_usize(len: u32) -> Result<usize> {
    usize::try_from(len).map_err(|_| truncated())
}

fn truncated() -> Error {
    parse_error("truncated header")
}

fn parse_error(reason: &str) -> Error {
    Error::Parse {
        format: Format::KeePass,
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KDBX_SIG1: u32 = 0x9AA2_D903;

    fn version(id: u32, major: u16) -> Vec<u8> {
        [
            &KDBX_SIG1.to_le_bytes()[..],
            &id.to_le_bytes(),
            &1u16.to_le_bytes(),
            &major.to_le_bytes(),
        ]
        .concat()
    }

    fn dict_u64(key: &[u8], value: u64) -> Vec<u8> {
        let key_len = u32::try_from(key.len()).unwrap_or(u32::MAX);
        [
            &[0x05u8][..],
            &key_len.to_le_bytes(),
            key,
            &8u32.to_le_bytes(),
            &value.to_le_bytes(),
        ]
        .concat()
    }

    fn kdbx4_header(entries: &[(&[u8], u64)]) -> Vec<u8> {
        let mut dict = 0x0100u16.to_le_bytes().to_vec();
        for (key, value) in entries {
            dict.extend(dict_u64(key, *value));
        }
        dict.push(0);
        let len = u32::try_from(dict.len()).unwrap_or(u32::MAX);
        let mut out = version(KDBX_ID, 4);
        out.push(2);
        out.extend(16u32.to_le_bytes());
        out.extend([0u8; 16]);
        out.push(KDBX4_KDF_PARAMS);
        out.extend(len.to_le_bytes());
        out.extend(dict);
        out.extend([HEADER_END, 4, 0, 0, 0, 0x0d, 0x0a, 0x0d, 0x0a]);
        out
    }

    fn is_limit(bytes: &[u8]) -> bool {
        matches!(check_kdf_cost(bytes), Err(Error::KdfLimit(Format::KeePass)))
    }

    #[test]
    fn kdbx4_argon2_within_caps_passes() {
        let header = kdbx4_header(&[(b"M", 64 << 20), (b"I", 10)]);
        assert!(check_kdf_cost(&header).is_ok());
    }

    #[test]
    fn kdbx4_argon2_memory_above_cap_is_refused() {
        assert!(is_limit(&kdbx4_header(&[(b"M", 2 << 30), (b"I", 1)])));
    }

    #[test]
    fn kdbx4_argon2_total_work_above_cap_is_refused() {
        assert!(is_limit(&kdbx4_header(&[(b"M", 1 << 30), (b"I", 17)])));
        assert!(is_limit(&kdbx4_header(&[
            (b"M", 1 << 20),
            (b"I", u64::MAX)
        ])));
    }

    #[test]
    fn kdbx4_aes_rounds_above_cap_is_refused() {
        assert!(is_limit(&kdbx4_header(&[(b"R", MAX_AES_ROUNDS + 1)])));
        assert!(check_kdf_cost(&kdbx4_header(&[(b"R", MAX_AES_ROUNDS)])).is_ok());
    }

    #[test]
    fn kdbx3_rounds_above_cap_is_refused() {
        let header = |rounds: u64| {
            let mut out = version(KDBX_ID, 3);
            out.push(KDBX3_TRANSFORM_ROUNDS);
            out.extend(8u16.to_le_bytes());
            out.extend(rounds.to_le_bytes());
            out.extend([HEADER_END, 0, 0]);
            out
        };
        assert!(is_limit(&header(MAX_AES_ROUNDS + 1)));
        assert!(check_kdf_cost(&header(60_000)).is_ok());
    }

    #[test]
    fn kdb_rounds_above_cap_is_refused() {
        let header = |rounds: u32| {
            let mut out = version(KDB_ID, 0);
            out.resize(KDB_ROUNDS_AT, 0);
            out.extend(rounds.to_le_bytes());
            out
        };
        assert!(is_limit(&header(u32::MAX)));
        assert!(check_kdf_cost(&header(6000)).is_ok());
    }

    #[test]
    fn truncated_or_missing_kdf_is_parse_error() {
        let full = kdbx4_header(&[(b"M", 1 << 20), (b"I", 1)]);
        for len in [6, 12, 20, 40] {
            let cut = full.get(..len).unwrap_or_default();
            assert!(
                matches!(check_kdf_cost(cut), Err(Error::Parse { .. })),
                "len {len}"
            );
        }
        let mut no_kdf = version(KDBX_ID, 4);
        no_kdf.extend([HEADER_END, 0, 0, 0, 0]);
        assert!(matches!(check_kdf_cost(&no_kdf), Err(Error::Parse { .. })));
    }

    fn kdf_dict(entries: &[(&[u8], u64)]) -> Vec<u8> {
        let mut dict = 0x0100u16.to_le_bytes().to_vec();
        for (key, value) in entries {
            dict.extend(dict_u64(key, *value));
        }
        dict.push(0);
        dict
    }

    /// KDBX 4 outer header from raw `(type, value)` entries.
    fn kdbx4_raw(entries: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut out = version(KDBX_ID, 4);
        for (kind, value) in entries {
            out.push(*kind);
            out.extend(u32::try_from(value.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend(value);
        }
        out.extend([HEADER_END, 4, 0, 0, 0, 0x0d, 0x0a, 0x0d, 0x0a]);
        out
    }

    /// The crate keeps the last of repeated entries; a cheap first entry must not hide it.
    #[test]
    fn kdbx3_repeated_rounds_entry_is_checked() {
        let mut out = version(KDBX_ID, 3);
        for rounds in [60_000u64, u64::MAX] {
            out.push(KDBX3_TRANSFORM_ROUNDS);
            out.extend(8u16.to_le_bytes());
            out.extend(rounds.to_le_bytes());
        }
        out.extend([HEADER_END, 0, 0]);
        assert!(is_limit(&out));
    }

    #[test]
    fn kdbx4_repeated_kdf_entry_is_checked() {
        let cheap = kdf_dict(&[(b"M", 1 << 20), (b"I", 1)]);
        let costly = kdf_dict(&[(b"M", 1 << 40), (b"I", 1)]);
        assert!(check_kdf_cost(&kdbx4_raw(&[(KDBX4_KDF_PARAMS, cheap.clone())])).is_ok());
        assert!(is_limit(&kdbx4_raw(&[
            (KDBX4_KDF_PARAMS, cheap),
            (KDBX4_KDF_PARAMS, costly)
        ])));
    }

    #[test]
    fn kdbx4_repeated_dictionary_key_is_checked() {
        let dict = kdf_dict(&[(b"I", u64::MAX), (b"M", 1 << 20), (b"I", 1)]);
        assert!(is_limit(&kdbx4_raw(&[(KDBX4_KDF_PARAMS, dict)])));
    }

    /// One thread per lane in the crate's Argon2.
    #[test]
    fn kdbx4_argon2_lanes_above_cap_is_refused() {
        let lanes = |p: u32| {
            let mut dict = kdf_dict(&[(b"M", 1 << 30), (b"I", 1)]);
            dict.pop();
            dict.extend([DICT_U32, 1, 0, 0, 0, b'P', 4, 0, 0, 0]);
            dict.extend(p.to_le_bytes());
            dict.push(0);
            kdbx4_raw(&[(KDBX4_KDF_PARAMS, dict)])
        };
        assert!(check_kdf_cost(&lanes(8)).is_ok());
        assert!(is_limit(&lanes(131_072)));
    }

    /// Short fixed-width fields made the crate panic (`byteorder` read past the slice).
    #[test]
    fn short_fixed_width_fields_are_parse_errors() {
        let kdf = kdf_dict(&[(b"M", 1 << 20), (b"I", 1)]);
        let short_compression = kdbx4_raw(&[(COMPRESSION_FLAGS, vec![1]), (KDBX4_KDF_PARAMS, kdf)]);
        let mut short_dict_u32 = kdf_dict(&[(b"M", 1 << 20)]);
        short_dict_u32.pop();
        short_dict_u32.extend([DICT_U32, 1, 0, 0, 0, b'V', 1, 0, 0, 0, 0x13, 0]);
        let short_dict_u32 = kdbx4_raw(&[(KDBX4_KDF_PARAMS, short_dict_u32)]);
        let mut kdbx3 = version(KDBX_ID, 3);
        kdbx3.extend([KDBX3_TRANSFORM_ROUNDS, 8, 0]);
        kdbx3.extend(6000u64.to_le_bytes());
        kdbx3.extend([KDBX3_INNER_STREAM_ID, 1, 0, 2, HEADER_END, 0, 0]);
        let password = secrecy::SecretString::from("x");
        let options = crate::ImportOptions {
            vault_id: rs_pass_model::VaultId::from_bytes([0; 16]),
            now: rs_pass_model::Timestamp(0),
            password: Some(&password),
            keyfile: None,
        };
        for bytes in [short_compression, short_dict_u32, kdbx3] {
            assert!(matches!(check_kdf_cost(&bytes), Err(Error::Parse { .. })));
            assert!(matches!(
                crate::import(Format::KeePass, &bytes, &options),
                Err(Error::Parse { .. })
            ));
        }
    }
}
