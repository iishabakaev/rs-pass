use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, KeyInit, Mac};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use ssh_key::Cipher;
use zeroize::{Zeroize, Zeroizing};

use super::{AUTH, BAD, LIMIT, Reason, field, integer};

const V2_LABEL: &[u8] = b"putty-private-key-file-mac-key";

pub(super) struct Protection {
    keys: Zeroizing<[u8; 80]>,
    mac_len: usize,
    encrypted: bool,
}

impl Protection {
    pub(super) fn read<'a>(
        lines: &mut impl Iterator<Item = &'a [u8]>,
        v3: bool,
        encryption: &[u8],
        password: Option<&str>,
    ) -> Result<Self, Reason> {
        let encrypted = match encryption {
            b"aes256-cbc" => true,
            b"none" => false,
            _ => return Err("unsupported PuTTY key encryption"),
        };
        let pass = if encrypted {
            password
                .ok_or("encrypted key needs the KeePass entry password")?
                .as_bytes()
        } else {
            &[]
        };
        let mut keys = Zeroizing::new([0; 80]);
        let mac_len = if v3 && encrypted {
            derive_v3(lines, pass, &mut keys)?;
            32
        } else if v3 {
            0
        } else {
            if encrypted {
                for (index, part) in [(0_u32, 0..20), (1, 20..32)] {
                    let mut hash = Sha1::new()
                        .chain_update(index.to_be_bytes())
                        .chain_update(pass)
                        .finalize();
                    keys[part.clone()].copy_from_slice(&hash[..part.len()]);
                    hash.zeroize();
                }
            }
            let mut mac = Sha1::new()
                .chain_update(V2_LABEL)
                .chain_update(pass)
                .finalize();
            keys[48..68].copy_from_slice(&mac);
            mac.zeroize();
            20
        };
        Ok(Self {
            keys,
            mac_len,
            encrypted,
        })
    }

    pub(super) fn encrypted(&self) -> bool {
        self.encrypted
    }

    pub(super) fn open(&self, private: &mut [u8]) -> Result<(), Reason> {
        if self.encrypted {
            Cipher::Aes256Cbc
                .decrypt(&self.keys[..32], &self.keys[32..48], private, None)
                .map_err(|_| AUTH)?;
        }
        Ok(())
    }

    pub(super) fn verify(&self, v3: bool, fields: &[&[u8]], mac: &[u8]) -> Result<(), Reason> {
        let key = &self.keys[48..48 + self.mac_len];
        if v3 {
            verify_mac(
                Hmac::<Sha256>::new_from_slice(key).map_err(|_| BAD)?,
                fields,
                mac,
            )
        } else {
            verify_mac(
                Hmac::<Sha1>::new_from_slice(key).map_err(|_| BAD)?,
                fields,
                mac,
            )
        }
    }
}

fn verify_mac(mut hmac: impl Mac, fields: &[&[u8]], value: &[u8]) -> Result<(), Reason> {
    for field in fields {
        hmac.update(&u32::try_from(field.len()).map_err(|_| BAD)?.to_be_bytes());
        hmac.update(field);
    }
    hmac.verify_slice(value).map_err(|_| AUTH)
}

fn derive_v3<'a>(
    lines: &mut impl Iterator<Item = &'a [u8]>,
    pass: &[u8],
    out: &mut [u8; 80],
) -> Result<(), Reason> {
    let algorithm = match field(lines, b"Key-Derivation: ")? {
        b"Argon2id" => Algorithm::Argon2id,
        b"Argon2i" => Algorithm::Argon2i,
        b"Argon2d" => Algorithm::Argon2d,
        _ => return Err("unsupported PuTTY key derivation"),
    };
    let memory = integer(field(lines, b"Argon2-Memory: ")?)?;
    let passes = integer(field(lines, b"Argon2-Passes: ")?)?;
    let parallelism = integer(field(lines, b"Argon2-Parallelism: ")?)?;
    // KiB and KiB-passes, bounded separately from the containing KDBX's own KDF.
    if memory > 256 * 1024
        || passes > 256
        || parallelism > 64
        || u64::from(memory) * u64::from(passes) > (2 << 20)
    {
        return Err(LIMIT);
    }
    let params = Params::new(memory, passes, parallelism, Some(out.len())).map_err(|_| BAD)?;
    let salt = hex::decode(field(lines, b"Argon2-Salt: ")?).map_err(|_| BAD)?;
    Argon2::new(algorithm, Version::V0x13, params)
        .hash_password_into(pass, &salt, out)
        .map_err(|_| BAD)
}
