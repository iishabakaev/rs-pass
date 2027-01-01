//! PPK v2/v3 envelope from Appendix C of the [PuTTY manual](https://the.earth.li/~sgtatham/putty/latest/htmldoc/AppendixC.html). Only the import boundary uses
//! these legacy algorithms. Check KDF costs and authenticate all fields before key conversion.
mod key;
mod protection;

use base64ct::{Base64, Encoding};
use rs_pass_model::SshKey;
use ssh_key::{Algorithm, Cipher, Kdf, LineEnding, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use super::{Reason, ssh_item};
use protection::Protection;

const BAD: Reason = "invalid PuTTY key attachment";
const AUTH: Reason = "PuTTY key authentication failed";
const LIMIT: Reason = "SSH key derivation exceeds the import limit";
const MAX_FILE: usize = 64 * 1024;

pub(super) fn import(bytes: &[u8], password: Option<&str>) -> Result<SshKey, Reason> {
    if bytes.len() > MAX_FILE {
        return Err(BAD);
    }
    // PuTTY permits LF, CRLF and CR. Comments need not be UTF-8.
    let mut lines = bytes
        .split(|b| matches!(b, b'\r' | b'\n'))
        .filter(|line| !line.is_empty());
    let header = lines.next().ok_or(BAD)?;
    let (v3, name) = if let Some(name) = header.strip_prefix(b"PuTTY-User-Key-File-3: ") {
        (true, name)
    } else {
        (
            false,
            header
                .strip_prefix(b"PuTTY-User-Key-File-2: ")
                .ok_or("unsupported PuTTY key version")?,
        )
    };
    let algorithm = Algorithm::new(ascii(name)?).map_err(|_| BAD)?;
    if !matches!(algorithm, Algorithm::Ed25519 | Algorithm::Ecdsa { .. }) {
        return Err("unsupported SSH key algorithm");
    }
    let encryption = field(&mut lines, b"Encryption: ")?;
    let comment = field(&mut lines, b"Comment: ")?;
    let public = blob(&mut lines, b"Public-Lines: ")?;
    let protection = Protection::read(&mut lines, v3, encryption, password)?;
    let mut private = blob(&mut lines, b"Private-Lines: ")?;
    let mac = hex::decode(field(&mut lines, b"Private-MAC: ")?).map_err(|_| BAD)?;
    if lines.next().is_some() {
        return Err(BAD);
    }
    protection.open(&mut private)?;
    protection.verify(v3, &[name, encryption, comment, &public, &private], &mac)?;
    let public = PublicKey::from_bytes(&public).map_err(|_| BAD)?;
    if public.algorithm() != algorithm {
        return Err(BAD);
    }
    let pair = key::convert(&public, &private, protection.encrypted())?;
    let key = PrivateKey::new(pair, String::from_utf8_lossy(comment).as_ref()).map_err(|_| BAD)?;
    let pass = password.filter(|_| protection.encrypted());
    let key = match pass {
        Some(pass) => encrypt_openssh(&key, pass)?,
        None => key,
    };
    let pem = key.to_openssh(LineEnding::LF).map_err(|_| BAD)?;
    ssh_item(&key, &pem, pass)
}

fn encrypt_openssh(key: &PrivateKey, pass: &str) -> Result<PrivateKey, Reason> {
    let mut salt = vec![0; 16];
    getrandom::fill(&mut salt).map_err(|_| "SSH key encryption unavailable")?;
    let check = getrandom::u32().map_err(|_| "SSH key encryption unavailable")?;
    key.encrypt_with(
        Cipher::Aes256Ctr,
        Kdf::Bcrypt { salt, rounds: 16 },
        check,
        pass,
    )
    .map_err(|_| "SSH key encryption unavailable")
}

fn field<'a>(
    lines: &mut impl Iterator<Item = &'a [u8]>,
    prefix: &[u8],
) -> Result<&'a [u8], Reason> {
    lines
        .next()
        .and_then(|line| line.strip_prefix(prefix))
        .ok_or(BAD)
}

fn ascii(value: &[u8]) -> Result<&str, Reason> {
    std::str::from_utf8(value).map_err(|_| BAD)
}

fn integer(bytes: &[u8]) -> Result<u32, Reason> {
    ascii(bytes)?.parse().map_err(|_| BAD)
}

fn blob<'a>(
    lines: &mut impl Iterator<Item = &'a [u8]>,
    prefix: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Reason> {
    let count = integer(field(lines, prefix)?)?;
    let mut encoded = Zeroizing::new(Vec::new());
    for _ in 0..count {
        encoded.extend_from_slice(lines.next().ok_or(BAD)?);
    }
    Base64::decode_vec(ascii(&encoded)?)
        .map(Zeroizing::new)
        .map_err(|_| BAD)
}
