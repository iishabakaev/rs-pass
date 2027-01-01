use p256 as nist_p256;
use p384 as nist_p384;
use p521 as nist_p521;
use ssh_key::PublicKey;
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData};
use ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey, KeyData};
use zeroize::Zeroizing;

use super::{BAD, Reason};

const MISMATCH: Reason = "PuTTY public key differs from the private key";

pub(super) fn convert(
    public: &PublicKey,
    bytes: &[u8],
    encrypted: bool,
) -> Result<KeypairData, Reason> {
    // Supported algorithms encode exactly one SSH string, then random AES block padding.
    let (size, rest) = bytes.split_first_chunk::<4>().ok_or(BAD)?;
    let (scalar, padding) = rest
        .split_at_checked(u32::from_be_bytes(*size) as usize)
        .ok_or(BAD)?;
    if padding.len() >= 16 || (!encrypted && !padding.is_empty()) || scalar.is_empty() {
        return Err(BAD);
    }
    match public.key_data() {
        KeyData::Ed25519(public) => ed25519(public, scalar).map(KeypairData::from),
        KeyData::Ecdsa(public) => ecdsa(public, scalar).map(KeypairData::from),
        _ => Err(BAD),
    }
}

fn ed25519(public: &Ed25519PublicKey, bytes: &[u8]) -> Result<Ed25519Keypair, Reason> {
    // Modern PuTTY stores the whole seed. Old PuTTY omits trailing zeros, and some
    // writers encode it as a big-endian mpint. The public key identifies the right seed.
    let bytes = match bytes {
        [0, rest @ ..] if rest.len() == 32 => rest,
        bytes if bytes.len() <= 32 => bytes,
        _ => return Err(BAD),
    };
    let mut seed = Zeroizing::new([0; 32]);
    seed[..bytes.len()].copy_from_slice(bytes);
    let key = Ed25519Keypair::from_seed(&seed);
    if key.public == *public {
        return Ok(key);
    }
    if bytes.len() < 32 {
        seed.fill(0);
        seed[32 - bytes.len()..].copy_from_slice(bytes);
        let key = Ed25519Keypair::from_seed(&seed);
        if key.public == *public {
            return Ok(key);
        }
    }
    Err(MISMATCH)
}

fn ecdsa(public: &EcdsaPublicKey, scalar: &[u8]) -> Result<EcdsaKeypair, Reason> {
    if scalar[0] >= 0x80 {
        return Err(BAD);
    }
    let scalar = scalar.strip_prefix(&[0]).unwrap_or(scalar);
    macro_rules! pair {
        ($curve:ident, $variant:ident, $point:ident, $len:literal) => {{
            let mut padded = Zeroizing::new([0; $len]);
            let start = padded.len().checked_sub(scalar.len()).ok_or(BAD)?;
            padded[start..].copy_from_slice(scalar);
            let secret = $curve::SecretKey::from_slice(padded.as_slice()).map_err(|_| BAD)?;
            let advertised =
                $curve::PublicKey::from_sec1_bytes($point.as_bytes()).map_err(|_| BAD)?;
            if secret.public_key() != advertised {
                return Err(MISMATCH);
            }
            EcdsaKeypair::$variant {
                public: *$point,
                private: secret.into(),
            }
        }};
    }
    Ok(match public {
        EcdsaPublicKey::NistP256(point) => pair!(nist_p256, NistP256, point, 32),
        EcdsaPublicKey::NistP384(point) => pair!(nist_p384, NistP384, point, 48),
        EcdsaPublicKey::NistP521(point) => pair!(nist_p521, NistP521, point, 66),
    })
}
