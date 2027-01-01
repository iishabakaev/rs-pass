//! Typed pairing input: a public endpoint fingerprint and an independent eight-digit PIN.

use std::time::Duration;

use base32ct::{Base32Unpadded, Encoding};
use iroh::Endpoint;
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use n0_future::StreamExt as _;
use zeroize::Zeroizing;

use crate::node::PeerAddr;
use crate::protocol::encode;
use crate::{Error, Result};

const CONTACT_PREFIX: &str = "rspeer1-";
const LOCATOR_LEN: usize = 8;
const PIN_LEN: usize = 8;
const MAX_CONTACT: usize = 4096;

pub(crate) struct TypedCode {
    locator: String,
    pub(crate) pin: Zeroizing<String>,
    contact: Option<PeerAddr>,
}

pub(crate) fn display(id: &[u8; 32], pin: &str) -> Zeroizing<String> {
    let locator = fingerprint(id);
    Zeroizing::new(format!(
        "{}-{}-{}-{}",
        &locator[..4],
        &locator[4..],
        &pin[..4],
        &pin[4..]
    ))
}

fn fingerprint(id: &[u8; 32]) -> String {
    let [a, b, c, d, ..] = id;
    format!("{a:02X}{b:02X}{c:02X}{d:02X}")
}

/// Public dial information for networks without local discovery. It contains no admission secret.
pub(crate) fn contact(addr: &PeerAddr) -> Result<String> {
    Ok(format!(
        "{CONTACT_PREFIX}{}",
        Base32Unpadded::encode_string(&encode(addr)?)
    ))
}

pub(crate) fn parse_contact(text: &str) -> Result<PeerAddr> {
    let bad = || Error::Pairing("invalid peer contact");
    if text.len() > MAX_CONTACT {
        return Err(bad());
    }
    let text = text.to_ascii_lowercase();
    let body = text.strip_prefix(CONTACT_PREFIX).ok_or_else(bad)?;
    let bytes = Base32Unpadded::decode_vec(body).map_err(|_| bad())?;
    let mut decoder = minicbor::Decoder::new(&bytes);
    let addr: PeerAddr = decoder.decode().map_err(|_| bad())?;
    if decoder.position() != bytes.len() || addr.addrs.len() > 32 || addr.to_endpoint()?.is_empty()
    {
        return Err(bad());
    }
    Ok(addr)
}

impl TypedCode {
    pub(crate) fn explicit_contact(&self) -> Option<&PeerAddr> {
        self.contact.as_ref()
    }

    pub(crate) fn parse_invitation(code: &str, contact: &str) -> Result<Self> {
        let bad = || Error::Pairing("invalid invitation code");
        if code.len() > 64 {
            return Err(bad());
        }
        let pin = Zeroizing::new(
            code.chars()
                .filter(|c| !c.is_ascii_whitespace() && *c != '-')
                .collect::<String>(),
        );
        if pin.len() != PIN_LEN || !pin.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let addr = parse_contact(contact)?;
        Ok(Self {
            locator: fingerprint(&addr.id),
            pin,
            contact: Some(addr),
        })
    }

    pub(crate) fn parse(text: &str) -> Result<Self> {
        let bad = || Error::Pairing("invalid typed code or peer contact");
        if text.len() > MAX_CONTACT + 64 {
            return Err(bad());
        }
        let (digits, raw_contact) = text
            .trim()
            .split_once('@')
            .map_or((text, None), |(c, a)| (c, Some(a.trim())));
        if digits.len() > 64 {
            return Err(bad());
        }
        let compact = Zeroizing::new(
            digits
                .bytes()
                .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
                .collect::<Vec<_>>(),
        );
        if compact.len() != LOCATOR_LEN + PIN_LEN {
            return Err(bad());
        }
        let (locator, pin) = compact.split_at(LOCATOR_LEN);
        if !locator.iter().all(u8::is_ascii_hexdigit) || !pin.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
        let locator = std::str::from_utf8(locator)
            .map_err(|_| bad())?
            .to_ascii_uppercase();
        let pin = Zeroizing::new(std::str::from_utf8(pin).map_err(|_| bad())?.to_owned());
        let contact = raw_contact.map(parse_contact).transpose()?;
        if contact
            .as_ref()
            .is_some_and(|addr| fingerprint(&addr.id) != locator)
        {
            return Err(bad());
        }
        Ok(Self {
            locator,
            pin,
            contact,
        })
    }

    pub(crate) async fn locate(&self, endpoint: &Endpoint) -> Result<PeerAddr> {
        if let Some(addr) = &self.contact {
            return Ok(addr.clone());
        }
        if cfg!(feature = "test-util") || !crate::lan_discovery_supported() {
            return Err(Error::PeerContactRequired);
        }
        let mdns = MdnsAddressLookup::builder()
            .advertise(false)
            .build(endpoint.id())
            .map_err(|_| Error::PeerContactRequired)?;
        let mut stream = mdns.subscribe().await;
        endpoint
            .address_lookup()
            .map_err(|_| Error::PeerContactRequired)?
            .add(mdns);
        let discover = async {
            while let Some(event) = stream.next().await {
                if let DiscoveryEvent::Discovered { endpoint_info, .. } = event {
                    let id = *endpoint_info.endpoint_id.as_bytes();
                    if fingerprint(&id) == self.locator {
                        return Ok(PeerAddr {
                            id,
                            addrs: endpoint_info
                                .ip_addrs()
                                .take(32)
                                .map(ToString::to_string)
                                .collect(),
                            relay: endpoint_info.relay_urls().next().map(ToString::to_string),
                        });
                    }
                }
            }
            Err(Error::PeerContactRequired)
        };
        tokio::time::timeout(Duration::from_secs(12), discover)
            .await
            .map_err(|_| Error::PeerContactRequired)?
    }
}
