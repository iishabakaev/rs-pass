//! Browser-local decryption of a one-off snapshot.
use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_crypto::{Aad, DataKey, Purpose, SigningKey, open, share_link_keys};
use rs_pass_model::{FieldRef, Item, ShareId, VaultId};
use rs_pass_sync_proto::server::{
    self as wire,
    sharing::{MAX_CIPHERTEXT, Operation, Parcel, Proof},
};
use secrecy::{ExposeSecret, SecretString};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen]
pub struct BrowserShare {
    vault: VaultId,
    id: ShareId,
    key: DataKey,
    signing: SigningKey,
}

impl core::fmt::Debug for BrowserShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BrowserShare").finish_non_exhaustive()
    }
}

fn invalid() -> JsError {
    JsError::new("This share could not be opened.")
}

#[wasm_bindgen]
impl BrowserShare {
    /// Derive keys locally from the link fragment and optional passphrase.
    ///
    /// # Errors
    /// The link or passphrase could not be used.
    #[wasm_bindgen(constructor)]
    pub fn new(
        vault: &str,
        id: &str,
        encoded: String,
        passphrase: Option<String>,
    ) -> Result<Self, JsError> {
        let encoded = Zeroizing::new(encoded);
        let passphrase = passphrase.map(SecretString::from);
        let vault = vault.parse().map_err(|_| invalid())?;
        let id: ShareId = id.parse().map_err(|_| invalid())?;
        let mut seed = Zeroizing::new([0; 32]);
        let raw = Base64UrlUnpadded::decode(&encoded, seed.as_mut()).map_err(|_| invalid())?;
        if raw.len() != 32 {
            return Err(invalid());
        }
        let (key, signing) =
            share_link_keys(&seed, *id.as_bytes(), passphrase.as_ref()).map_err(|_| invalid())?;
        Ok(Self {
            vault,
            id,
            key,
            signing,
        })
    }

    /// Authorize one delivery without sending either derived secret.
    ///
    /// # Errors
    /// The proof could not be encoded.
    pub fn proof(&self) -> Result<Vec<u8>, JsError> {
        let message = Operation::Open.message(self.vault, self.id);
        let proof = Proof(
            self.signing
                .sign(Purpose::ShareDelivery, &message)
                .to_bytes(),
        );
        wire::encode(&proof).map_err(|_| invalid())
    }

    /// Decrypt and render the item locally after the user requests delivery.
    ///
    /// # Errors
    /// The encrypted response could not be authenticated.
    pub fn reveal(&self, response: &[u8]) -> Result<JsValue, JsError> {
        let parcel: Parcel = wire::decode(response).map_err(|_| invalid())?;
        if parcel.wrapped_key.is_some() || parcel.ciphertext.len() > MAX_CIPHERTEXT {
            return Err(invalid());
        }
        let plain = open(
            &self.key,
            &parcel.ciphertext,
            &Aad::shared_snapshot(self.id.as_bytes()),
        )
        .map_err(|_| invalid())?;
        let mut decoder = minicbor::Decoder::new(plain.expose_secret());
        let item = match decoder.array().map_err(|_| invalid())? {
            Some(1) => decoder.decode::<Item>().map_err(|_| invalid())?,
            _ => return Err(invalid()),
        };
        if decoder.position() != plain.expose_secret().len() || item.deleted_at.is_some() {
            return Err(invalid());
        }
        display(&item)
    }
}

fn display(item: &Item) -> Result<JsValue, JsError> {
    #[derive(serde::Serialize)]
    struct View<'a> {
        details: &'a [(String, String)],
        secrets: &'a [(String, &'a str)],
    }

    let mut entries = vec![("Title".into(), item.title.clone())];
    for (name, value) in item.kind.fields() {
        let value = match value {
            FieldRef::Text(Some(value)) => value.to_owned(),
            FieldRef::List(values) => values.join("\n"),
            FieldRef::Urls(urls) => urls
                .iter()
                .map(|url| url.url.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
            FieldRef::Text(None) | FieldRef::Secret(_) => continue,
        };
        entries.push((name.key.replace('_', " "), value));
    }
    if !item.tags.is_empty() {
        entries.push(("Tags".into(), item.tags.join(", ")));
    }
    let secrets = crate::view::secret_fields(item);
    let encoded = Zeroizing::new(
        serde_json::to_string(&View {
            details: &entries,
            secrets: &secrets,
        })
        .map_err(|_| invalid())?,
    );
    Ok(JsValue::from_str(&encoded))
}
