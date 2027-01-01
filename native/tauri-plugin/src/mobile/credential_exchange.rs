use serde::{Deserialize, Serialize};
use tauri::Runtime;
use tauri::ipc::Channel;
use zeroize::Zeroizing;

use super::{Empty, Error, Mobile};

#[derive(Deserialize)]
struct Status {
    supported: bool,
    pending: bool,
}

#[derive(Serialize)]
struct Listener {
    channel: Channel,
}

#[derive(Serialize, Deserialize)]
struct TransferData<T> {
    cxf: Option<T>,
}

impl<R: Runtime> Mobile<R> {
    /// `None` before iOS 26, otherwise whether an incoming transfer is waiting.
    ///
    /// # Errors
    /// The native plugin did not answer.
    pub async fn credential_exchange_status(&self) -> Result<Option<bool>, Error> {
        let status: Status = self
            .0
            .run_mobile_plugin_async("credentialExchangeStatus", ())
            .await?;
        Ok(status.supported.then_some(status.pending))
    }

    /// Signal the shell when iOS hands the app an import token. The token stays in Swift.
    ///
    /// # Errors
    /// The native plugin could not attach the listener.
    pub async fn credential_exchange_listen(&self, channel: Channel) -> Result<(), Error> {
        let _: Empty = self
            .0
            .run_mobile_plugin_async("credentialExchangeListen", Listener { channel })
            .await?;
        Ok(())
    }

    /// Redeem an incoming iOS transfer as CXF, kept in Rust memory.
    ///
    /// # Errors
    /// `AuthenticationServices` rejected the request or the payload could not be read.
    pub async fn credential_exchange_receive(&self) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let data: TransferData<String> = self
            .0
            .run_mobile_plugin_async("credentialExchangeReceive", ())
            .await?;
        Ok(data.cxf.map(|text| Zeroizing::new(text.into_bytes())))
    }

    /// Present the system picker and negotiate an exchange format.
    ///
    /// # Errors
    /// The picker was dismissed, the format is unsupported or the system rejected the request.
    pub async fn credential_exchange_prepare(&self) -> Result<(), Error> {
        let _: Empty = self
            .0
            .run_mobile_plugin_async("credentialExchangePrepare", ())
            .await?;
        Ok(())
    }

    /// Abandon the system export before supplying any credentials.
    pub async fn credential_exchange_cancel(&self) {
        let _: Result<Empty, _> = self
            .0
            .run_mobile_plugin_async("credentialExchangeCancel", ())
            .await;
    }

    /// Give the negotiated CXF payload to `AuthenticationServices`.
    ///
    /// # Errors
    /// The system rejected the payload or the exchange expired.
    pub async fn credential_exchange_send(&self, cxf: &str) -> Result<(), Error> {
        let _: Empty = self
            .0
            .run_mobile_plugin_async("credentialExchangeSend", TransferData { cxf: Some(cxf) })
            .await?;
        Ok(())
    }
}
