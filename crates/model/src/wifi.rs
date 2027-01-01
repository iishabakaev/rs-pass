//! Standard Wi-Fi network configuration for an explicitly revealed join QR.
use zeroize::Zeroizing;

use crate::{SecretText, Wifi};

#[derive(Debug, thiserror::Error)]
pub enum WifiQrError {
    #[error("Wi-Fi credentials do not fit a join QR")]
    Capacity,
    #[error("Wi-Fi join QR needs an SSID of 1 to 32 bytes without control characters")]
    Ssid,
    #[error("Wi-Fi join QR needs a supported personal security type or an open network")]
    Security,
    #[error("Wi-Fi join QR needs a password of 1 to 64 bytes without control characters")]
    Password,
}

impl Wifi {
    /// Draw a QR image that any compatible scanner can use to join the network.
    ///
    /// # Errors
    /// Returns a fixed error if credentials are incomplete or unsuitable for a QR.
    pub fn join_qr_svg(&self) -> Result<Zeroizing<String>, WifiQrError> {
        let payload = self.join_payload()?;
        let qr = qrcode::QrCode::new(payload.as_bytes()).map_err(|_| WifiQrError::Capacity)?;
        Ok(Zeroizing::new(
            qr.render::<qrcode::render::svg::Color<'_>>()
                .min_dimensions(320, 320)
                .build(),
        ))
    }

    /// The `ZXing` Wi-Fi network configuration. An open network never includes a password.
    ///
    /// # Errors
    /// Incomplete or unsupported network details return a fixed, secret-free error.
    fn join_payload(&self) -> Result<Zeroizing<String>, WifiQrError> {
        let ssid = self
            .ssid
            .as_deref()
            .filter(|s| valid(s, 32))
            .ok_or(WifiQrError::Ssid)?;
        let ty = match self.security_type().unwrap_or_default() {
            "wpa-personal" | "wpa2-personal" => "WPA",
            "wpa3-personal" => "SAE",
            "wep" => "WEP",
            "unsecured" => "nopass",
            _ => return Err(WifiQrError::Security),
        };
        let mut payload = Zeroizing::new(String::with_capacity(250));
        payload.push_str("WIFI:T:");
        payload.push_str(ty);
        payload.push_str(";S:");
        escaped(&mut payload, ssid);
        if ty != "nopass" {
            let password = self
                .password
                .as_ref()
                .map(SecretText::expose)
                .filter(|p| valid(p, 64))
                .ok_or(WifiQrError::Password)?;
            payload.push_str(";P:");
            escaped(&mut payload, password);
        }
        if self.hidden == Some(true) {
            payload.push_str(";H:true");
        }
        payload.push_str(";;");
        Ok(payload)
    }
}

fn valid(text: &str, max_bytes: usize) -> bool {
    !text.is_empty() && text.len() <= max_bytes && !text.chars().any(char::is_control)
}

fn escaped(payload: &mut String, value: &str) {
    for c in value.chars() {
        if matches!(c, '\\' | ';' | ',' | '"' | ':') {
            payload.push('\\');
        }
        payload.push(c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_qr_preserves_literal_fields_and_excludes_an_open_networks_password() {
        let mut wifi = Wifi {
            ssid: Some(r#" A;"B",:"#.into()),
            security: Some("wpa2-personal".into()),
            password: Some(SecretText::from(r"p\;H:false".to_owned())),
            hidden: Some(true),
        };
        assert_eq!(
            wifi.join_payload().unwrap().as_str(),
            r#"WIFI:T:WPA;S: A\;\"B\"\,\:;P:p\\\;H\:false;H:true;;"#
        );
        wifi.security = Some("unsecured".into());
        assert_eq!(
            wifi.join_payload().unwrap().as_str(),
            r#"WIFI:T:nopass;S: A\;\"B\"\,\:;H:true;;"#
        );
        wifi.security = Some("enterprise".into());
        assert!(matches!(wifi.join_payload(), Err(WifiQrError::Security)));
    }
}
