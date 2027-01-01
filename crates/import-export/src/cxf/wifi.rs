use credential_exchange_format::{
    Credential, EditableFieldWifiNetworkSecurityType, WifiCredential,
};
use rs_pass_model::{CustomField, SecretText, Wifi};

use super::fields::{field, flatten_except, value};

pub(super) fn from_cxf(c: &Credential, extra: &mut Vec<CustomField>) -> Option<Wifi> {
    let Credential::Wifi(w) = c else { return None };
    let wifi = Wifi {
        ssid: w
            .ssid
            .as_ref()
            .and_then(|f| f.value.as_expected().ok())
            .map(|s| s.0.clone()),
        password: value(w.passphrase.as_ref()).map(SecretText::from),
        security: w
            .network_security_type
            .as_ref()
            .and_then(|f| f.value.as_expected().ok())
            .cloned()
            .map(String::from),
        hidden: w
            .hidden
            .as_ref()
            .and_then(|f| f.value.as_expected().ok())
            .map(|v| v.0),
    };
    let mut mapped = vec!["passphrase"];
    if wifi.ssid.is_some() {
        mapped.push("ssid");
    }
    if wifi.security.is_some() {
        mapped.push("networkSecurityType");
    }
    if wifi.hidden.is_some() {
        mapped.push("hidden");
    }
    extra.extend(flatten_except(c, &mapped));
    Some(wifi)
}

pub(super) fn to_cxf(wifi: &Wifi) -> Credential {
    Credential::Wifi(Box::new(WifiCredential {
        ssid: field(wifi.ssid.as_deref()),
        passphrase: field(wifi.password.as_ref().map(SecretText::expose)),
        network_security_type: wifi
            .security_type()
            .map(|s| EditableFieldWifiNetworkSecurityType::Other(s.to_owned()).into()),
        hidden: wifi.hidden.map(Into::into),
    }))
}
