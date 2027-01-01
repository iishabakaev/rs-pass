//! Optional mobile device management suggestion for explicit server setup.

use tauri::AppHandle;

#[tauri::command]
#[specta::specta]
pub async fn sync_managed_server(app: AppHandle) -> Option<String> {
    #[cfg(mobile)]
    {
        use rs_pass_tauri_plugin::MobileExt as _;
        let value = app.rs_pass().managed_sync_server().await.ok()??;
        managed_url(&value)
    }
    #[cfg(desktop)]
    {
        let _ = app;
        None
    }
}

#[cfg(any(mobile, test))]
fn managed_url(value: &str) -> Option<String> {
    let url = url::Url::parse(value.trim()).ok()?;
    (url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none())
    .then(|| url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_public_https_base_address_reaches_setup() {
        assert_eq!(
            managed_url(" https://sync.example/org ").as_deref(),
            Some("https://sync.example/org")
        );
        for value in [
            "sync.example",
            "http://sync.example",
            "https://user:pw@sync.example",
            "https://sync.example/?token=x",
            "https://sync.example/#secret",
        ] {
            assert!(managed_url(value).is_none());
        }
    }
}
