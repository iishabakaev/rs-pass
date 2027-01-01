/// Stable provider code from fixed tokens only; unknown input is rejected.
#[must_use]
pub fn failure_code(
    provider: &str,
    step: &str,
    cause: &str,
    status: Option<i32>,
) -> Option<String> {
    let component = match provider {
        "IOS" => "IOS",
        "ANDROID" => "AND",
        _ => return None,
    };
    let reason = match cause {
        "WRONG_KEY" => "WRONGKEY",
        "NOT_FOUND" => "NOTFOUND",
        "NO_MATCH" => "NOMATCH",
        "NOT_RECOGNIZED" => "NOTRECOGNIZED",
        "INVALID" => "INVALID",
        "STORAGE" => "STORAGE",
        "INVALIDATED" => "INVALIDATED",
        "OS" => "OS",
        "OTHER" => "OTHER",
        _ => return None,
    };
    let (operation, part) = match step {
        "APP_GROUP" => return Some(format!("{component}-OPEN-GROUP")),
        "VAULT_FILES" => ("OPEN", "FFI"),
        "LOCKED_SUGGESTIONS" | "SUGGESTIONS" | "ONE_TIME_CODES" | "REFRESH_INDEX" => {
            ("SUGGEST", "FFI")
        }
        "KEYCHAIN" => ("UNLOCK", if provider == "IOS" { "KC" } else { "KS" }),
        "OPEN_VAULTS" | "PASSWORD_UNLOCK" => ("UNLOCK", "FFI"),
        "BIOMETRIC_UNLOCK" => ("UNLOCK", "BIO"),
        "CREDENTIALS" | "FILL" => ("FILL", "FFI"),
        "SAVE_CHECK" | "SAVE_LOGIN" => ("SAVE", "FFI"),
        "PASSKEY_PLACE" | "PASSKEY_CREATE" => ("PASSKEY", "FFI"),
        _ => return None,
    };
    let detail = if cause == "OS" {
        status.map(|number| number.unsigned_abs().to_string())
    } else {
        None
    };
    Some(format!(
        "{component}-{operation}-{part}-{}",
        detail.as_deref().unwrap_or(reason)
    ))
}
