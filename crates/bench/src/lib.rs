//! Fixtures for the benches: a vault with `n` logins (`docs/tech/performance.md`).

use std::path::Path;

use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_model::{Item, ItemId, ItemKind, Login, SecretText, Timestamp, UrlMatch, UrlRule};
use rs_pass_vault::{Result, Vault};
use secrecy::SecretString;

pub const PASSWORD: &str = "correct horse battery staple";

/// Page with exactly two matching logins: login 7 and the vault's last login.
pub const SUGGEST_PAGE: &str = "https://site7.example/login";

/// Revisions an item keeps (`KEEP_REVISIONS` in `crates/vault/src/store.rs`).
pub const REVISIONS: usize = 32;

/// Items per scale bench: `BENCH_ITEMS`, default 10 000.
#[must_use]
pub fn item_count() -> usize {
    std::env::var("BENCH_ITEMS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(10_000)
}

/// Login number `i` at `site{site}.example`: distinct title and username, like an imported
/// vault.
#[must_use]
pub fn login(vault: &Vault, i: usize, site: usize) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: vault.id(),
        title: format!("Account {i} at site{site}.example"),
        tags: vec![format!("tag{}", i % 20)],
        favorite: i.is_multiple_of(50),
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Login(Login {
            urls: vec![UrlMatch {
                url: format!("https://site{site}.example/login"),
                rule: UrlRule::default(),
            }],
            username: Some(format!("user{i}@mail.example")),
            password: Some(SecretText::from(format!("pw-{i}-xxxxxxxxxxxxxxxx"))),
            ..Login::default()
        }),
    }
}

/// New empty vault at `path` (production KDF); its KEK and Secret Key.
///
/// # Errors
/// Vault errors.
pub fn create(path: &Path) -> Result<(Vault, Kek, SecretKey)> {
    let password = SecretString::from(PASSWORD);
    let (vault, kit) = Vault::create(path, &password)?;
    let kek = Vault::unlock_key(path, &password, &kit.secret_key)?;
    Ok((vault, kek, kit.secret_key))
}

/// Put `n` logins, one transaction each; login `i` at its own site, the last one a second
/// account at site 7 ([`SUGGEST_PAGE`]). Ids in put order.
///
/// # Errors
/// Vault errors.
pub fn add_logins(vault: &mut Vault, n: usize) -> Result<Vec<ItemId>> {
    let mut ids = Vec::with_capacity(n);
    for i in 0..n {
        let site = if i + 1 == n && n > 8 { 7 } else { i };
        let item = login(vault, i, site);
        ids.push(item.id);
        vault.put(item)?;
    }
    Ok(ids)
}

/// Update each of `ids` until it has [`REVISIONS`] revisions (one notes change per save).
///
/// # Errors
/// Vault errors.
pub fn revise(vault: &mut Vault, ids: &[ItemId]) -> Result<()> {
    for &id in ids {
        for r in 1..REVISIONS {
            let mut item = vault.get(id)?;
            item.notes = Some(SecretText::from(format!("revision {r}")));
            vault.put(item)?;
        }
    }
    Ok(())
}
