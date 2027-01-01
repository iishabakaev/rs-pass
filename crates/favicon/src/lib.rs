//! Website icons for login items (`docs/tech/favicons.md`): one `GET /favicon.ico` to the
//! item's own site over HTTPS, public addresses only, no cookies, no third party.

mod addr;
mod entry;
#[cfg(feature = "http")]
mod http;
mod icon;
mod site;

pub use addr::is_public;
pub use entry::{BLOB_PREFIX, Entry};
#[cfg(feature = "http")]
pub use http::HttpFetcher;
pub use icon::{Icon, MAX_ICON_BYTES};
pub use site::Site;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// TLS or HTTP client setup failed.
    #[error("cannot build HTTPS client")]
    Client,
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Source of icons; the network in the app, a fake in tests.
pub trait Fetch {
    /// The site's icon; `None` when it has none, is unreachable or answers with anything but
    /// a small image.
    fn icon(&self, site: &Site) -> Option<Icon>;
}
