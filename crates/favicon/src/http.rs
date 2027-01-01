use std::io::Read as _;
use std::net::{SocketAddr, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::Duration;

use reqwest::blocking::Client;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{ACCEPT, LOCATION};
use reqwest::redirect::Policy;
use url::Url;

use crate::addr::is_public;
use crate::icon::{Icon, MAX_ICON_BYTES};
use crate::site::{Site, registrable};
use crate::{Error, Fetch, Result};

const TIMEOUT: Duration = Duration::from_secs(5);
/// Redirects followed (each within the site's registrable domain, checked like the first hop).
const MAX_REDIRECTS: usize = 2;

/// `GET https://<site>/favicon.ico`. Every hop: host resolved here, all addresses public, the
/// connection made only to those checked addresses (no DNS rebinding), no proxy, no cookies,
/// no referrer, 5 s timeout. One client (one runtime thread, one connection pool) for all
/// fetches.
#[derive(Debug)]
pub struct HttpFetcher {
    client: Client,
    scheme: &'static str,
    port: Option<u16>,
}

impl HttpFetcher {
    /// # Errors
    /// [`Error::Client`] if TLS with the platform verifier cannot be set up.
    pub fn new() -> Result<Self> {
        Self::build("https", None, CheckedResolver::default())
    }

    fn build(scheme: &'static str, port: Option<u16>, resolver: CheckedResolver) -> Result<Self> {
        let tls = rs_pass_tls::public_web_client().map_err(|_| Error::Client)?;
        let client = Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(Policy::none())
            .timeout(TIMEOUT)
            .user_agent(concat!("rs-pass/", env!("CARGO_PKG_VERSION")))
            .https_only(scheme == "https")
            // A proxy would resolve the host itself and defeat the address check.
            .no_proxy()
            .dns_resolver(Arc::new(resolver))
            .build()
            .map_err(|_| Error::Client)?;
        Ok(Self {
            client,
            scheme,
            port,
        })
    }

    fn start(&self, site: &Site) -> Option<Url> {
        let port = self.port.map(|p| format!(":{p}")).unwrap_or_default();
        Url::parse(&format!(
            "{}://{}{port}/favicon.ico",
            self.scheme,
            site.host()
        ))
        .ok()
    }
}

/// The client's only resolver: a host resolves only if every address it has may be contacted,
/// and the connection then goes to those addresses only.
#[derive(Debug)]
struct CheckedResolver {
    public_only: bool,
    /// Tests: every host resolves here.
    pinned: Option<SocketAddr>,
}

impl Default for CheckedResolver {
    fn default() -> Self {
        Self {
            public_only: true,
            pinned: None,
        }
    }
}

impl Resolve for CheckedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let (public_only, pinned) = (self.public_only, self.pinned);
        let host = name.as_str().to_owned();
        Box::pin(async move {
            if let Some(addr) = pinned {
                return Ok(Box::new(std::iter::once(addr)) as Addrs);
            }
            // System resolver blocks: off the client's one runtime thread.
            let addrs: Vec<SocketAddr> =
                tokio::task::spawn_blocking(move || (host.as_str(), 0).to_socket_addrs())
                    .await??
                    .collect();
            if addrs.is_empty() || (public_only && !addrs.iter().all(|a| is_public(a.ip()))) {
                return Err("host resolves to a non-public address".into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// `host` belongs to `site`: the same host, or the same registrable domain.
fn same_site(site: &Site, host: &str) -> bool {
    host == site.host() || registrable(host).is_some_and(|d| d == site.domain())
}

impl Fetch for HttpFetcher {
    fn icon(&self, site: &Site) -> Option<Icon> {
        tracing::debug!("favicon fetch started");
        let icon = self.fetch_icon(site);
        tracing::debug!(available = icon.is_some(), "favicon fetch completed");
        icon
    }
}

impl HttpFetcher {
    fn fetch_icon(&self, site: &Site) -> Option<Icon> {
        let mut url = self.start(site)?;
        for _ in 0..=MAX_REDIRECTS {
            let response = self
                .client
                .get(url.clone())
                .header(ACCEPT, "image/*")
                .send()
                .ok()?;
            if response.status().is_redirection() {
                let location = response.headers().get(LOCATION)?.to_str().ok()?;
                let next = url.join(location).ok()?;
                if next.scheme() != self.scheme || !same_site(site, next.host_str()?) {
                    return None;
                }
                url = next;
                continue;
            }
            let too_big = response
                .content_length()
                .is_some_and(|n| n > MAX_ICON_BYTES as u64);
            if !response.status().is_success() || too_big {
                return None;
            }
            let mut bytes = Vec::new();
            let limit = u64::try_from(MAX_ICON_BYTES).unwrap_or(u64::MAX) + 1;
            response.take(limit).read_to_end(&mut bytes).ok()?;
            return Icon::sniff(bytes);
        }
        None
    }
}

#[cfg(test)]
impl HttpFetcher {
    /// Plain HTTP to `127.0.0.1:port` (the address check off), to test the hops end to end.
    fn local(port: u16) -> Self {
        let resolver = CheckedResolver {
            public_only: false,
            pinned: Some(([127, 0, 0, 1], port).into()),
        };
        Self::build("http", Some(port), resolver).expect("client")
    }
}

#[cfg(test)]
mod tests {
    mod diagnostics;

    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;

    use reqwest::dns::Resolve as _;

    use super::{CheckedResolver, HttpFetcher};
    use crate::{Fetch, Site};

    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2];

    /// Answers by path: `/favicon.ico` redirects to `target`, `/icon.png` is a PNG.
    fn serve(target: &'static str, requests: usize) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(requests).flatten() {
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                let path = line.split_whitespace().nth(1).unwrap_or("").to_owned();
                let mut header = String::new();
                while reader.read_line(&mut header).is_ok_and(|n| n > 2) {
                    header.clear();
                }
                let (head, body) = if path == "/favicon.ico" {
                    (format!("302 Found\r\nlocation: {target}"), Vec::new())
                } else {
                    ("200 OK\r\ncontent-type: image/png".to_owned(), PNG.to_vec())
                };
                let mut out = &stream;
                let _ = write!(
                    out,
                    "HTTP/1.1 {head}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = out.write_all(&body);
            }
        });
        port
    }

    fn site() -> Site {
        Site::from_url("https://example.com").expect("site")
    }

    #[test]
    fn follows_a_same_site_redirect_to_the_image() {
        let port = serve("/icon.png", 2);
        // `example.com` is pinned to the local server; the host is only a name here.
        let icon = HttpFetcher::local(port).icon(&site());
        assert_eq!(icon.map(|i| i.mime), Some("image/png"));
    }

    #[test]
    fn refuses_redirects_to_another_site() {
        let port = serve("http://evil.test/icon.png", 1);
        assert!(HttpFetcher::local(port).icon(&site()).is_none());
    }

    #[test]
    fn resolver_refuses_hosts_with_a_non_public_address() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let resolve = |public_only| {
            let resolver = CheckedResolver {
                public_only,
                pinned: None,
            };
            runtime.block_on(resolver.resolve("localhost".parse().expect("name")))
        };
        assert!(resolve(true).is_err());
        let local = resolve(false).expect("localhost resolves");
        assert!(local.into_iter().all(|a| a.ip().is_loopback()));
    }
}
