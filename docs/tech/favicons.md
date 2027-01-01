# Website icons

Opt-in per device, off by default (`docs/product/desktop.md` § Settings). Code: `crates/favicon`, desktop `apps/desktop/src-tauri/src/favicons.rs` and `commands/favicons.rs`.

## Fetch

- Who: only the desktop app, never the browser extension or a page context. The webview asks by item ids (`item_icons`); the desktop reads the URL from the index tier itself, so a compromised webview cannot point it at arbitrary hosts.
- What: the first URL of a login that is not a regex rule, if it is `https://<host>` with a registrable domain under a known public suffix (no IP addresses, `localhost`, single labels or unknown private suffixes).
- Request: one `GET https://<host>/favicon.ico`, `Accept: image/*`, no cookies, no referrer, no proxy (a proxy would resolve the host itself), 5 s timeout. No third-party icon service, no HTML parsing.
- Addresses: the host is resolved by the app; every address must be public unicast (no private, loopback, link-local, CGNAT, documentation, benchmarking, unique-local, site-local, multicast, Teredo, discard; IPv4 inside IPv6 — mapped, compatible, NAT64, 6to4 — unwrapped and checked); the client connects only to the checked addresses. Native IPv6 uses the global unicast range with both documentation prefixes excluded. Within the IETF protocol prefix only globally reachable assignments pass. See the [IANA IPv6 registry](https://www.iana.org/assignments/iana-ipv6-special-registry/).
- Redirects: at most 2, each `https`, within the same host or registrable domain, checked like the first hop.
- Answer: status 2xx, at most 32 KiB, type by magic bytes: ICO, PNG, GIF, JPEG, WebP (no SVG). Anything else: no icon.
- Concurrency: one `item_icons` call for the logins on screen (list rows, detail view), none while icons are off. Answers come from memory or the store; a missing site starts a background fetch, at most 4 at a time and one per site, and answers `pending`. The UI asks again for the pending ones only, after 1.5 s backing off to 5 s. Fetches run outside the vault lock; an answer that arrives after a lock or after icons were turned off is dropped. One HTTP client and connection pool per session. Each new DNS resolution validates every returned address. A pooled connection reuses its previously checked peer.

## Cache

Per host, including "no icon" answers, in two layers:

- Memory, for the unlocked session; cleared on lock.
- The personal vault's local blob store (`docs/tech/sync.md` § local store): sealed under the vault's local key, names stored only as keyed hashes, never synced. Entry = fetch time (8 bytes) + image. Fresh for 30 days (icon) or 7 days (no icon), then fetched again. An encrypted index of hosts (`favicon-index`) lets turning the setting off remove every entry.

Icons are public, but the set of hosts reveals where the user has accounts, hence nothing about them in plaintext on disk.

## Privacy

Fetch diagnostics contain only start/completion events and a completion boolean; no host or response data is recorded. Event boundary and verification: [diagnostics](diagnostics.md#never-logged).

Each contacted site sees the user's IP address and the time of the fetch. DNS and TLS SNI can disclose the hosts to network observers. A missing or expired cache entry can trigger a request, including up to two same-site redirects. Items of shared vaults can make the device contact a host chosen by another member (TM-015 in `threat-model.md`).
