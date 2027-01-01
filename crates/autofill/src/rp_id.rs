//! `WebAuthn` RP ID vs page origin (`docs/tech/browser-extension.md` § Passkeys).

use url::Host;

/// Whether `rp_id` may be used by a page whose origin host is `origin_host`: equal to the host,
/// or a dot-boundary suffix of it that is a registrable domain, never a public suffix (PSL incl.
/// private section, so `github.io` is rejected). IP addresses and single-label hosts
/// (`localhost`) match only themselves. Both sides are compared in canonical host form.
#[must_use]
pub fn rp_id_valid_for(origin_host: &str, rp_id: &str) -> bool {
    let (Ok(host), Ok(rp)) = (Host::parse(origin_host), Host::parse(rp_id)) else {
        return false;
    };
    let (Host::Domain(host), Host::Domain(rp)) = (&host, &rp) else {
        return host == rp;
    };
    if host == rp {
        return true;
    }
    rp.contains('.')
        && host
            .strip_suffix(rp.as_str())
            .is_some_and(|sub| sub.ends_with('.') && sub.len() > 1)
        && psl::domain_str(rp).is_some()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rp_id_table() {
        let cases = [
            ("example.com", "example.com", true),
            ("login.example.com", "example.com", true),
            ("a.b.example.com", "b.example.com", true),
            ("LOGIN.Example.COM", "example.com", true),
            ("login.example.com", "EXAMPLE.com", true),
            ("example.com", "login.example.com", false),
            ("example.com", "other.com", false),
            ("notexample.com", "example.com", false),
            ("example.com.evil.net", "example.com", false),
            ("example.com", "com", false),
            ("a.example.co.uk", "co.uk", false),
            ("a.example.co.uk", "example.co.uk", true),
            ("alice.github.io", "github.io", false),
            ("x.alice.github.io", "alice.github.io", true),
            ("bob.github.io", "alice.github.io", false),
            ("co.uk", "co.uk", true),
            ("127.0.0.1", "127.0.0.1", true),
            ("127.0.0.1", "0.0.1", false),
            ("10.0.0.1", "10.0.0.2", false),
            ("[::1]", "[::1]", true),
            ("[::1]", "::1", false),
            ("localhost", "localhost", true),
            ("app.localhost", "localhost", false),
            ("wiki.intranet", "intranet", false),
            ("example.com", "", false),
            ("example.com", "example.com/x", false),
            ("example.com", ".example.com", false),
            ("login.example.com", ".example.com", false),
        ];
        for (host, rp, ok) in cases {
            assert_eq!(rp_id_valid_for(host, rp), ok, "{host} / {rp}");
        }
    }

    #[test]
    fn invalid_punycode_rp_id_is_refused() {
        assert!(!rp_id_valid_for("a.example.com", "xn--0.example.com"));
        assert!(!rp_id_valid_for("xn--0.example.com", "xn--0.example.com"));
    }

    /// DNS label; `xn--` labels are left out: random ones are invalid punycode, so the URL does
    /// not parse and nothing matches (fails closed).
    fn label() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,10}[a-z0-9]".prop_filter("invalid punycode", |l| !l.starts_with("xn--"))
    }

    proptest! {
        #[test]
        fn registrable_domain_is_valid_for_every_subdomain(
            sub in label(),
            base in prop::sample::select(vec!["example.com", "example.co.uk", "alice.github.io"]),
        ) {
            let host = format!("{sub}.{base}");
            prop_assert!(rp_id_valid_for(&host, base));
            prop_assert!(rp_id_valid_for(&host, &host));
            prop_assert!(!rp_id_valid_for(base, &host));
            let lookalike = format!("{sub}-{base}");
            prop_assert!(!rp_id_valid_for(&lookalike, base));
        }

        #[test]
        fn arbitrary_input_never_panics(host in ".{0,40}", rp in ".{0,40}") {
            let _ = rp_id_valid_for(&host, &rp);
        }
    }
}
