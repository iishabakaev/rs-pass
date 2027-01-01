use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `ip` is a public unicast address. Built from stable predicates (no
/// `IpAddr::is_global`): private, loopback, link-local, CGNAT, documentation, benchmarking,
/// broadcast, multicast, unspecified, unique-local and site-local addresses are not, nor
/// IPv6 forms that carry or tunnel to an IPv4 address (mapped, compatible, NAT64, 6to4) unless
/// that address is public; Teredo and discard-only prefixes never are.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => embedded_v4(v6).map_or_else(|| public_v6(v6), public_v4),
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let cgnat = a == 100 && (64..128).contains(&b);
    let benchmarking = a == 198 && (b == 18 || b == 19);
    let reserved = a >= 240 || a == 0;
    let protocol_assignments = a == 192 && b == 0 && ip.octets()[2] == 0;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || cgnat
        || benchmarking
        || reserved
        || protocol_assignments)
}

/// IPv4 address an IPv6 address stands for: mapped `::ffff:0:0/96`, compatible `::/96`,
/// NAT64 `64:ff9b::/96`, 6to4 `2002::/16`.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return Some(mapped);
    }
    let seg = ip.segments();
    let join = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    // Unspecified and loopback also map into the rejected IPv4 0.0.0.0/8.
    let compatible = seg[..6] == [0; 6];
    let nat64 = seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
    if compatible || nat64 {
        Some(join(seg[6], seg[7]))
    } else if seg[0] == 0x2002 {
        Some(join(seg[1], seg[2]))
    } else {
        None
    }
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // IANA allocates native global unicast from 2000::/3. IPv4 translations were
    // checked separately. Both documentation prefixes fall within global unicast.
    if s[0] & 0xe000 != 0x2000
        || s[..2] == [0x2001, 0xdb8]
        || (s[0] == 0x3fff && s[1] & 0xf000 == 0)
    {
        return false;
    }
    // 2001::/23 is reserved for protocols. Only its globally reachable assignments
    // pass, excluding Teredo and benchmark space.
    if s[0] == 0x2001 && s[1] < 0x200 {
        return (s[..7] == [0x2001, 1, 0, 0, 0, 0, 0] && (1..=3).contains(&s[7]))
            || s[1] == 3
            || s[..3] == [0x2001, 4, 0x112]
            || (0x20..=0x3f).contains(&s[1]);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::is_public;

    #[test]
    fn rejects_ipv6_forms_of_private_ipv4_and_tunnels() {
        for ip in [
            "::10.0.0.1",
            "::2",
            "::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::a00:1",
            "2002:a00:1::1",
            "2002:c0a8:101::1",
            "2001:0:4136:e378::1",
            "fec0::1",
            "100::1",
            "192.0.0.8",
        ] {
            assert!(!is_public(ip.parse().expect("ip")), "{ip}");
        }
        for ip in ["64:ff9b::808:808", "2002:808:808::1", "::8.8.8.8"] {
            assert!(is_public(ip.parse().expect("ip")), "{ip}");
        }
    }

    #[test]
    fn rejects_non_public_addresses() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "3fff:fff::1",
            "2001:2::1",
            "100:0:0:1::1",
            "5f00::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(ip.parse().expect("ip")), "{ip}");
        }
        for ip in [
            "93.184.216.34",
            "1.1.1.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "2001:4:112::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(ip.parse().expect("ip")), "{ip}");
        }
    }
}
