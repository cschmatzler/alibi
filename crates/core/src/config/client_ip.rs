use super::IpAddressConfig;
use crate::utils::ip::{Network, resolve_forwarded};
use std::collections::HashMap;

impl IpAddressConfig {
    /// Return configured entries that cannot match a trusted proxy.
    pub fn invalid_trusted_proxies(&self) -> impl Iterator<Item = &str> {
        self.trusted_proxies
            .iter()
            .map(String::as_str)
            .filter(|value| Network::parse(value).is_none())
    }

    /// Resolve a forwarded client address using the initialized IP policy.
    ///
    /// Trusted proxy matching uses the full address before IPv6 grouping.
    /// A malformed hop fails that header closed; the next configured header
    /// may still resolve an address. Tracking opt-out also disables fallback.
    #[must_use]
    pub fn resolve_ip(&self, headers: &HashMap<String, String>) -> Option<String> {
        if self.disable_ip_tracking {
            return None;
        }
        let proxies = self
            .trusted_proxies
            .iter()
            .filter_map(|value| Network::parse(value))
            .collect::<Vec<_>>();
        self.headers
            .iter()
            .find_map(|name| {
                headers
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .and_then(|(_, value)| resolve_forwarded(value, &proxies, self.ipv6_subnet))
            })
            .or_else(|| self.localhost_fallback.then(|| "127.0.0.1".to_owned()))
    }
}

// LCOV_EXCL_START
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_chains_select_the_first_untrusted_hop_from_the_right() {
        for (proxies, chain, expected) in [
            (vec![], "198.51.100.7", Some("198.51.100.7")),
            (vec![], "198.51.100.7, 10.0.0.1", None),
            (vec!["invalid"], "198.51.100.7, 10.0.0.1", None),
            (
                vec!["10.0.0.0/8"],
                "203.0.113.99, 198.51.100.7, 10.0.0.1",
                Some("198.51.100.7"),
            ),
            (vec!["10.0.0.0/8"], "10.0.0.2, 10.0.0.1", None),
            (
                vec!["10.0.0.0/8"],
                "198.51.100.7, malformed, 10.0.0.1",
                None,
            ),
        ] {
            let config = IpAddressConfig {
                trusted_proxies: proxies.into_iter().map(str::to_owned).collect(),
                localhost_fallback: false,
                ..Default::default()
            };
            let headers = HashMap::from([("X-Forwarded-For".into(), chain.into())]);
            assert_eq!(config.resolve_ip(&headers).as_deref(), expected, "{chain}");
        }
    }

    #[test]
    fn malformed_header_falls_back_but_tracking_opt_out_never_does() {
        let mut config = IpAddressConfig {
            headers: vec!["x-forwarded-for".into(), "x-real-ip".into()],
            trusted_proxies: vec!["10.0.0.0/8".into()],
            localhost_fallback: true,
            ..Default::default()
        };
        let headers = HashMap::from([
            (
                "x-forwarded-for".into(),
                "198.51.100.7, bad-hop, 10.0.0.1".into(),
            ),
            ("x-real-ip".into(), "203.0.113.8".into()),
        ]);
        assert_eq!(config.resolve_ip(&headers).as_deref(), Some("203.0.113.8"));
        assert_eq!(
            config.resolve_ip(&HashMap::new()).as_deref(),
            Some("127.0.0.1")
        );
        config.disable_ip_tracking = true;
        assert_eq!(config.resolve_ip(&headers), None);
        assert_eq!(config.resolve_ip(&HashMap::new()), None);
    }

    #[test]
    fn ipv6_proxy_trust_is_checked_before_grouping_the_client_address() {
        let config = IpAddressConfig {
            trusted_proxies: vec!["2001:db8:abcd:12::1/128".into()],
            ipv6_subnet: 64.0,
            localhost_fallback: false,
            ..Default::default()
        };
        let headers = HashMap::from([(
            "x-forwarded-for".into(),
            "203.0.113.99, 2001:db8:abcd:12::2, 2001:db8:abcd:12::1".into(),
        )]);
        assert_eq!(
            config.resolve_ip(&headers).as_deref(),
            Some("2001:0db8:abcd:0012:0000:0000:0000:0000")
        );
    }

    #[test]
    fn dotted_ipv4_tails_expand_into_two_hex_groups() {
        let config = IpAddressConfig {
            ipv6_subnet: 128.0,
            localhost_fallback: false,
            ..Default::default()
        };
        for (address, expected) in [
            // Not IPv4-mapped: the dotted tail follows a non-mapped prefix.
            (
                "::ffff:808:127.0.0.1",
                "0000:0000:0000:0000:ffff:0808:7f00:0001",
            ),
            (
                "::ffff:808:7f00:1",
                "0000:0000:0000:0000:ffff:0808:7f00:0001",
            ),
            (
                "64:ff9b::192.0.2.33",
                "0064:ff9b:0000:0000:0000:0000:c000:0221",
            ),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("::FFFF:C000:0201", "192.0.2.1"),
        ] {
            let headers = HashMap::from([("x-forwarded-for".into(), address.into())]);
            assert_eq!(
                config.resolve_ip(&headers).as_deref(),
                Some(expected),
                "{address}"
            );
        }
        // CIDR matching reads the expanded groups too.
        let config = IpAddressConfig {
            trusted_proxies: vec!["64:ff9b::c000:200/120".into()],
            localhost_fallback: false,
            ..Default::default()
        };
        let headers = HashMap::from([(
            "x-forwarded-for".into(),
            "198.51.100.7, 64:ff9b::192.0.2.33".into(),
        )]);
        assert_eq!(config.resolve_ip(&headers).as_deref(), Some("198.51.100.7"));
    }
}
// LCOV_EXCL_STOP
