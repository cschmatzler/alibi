//! IP normalization and trusted proxy selection.

use super::javascript::trim;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

struct Address {
    bytes: Vec<u8>,
    ipv6_groups: Option<[u16; 8]>,
}

impl Address {
    fn parse(value: &str) -> Option<Self> {
        match value.parse::<IpAddr>().ok()? {
            IpAddr::V4(ip) => Some(Self {
                bytes: ip.octets().to_vec(),
                ipv6_groups: None,
            }),
            IpAddr::V6(ip) => {
                if let Some(mapped) = mapped_ipv4(value, ip) {
                    return Some(Self {
                        bytes: mapped.octets().to_vec(),
                        ipv6_groups: None,
                    });
                }
                // The parsed segments include both halves of any dotted tail.
                Some(Self {
                    bytes: ip.octets().to_vec(),
                    ipv6_groups: Some(ip.segments()),
                })
            }
        }
    }

    fn normalize(self, prefix: f64) -> String {
        let Some(groups) = self.ipv6_groups else {
            return self
                .bytes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(".");
        };
        let mut bits = if prefix.is_nan() {
            128.0
        } else {
            prefix.floor().clamp(0.0, 128.0)
        };
        groups
            .into_iter()
            .map(|group| {
                let retained = (0..16_u16)
                    .filter(|bit| f64::from(*bit) < bits)
                    .fold(0_u16, |mask, bit| mask | (1 << (15 - bit)));
                bits -= 16.0;
                format!("{:04x}", group & retained)
            })
            .collect::<Vec<_>>()
            .join(":")
    }
}

fn mapped_ipv4(value: &str, ip: Ipv6Addr) -> Option<Ipv4Addr> {
    // The pinned parser accepts two dotted forms before comparing expanded hex groups.
    if let Some((head, tail)) = value.rsplit_once(':')
        && let Ok(ip) = tail.parse::<Ipv4Addr>()
        && (head.eq_ignore_ascii_case("::ffff")
            || (head.split(':').count() == 6
                && head
                    .rsplit(':')
                    .next()
                    .is_some_and(|group| group.eq_ignore_ascii_case("ffff"))))
    {
        return Some(ip);
    }
    if value.contains(":ffff:") {
        return ip.to_ipv4_mapped();
    }
    None
}

pub(crate) struct Network {
    bytes: Vec<u8>,
    prefix: u8,
}

impl Network {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let (ip, prefix) = value
            .rsplit_once('/')
            .map_or((value, None), |(ip, prefix)| (ip, Some(prefix)));
        let address = Address::parse(ip)?;
        let maximum = u8::try_from(address.bytes.len() * 8).ok()?;
        let prefix = if let Some(prefix) = prefix {
            if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            prefix
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= maximum)?
        } else {
            maximum
        };
        Some(Self {
            bytes: address.bytes,
            prefix,
        })
    }

    fn contains(&self, bytes: &[u8]) -> bool {
        if bytes.len() != self.bytes.len() {
            return false;
        }
        let mut remaining = self.prefix;
        for (ip, network) in bytes.iter().zip(&self.bytes) {
            if remaining == 0 {
                break;
            }
            let mask = u8::MAX << (8 - remaining.min(8));
            if ip & mask != network & mask {
                return false;
            }
            remaining = remaining.saturating_sub(8);
        }
        true
    }
}

/// Validate an IPv4 or IPv6 literal.
#[must_use]
pub fn is_valid_ip(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
}

/// Expand IPv6 and group it by prefix length. IPv4-mapped addresses use the embedded IPv4.
#[must_use]
pub fn normalize_ip(value: &str, ipv6_subnet: Option<f64>) -> String {
    Address::parse(value).map_or_else(
        || value.to_lowercase(),
        |ip| ip.normalize(ipv6_subnet.unwrap_or(64.0)),
    )
}

/// Return proxy entries that do not name a valid address or network.
#[must_use]
pub fn find_invalid_trusted_proxies(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .filter(|entry| Network::parse(entry).is_none())
        .cloned()
        .collect()
}

/// Select the first untrusted IP from the right of a configured proxy chain.
#[must_use]
pub fn get_ip_from_header(
    value: &str,
    trusted_proxies: &[String],
    ipv6_subnet: Option<f64>,
) -> Option<String> {
    let proxies = trusted_proxies
        .iter()
        .filter_map(|entry| Network::parse(entry))
        .collect::<Vec<_>>();
    resolve_forwarded(value, &proxies, ipv6_subnet.unwrap_or(64.0))
}

pub(crate) fn resolve_forwarded(value: &str, proxies: &[Network], prefix: f64) -> Option<String> {
    let hops = value
        .split(',')
        .map(trim)
        .filter(|hop| !hop.is_empty())
        .collect::<Vec<_>>();
    if proxies.is_empty() {
        let [hop] = hops.as_slice() else {
            return None;
        };
        return Some(Address::parse(hop)?.normalize(prefix));
    }
    for hop in hops.iter().rev() {
        let ip = Address::parse(hop)?;
        if !proxies.iter().any(|proxy| proxy.contains(&ip.bytes)) {
            return Some(ip.normalize(prefix));
        }
    }
    None
}

/// Keep IP and path distinct when constructing a rate limit key.
#[must_use]
pub fn create_rate_limit_key(ip: &str, path: &str) -> String {
    format!("{ip}|{path}")
}
