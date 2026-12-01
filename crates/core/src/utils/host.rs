//! Classification of IP literals and special-use host names.

use super::javascript::trim;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Semantic category of an IP literal or a domain name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HostKind {
    Loopback,
    Localhost,
    Unspecified,
    Private,
    LinkLocal,
    SharedAddressSpace,
    Documentation,
    Benchmarking,
    Multicast,
    Broadcast,
    Reserved,
    CloudMetadata,
    Public,
}

/// Syntactic representation of a normalized host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HostLiteral {
    Ipv4,
    Ipv6,
    Fqdn,
}

/// Lowercase host classification, with IPv6 expanded to eight four-digit groups.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HostClassification {
    pub kind: HostKind,
    pub literal: HostLiteral,
    pub canonical: String,
}

fn host_without_port(host: &str) -> &str {
    if host.starts_with('[') {
        return host.find(']').map_or(host, |end| &host[..=end]);
    }
    if let Some((hostname, tail)) = host.split_once(':')
        && !tail.contains(':')
    {
        return hostname;
    }
    host
}

fn normalized_host(host: &str) -> String {
    let host = host_without_port(trim(host));
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let host = host.split_once('%').map_or(host, |(address, _)| address);
    host.trim_end_matches('.').to_lowercase()
}

fn classify_ipv4(ip: Ipv4Addr) -> HostKind {
    use HostKind::*;
    if ip.is_unspecified() {
        return Unspecified;
    }
    if ip == Ipv4Addr::BROADCAST {
        return Broadcast;
    }
    let value = u32::from(ip);
    for (prefix, bits, kind) in [
        ([127, 0, 0, 0], 8, Loopback),
        ([10, 0, 0, 0], 8, Private),
        ([172, 16, 0, 0], 12, Private),
        ([192, 168, 0, 0], 16, Private),
        ([169, 254, 0, 0], 16, LinkLocal),
        ([100, 64, 0, 0], 10, SharedAddressSpace),
        ([192, 0, 2, 0], 24, Documentation),
        ([198, 51, 100, 0], 24, Documentation),
        ([203, 0, 113, 0], 24, Documentation),
        ([198, 18, 0, 0], 15, Benchmarking),
        ([224, 0, 0, 0], 4, Multicast),
        ([0, 0, 0, 0], 8, Reserved),
        ([192, 0, 0, 0], 24, Reserved),
        ([192, 88, 99, 0], 24, Reserved),
        ([240, 0, 0, 0], 4, Reserved),
    ] {
        let mask = u32::MAX << (32 - bits);
        if value & mask == u32::from(Ipv4Addr::from(prefix)) & mask {
            return kind;
        }
    }
    Public
}

fn classify_ipv6(ip: Ipv6Addr) -> HostKind {
    use HostKind::*;
    if ip.is_unspecified() {
        return Unspecified;
    }
    if ip.is_loopback() {
        return Loopback;
    }
    if ip.is_multicast() {
        return Multicast;
    }
    if ip.is_unicast_link_local() {
        return LinkLocal;
    }
    if ip.is_unique_local() {
        return Private;
    }
    let segments = ip.segments();
    let embedded_v4 = |high, low| {
        let value = (u32::from(high) << 16) | u32::from(low);
        classify_ipv4(Ipv4Addr::from(value))
    };
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return if embedded_v4(segments[6], segments[7]) == Public {
            Public
        } else {
            Reserved
        };
    }
    if segments[0] & 0xe000 != 0x2000 || segments[..2] == [0x2001, 0] {
        return Reserved;
    }
    if segments[..2] == [0x2001, 0xdb8] || (segments[0] == 0x3fff && segments[1] & 0xf000 == 0) {
        return Documentation;
    }
    if segments[..3] == [0x2001, 2, 0] {
        return Benchmarking;
    }
    if segments[0] == 0x2002 && embedded_v4(segments[1], segments[2]) != Public {
        return Reserved;
    }
    Public
}

fn ip_host(ip: IpAddr) -> HostClassification {
    match ip {
        IpAddr::V4(ip) => HostClassification {
            kind: classify_ipv4(ip),
            literal: HostLiteral::Ipv4,
            canonical: ip.to_string(),
        },
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return ip_host(IpAddr::V4(mapped));
            }
            let [a, b, c, d, e, f, g, h] = ip.segments();
            HostClassification {
                kind: classify_ipv6(ip),
                literal: HostLiteral::Ipv6,
                canonical: format!(
                    "{a:04x}:{b:04x}:{c:04x}:{d:04x}:{e:04x}:{f:04x}:{g:04x}:{h:04x}"
                ),
            }
        }
    }
}

/// Classify a hostname or IP literal after stripping ports, brackets, and zone identifiers.
#[must_use]
pub fn classify_host(host: &str) -> HostClassification {
    let canonical = normalized_host(host);
    if let Ok(ip) = canonical.parse() {
        return ip_host(ip);
    }
    let kind = match canonical.as_str() {
        "" => HostKind::Reserved,
        "metadata.google.internal"
        | "metadata.goog"
        | "metadata"
        | "instance-data"
        | "instance-data.ec2.internal" => HostKind::CloudMetadata,
        host if host == "localhost" || host.ends_with(".localhost") => HostKind::Localhost,
        _ => HostKind::Public,
    };
    HostClassification {
        kind,
        literal: HostLiteral::Fqdn,
        canonical,
    }
}

/// Check for an IP literal in a loopback range.
#[must_use]
pub fn is_loopback_ip(host: &str) -> bool {
    classify_host(host).kind == HostKind::Loopback
}

/// Check for a loopback IP literal or a localhost name.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    matches!(
        classify_host(host).kind,
        HostKind::Loopback | HostKind::Localhost
    )
}

/// Classify a literal or host name before any separate DNS validation.
#[must_use]
pub fn is_public_routable_host(host: &str) -> bool {
    classify_host(host).kind == HostKind::Public
}
