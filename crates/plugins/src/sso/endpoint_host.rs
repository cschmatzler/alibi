//! Literal host admission matching the reference's public-routability policy.

pub(crate) use alibi_core::utils::host::is_public_routable_host as public;

// LCOV_EXCL_START
#[cfg(test)]
mod tests {
    use super::public;

    #[test]
    fn ipv6_is_public_only_inside_global_unicast() {
        for host in [
            "2000::1",
            "3ffe::1",
            "3fff:1000::1",
            "[2a00:1450:4001:828::200e]",
            "2002:808:808::1",
        ] {
            assert!(public(host), "{host}");
        }
        for host in [
            "100:0:0:1::1",
            "200::1",
            "4000::1",
            "8000::1",
            "f000::1",
            "fe00::1",
            "fec0::1",
            "5f00::1",
            "0:1::1",
            "1::1",
            "::200:5efe:7f00:1",
            // IPv4-translated (RFC 2765), distinct from IPv4-mapped.
            "::ffff:0:7f00:1",
            // A dotted tail after a non-mapped prefix is not IPv4-mapped.
            "::ffff:808:127.0.0.1",
            "64:ff9b:1::1",
            "2001:db8::1",
            "3fff::1",
            "2001:2::1",
            "2001::1",
            "2002:7f00:1::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!public(host), "{host}");
        }
    }

    #[test]
    fn nat64_takes_the_class_of_its_embedded_ipv4() {
        assert!(public("64:ff9b::808:808"));
        assert!(public("64:ff9b::5db8:d822"));
        assert!(!public("64:ff9b::7f00:1"));
        assert!(!public("64:ff9b::a9fe:a9fe"));
        assert!(!public("64:ff9b::"));
    }
}
// LCOV_EXCL_STOP
