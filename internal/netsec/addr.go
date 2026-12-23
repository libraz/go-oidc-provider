package netsec

import (
	"net"
	"net/netip"
	"slices"
	"strings"
)

// IsLocalHostname reports whether host is a literal "localhost" string
// or one of its common variants. The match is case-insensitive because
// DNS is. The check is independent of [IsPrivateIP] because some peers
// resolve "localhost" to a public-looking record (split-horizon DNS)
// and the OP wants to refuse the textual form regardless.
func IsLocalHostname(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "localhost.", "ip6-localhost", "ip6-loopback":
		return true
	default:
		return false
	}
}

// nonPublicPrefixes are the special-purpose ranges (IANA IPv4 / IPv6
// Special-Purpose Address Registries) that can route to a host inside the
// deployment's own network. The documentation ranges are left out: no route
// carries them, so they give a peer nothing to reach.
//
//nolint:gochecknoglobals // closed deny-list table.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"; Linux dials it as loopback
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 shared space: CGNAT, overlay and pod networks
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("224.0.0.0/4"),    // multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved and limited broadcast
	netip.MustParsePrefix("::/96"),          // unspecified, loopback, IPv4-compatible
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 local-use NAT64
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("2001:2::/48"),    // benchmarking
	netip.MustParsePrefix("2002::/16"),      // 6to4
	netip.MustParsePrefix("5f00::/16"),      // SRv6 SIDs
	netip.MustParsePrefix("fc00::/7"),       // unique local
	netip.MustParsePrefix("fe80::/10"),      // link-local
	netip.MustParsePrefix("fec0::/10"),      // deprecated site-local
	netip.MustParsePrefix("ff00::/8"),       // multicast
}

// Prefixes whose addresses carry an IPv4 address the packet ends up at.
//
//nolint:gochecknoglobals // immutable prefixes.
var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUse  = netip.MustParsePrefix("64:ff9b:1::/48")
	ipv4Compatible = netip.MustParsePrefix("::/96")
	sixToFour      = netip.MustParsePrefix("2002::/16")
)

// embeddedIPv4 returns the IPv4 address a translated or tunnelled IPv6
// address delivers to: the low 32 bits for NAT64 and IPv4-compatible
// addresses, bits 16-47 for 6to4.
func embeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	switch {
	case nat64WellKnown.Contains(addr), nat64LocalUse.Contains(addr), ipv4Compatible.Contains(addr):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(addr):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	default:
		return netip.Addr{}, false
	}
}

// IsPrivateIP reports whether ip is an address the OP must not dial on
// behalf of a peer: one inside [nonPublicPrefixes], a NAT64 address whose
// embedded IPv4 address is, or a cloud-metadata literal
// ([IsCloudMetadataIP], folded in so callers have a single "is this
// address safe to dial" predicate). A NAT64 address for a public host is
// not private: on a DNS64 network every IPv4-only peer resolves to one.
//
// The function returns false for a nil ip; callers that want to refuse
// "no address" should check len(addrs) == 0 separately.
func IsPrivateIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ip != nil
	}
	addr = addr.Unmap()
	if inNonPublicPrefix(addr) || IsCloudMetadataIP(ip) {
		return true
	}
	v4, ok := embeddedIPv4(addr)
	return ok && inNonPublicPrefix(v4)
}

func inNonPublicPrefix(addr netip.Addr) bool {
	return slices.ContainsFunc(nonPublicPrefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// cloudMetadataIPs is the closed list of provider endpoints that hand
// instance or workload credentials to any caller on the host. It lists
// exact addresses, not the wider link-local space (which [IsPrivateIP]
// already covers), so [IsCloudMetadataIP] stays false for legitimate
// link-local services when the deployment opts into
// [Options.AllowPrivate].
//
//nolint:gochecknoglobals // closed deny-list table.
var cloudMetadataIPs = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),    // AWS, GCP, Azure, OCI, OpenStack, DigitalOcean, Hetzner
	netip.MustParseAddr("fd00:ec2::254"),      // AWS EC2
	netip.MustParseAddr("169.254.170.2"),      // AWS ECS task credentials
	netip.MustParseAddr("169.254.170.23"),     // AWS EKS Pod Identity
	netip.MustParseAddr("fd00:ec2::23"),       // AWS EKS Pod Identity
	netip.MustParseAddr("fd20:ce::254"),       // GCP
	netip.MustParseAddr("169.254.169.252"),    // GKE metadata server
	netip.MustParseAddr("168.63.129.16"),      // Azure WireServer; a public address no range covers
	netip.MustParseAddr("fd00:c1::a9fe:a9fe"), // OCI
	netip.MustParseAddr("192.0.0.192"),        // OCI Classic
	netip.MustParseAddr("100.100.100.200"),    // Alibaba Cloud
	netip.MustParseAddr("169.254.0.23"),       // Tencent Cloud
	netip.MustParseAddr("169.254.42.42"),      // Scaleway
	netip.MustParseAddr("fd00:42::42"),        // Scaleway
}

// IsCloudMetadataIP reports whether ip is one of the cloud-provider
// metadata service addresses, written directly, IPv4-mapped, or embedded
// in a NAT64 / 6to4 address. Cloud metadata services hand out IAM
// credentials over plain HTTP without any authentication header, so a
// successful SSRF to one of these is functionally a credential leak.
//
// [Options.AllowPrivate] suppresses the broader [IsPrivateIP] gate but
// MUST NOT suppress this one — the opt-in is documented as "I run RPs
// on a private LAN", not "I want to expose cloud credentials". Every
// caller that consults [Options.AllowPrivate] re-checks
// [IsCloudMetadataIP] independently so the carve-out is structural.
func IsCloudMetadataIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if slices.Contains(cloudMetadataIPs, addr) {
		return true
	}
	v4, ok := embeddedIPv4(addr)
	return ok && slices.Contains(cloudMetadataIPs, v4)
}
