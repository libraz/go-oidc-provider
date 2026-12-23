//nolint:testpackage // exercises the unexported classifyAddr verdicts.
package netsec

import (
	"net"
	"testing"
)

// TestClassifyAddr_SpecialPurposeRanges pins that every range able to route
// into the deployment's own network is refused by default, including an IPv4
// target reached through a translated or tunnelled IPv6 address.
//
// Tracks: CVE-2026-102689 — an address check with a gap let a client-supplied
// URL reach an internal destination.
func TestClassifyAddr_SpecialPurposeRanges(t *testing.T) {
	t.Parallel()

	for _, ip := range []string{
		"0.1.2.3", "100.64.0.1", "100.127.255.254", "192.0.0.8", "198.18.0.1", "198.19.255.254",
		"224.0.0.251", "239.1.1.1", "240.0.0.1", "255.255.255.255",
		"::ffff:100.64.0.1", "::7f00:1",
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b:1::a00:1",
		"2002:a00:1::1", "2002:808:808::1", "2001:0:1::1", "2001:2::1",
		"100::1", "5f00::1", "fec0::1", "ff02::1",
	} {
		if got := (Options{}).classifyAddr(mustIP(t, ip)); got != addrDeniedPrivate {
			t.Errorf("classifyAddr(%s) = %v, want addrDeniedPrivate", ip, got)
		}
		if got := (Options{AllowLoopback: true}).classifyAddr(mustIP(t, ip)); got != addrDeniedPrivate {
			t.Errorf("AllowLoopback classifyAddr(%s) = %v, want addrDeniedPrivate", ip, got)
		}
		if got := (Options{AllowPrivate: true}).classifyAddr(mustIP(t, ip)); got != addrAllowed {
			t.Errorf("AllowPrivate classifyAddr(%s) = %v, want addrAllowed", ip, got)
		}
	}
}

// TestClassifyAddr_PublicNeighbours guards the range edges and the NAT64
// spelling of a public host, which is how a DNS64 network names every
// IPv4-only peer.
func TestClassifyAddr_PublicNeighbours(t *testing.T) {
	t.Parallel()

	for _, ip := range []string{
		"1.0.0.1", "100.63.255.255", "100.128.0.1", "192.0.1.1", "198.17.255.255", "198.20.0.1", "223.255.255.254",
		"64:ff9b::808:808", "2001:4860:4860::8888", "2606:4700:4700::1111",
	} {
		if got := (Options{}).classifyAddr(mustIP(t, ip)); got != addrAllowed {
			t.Errorf("classifyAddr(%s) = %v, want addrAllowed", ip, got)
		}
	}
}

// TestClassifyAddr_MetadataSurvivesOptIn pins that no opt-in admits a
// credential endpoint, whichever way its address is spelled.
func TestClassifyAddr_MetadataSurvivesOptIn(t *testing.T) {
	t.Parallel()

	// Written out, not read from cloudMetadataIPs, so an entry lost there fails.
	endpoints := []string{
		"169.254.169.254", "fd00:ec2::254", "169.254.170.2", "169.254.170.23", "fd00:ec2::23", "fd20:ce::254",
		"169.254.169.252", "168.63.129.16", "fd00:c1::a9fe:a9fe", "192.0.0.192", "100.100.100.200",
		"169.254.0.23", "169.254.42.42", "fd00:42::42",
	}
	if len(cloudMetadataIPs) != len(endpoints) {
		t.Errorf("the deny list holds %d addresses, this test %d", len(cloudMetadataIPs), len(endpoints))
	}
	spellings := []string{"::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a9fe:a9fe", "2002:a9fe:a9fe::1"}
	for _, ip := range append(spellings, endpoints...) {
		for _, opts := range []Options{{}, {AllowPrivate: true}, {AllowLoopback: true}} {
			if got := opts.classifyAddr(mustIP(t, ip)); got != addrDeniedMetadata {
				t.Errorf("classifyAddr(%s) = %v, want addrDeniedMetadata", ip, got)
			}
		}
	}
}

func TestIsPrivateIP_MalformedAddressIsRefused(t *testing.T) {
	t.Parallel()
	if !IsPrivateIP(net.IP{1, 2, 3}) {
		t.Error("a malformed address must not be dialable")
	}
}

func mustIP(t *testing.T, s string) net.IP {
	t.Helper()
	ip := net.ParseIP(s)
	if ip == nil {
		t.Fatalf("invalid fixture %q", s)
	}
	return ip
}
