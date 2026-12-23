// Package proxy parses [X-Forwarded-*] headers when the request arrives from a
// trusted reverse proxy. Untrusted requests fall back to
// [http.Request.RemoteAddr] so a hostile client cannot spoof its source IP or
// scheme by injecting headers.
// The package operates on raw values (CIDR strings, RemoteAddr strings) so it
// does not depend on the rest of the OIDC stack and can be unit-tested in
// isolation.
package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Canonical names of the forwarded headers [Resolve] consumes.
const (
	headerForwardedFor   = "X-Forwarded-For"
	headerForwardedProto = "X-Forwarded-Proto"
	headerForwardedHost  = "X-Forwarded-Host"
)

// Trust is an immutable, concurrency-safe set of trusted proxy CIDRs that
// determines whether [X-Forwarded-*] headers may be honoured. The zero value is
// usable and rejects every header — equivalent to "no proxy configured".
type Trust struct {
	cidrs        []netip.Prefix
	allowedHosts map[string]struct{}
}

// NewTrust parses the supplied CIDR strings and returns an immutable [Trust]
// value. An empty input yields a trust that rejects every forwarded header,
// which is the safe default when running without a reverse proxy.
// CIDRs may be IPv4 or IPv6 in standard "prefix/length" notation. Empty
// strings are rejected so configuration mistakes surface at startup rather
// than silently widening the trust boundary.
//
// The returned trust does not enforce an X-Forwarded-Host allowlist; use
// [NewTrustWithHosts] when the embedder needs the OP to honour XFH only for
// specific hostnames.
func NewTrust(cidrs []string) (*Trust, error) {
	return NewTrustWithHosts(cidrs, nil)
}

// NewTrustWithHosts is the variant of [NewTrust] that additionally accepts a
// list of hostnames the OP will honour in X-Forwarded-Host. Hostnames are
// compared case-insensitively against the value of XFH (port stripped) and
// any value outside the allowlist is silently ignored — the caller falls
// back to r.Host. An empty list disables the XFH allowlist; pass the issuer
// host explicitly to keep XFH honoured only for the canonical issuer.
func NewTrustWithHosts(cidrs, allowedHosts []string) (*Trust, error) {
	parsed, err := ParseCIDRs(cidrs)
	if err != nil {
		return nil, err
	}
	t := &Trust{cidrs: parsed}
	if len(allowedHosts) > 0 {
		t.allowedHosts = make(map[string]struct{}, len(allowedHosts))
		for _, h := range allowedHosts {
			h = strings.TrimSpace(h)
			if h == "" {
				return nil, errors.New("proxy: allowed host must not be empty")
			}
			t.allowedHosts[strings.ToLower(h)] = struct{}{}
		}
	}
	return t, nil
}

// ParseCIDRs parses a trusted-proxy list with [ParseCIDR] and fails on the
// first bad entry.
func ParseCIDRs(cidrs []string) ([]netip.Prefix, error) {
	parsed := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := ParseCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid CIDR %q: %w", raw, err)
		}
		parsed = append(parsed, p)
	}
	return parsed, nil
}

// ParseCIDR parses one "prefix/length" entry of a trusted-proxy list into the
// masked, unmapped form peers are compared against. Surrounding space is
// ignored; an empty, bare or zoned address is refused.
func ParseCIDR(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, errors.New("entry is empty")
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	p, err = unmapPrefix(p)
	if err != nil {
		return netip.Prefix{}, err
	}
	return p.Masked(), nil
}

// EveryAddress returns the first prefix of length 0, which contains every
// address of its family.
func EveryAddress(prefixes []netip.Prefix) (netip.Prefix, bool) {
	for _, p := range prefixes {
		if p.Bits() == 0 {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// unmapPrefix rewrites an IPv4-mapped IPv6 prefix ("::ffff:10.0.0.0/104") to
// the IPv4 range it names, because peers are compared in unmapped form. A
// mapped prefix wider than the IPv4 space names no such range and is refused.
func unmapPrefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.Addr().Is4In6() {
		return p, nil
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, errors.New("IPv4-mapped prefix is shorter than /96")
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96), nil
}

// hostAllowed reports whether the supplied X-Forwarded-Host value is in the
// allowlist. When no allowlist is configured the function returns true so
// the legacy behaviour (honour any XFH from a trusted proxy) is preserved.
//
// An exact match wins, so an entry with a port or a bare IPv6 literal works
// as registered. Otherwise the comparison strips an optional port suffix
// (":8443") on hostnames and bracketed IPv6 literals ("[::1]:443").
func (t *Trust) hostAllowed(xfh string) bool {
	if t == nil || len(t.allowedHosts) == 0 {
		return true
	}
	if _, ok := t.allowedHosts[strings.ToLower(xfh)]; ok {
		return true
	}
	host := xfh
	switch {
	case strings.HasPrefix(host, "["):
		// Bracketed IPv6: keep the brackets, drop any "]:port" suffix.
		if i := strings.Index(host, "]"); i >= 0 {
			host = host[:i+1]
		}
	default:
		if i := strings.LastIndexByte(host, ':'); i >= 0 {
			host = host[:i]
		}
	}
	_, ok := t.allowedHosts[strings.ToLower(host)]
	return ok
}

// IsConfigured reports whether the trust has at least one CIDR. Callers use
// it to tell an unconfigured trust apart from one that rejects a given peer.
func (t *Trust) IsConfigured() bool { return t != nil && len(t.cidrs) > 0 }

// Contains reports whether the given remote address (as parsed by [Parse])
// falls inside any configured CIDR. The zone of a link-local peer is ignored:
// a prefix cannot carry one, and [netip.Prefix.Contains] never matches it.
func (t *Trust) Contains(addr netip.Addr) bool {
	if t == nil {
		return false
	}
	addr = addr.WithZone("")
	for _, p := range t.cidrs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Resolved holds the values derived from a request once forwarded headers have
// been considered. ClientIP is always populated; Scheme falls back to the
// scheme on the [http.Request] URL when no trusted forwarding is in effect.
type Resolved struct {
	// ClientIP is the address considered authoritative for the request.
	ClientIP netip.Addr

	// Scheme is the request scheme that should be honoured for security
	// decisions (cookie Secure flag, HSTS, redirect_uri scheme matching).
	Scheme string

	// Host is the host header that should be used for issuer / discovery
	// URL validation. May be empty if the request and headers omit it.
	Host string

	// Trusted reports whether the request came from a CIDR in the trust
	// list. When false, forwarded headers were ignored.
	Trusted bool
}

// Resolve inspects r and t to produce a [Resolved] view of the request.
// Behaviour matrix:
//   - Trust empty                       → forwarded headers ignored, scheme
//     comes from r.URL/r.TLS, ClientIP from r.RemoteAddr.
//   - Trust set, RemoteAddr ∉ trust     → forwarded headers ignored, audit
//     callers should log proxy.untrusted.
//   - Trust set, RemoteAddr ∈ trust     → walk X-Forwarded-For from right to
//     left, return the first value outside the trust as the client IP, and
//     honour X-Forwarded-Proto / X-Forwarded-Host.
func Resolve(r *http.Request, t *Trust) Resolved {
	res := Resolved{
		Scheme: requestScheme(r),
		Host:   r.Host,
	}
	remote, ok := parseRemoteAddr(r.RemoteAddr)
	if ok {
		res.ClientIP = remote
	}
	if !t.IsConfigured() || !ok || !t.Contains(remote) {
		return res
	}
	res.Trusted = true
	if ip, ok := walkForwardedFor(r.Header.Values(headerForwardedFor), t); ok {
		res.ClientIP = ip
	}
	if scheme := firstForwardedValue(r.Header.Values(headerForwardedProto)); scheme != "" {
		// Only http and https are meaningful here. Anything else is a
		// malformed hop; keeping the locally derived scheme is safer
		// than propagating it into issuer-relative URLs and the DPoP
		// htu comparison.
		if lower := strings.ToLower(scheme); lower == "http" || lower == "https" {
			res.Scheme = lower
		}
	}
	if host := firstForwardedValue(r.Header.Values(headerForwardedHost)); host != "" && t.hostAllowed(host) {
		res.Host = host
	}
	return res
}

// HasForwardedHeader reports whether r carries any of the X-Forwarded-*
// headers [Resolve] would honour.
func HasForwardedHeader(r *http.Request) bool {
	for _, k := range [...]string{headerForwardedFor, headerForwardedProto, headerForwardedHost} {
		if len(r.Header.Values(k)) > 0 {
			return true
		}
	}
	return false
}

// firstForwardedValue returns the left-most element of a forwarded header
// chain. Each proxy in a multi-hop deployment appends its own view, either as
// a new header line or as a comma-separated element, so a two-proxy chain
// yields "https, https". The left-most element is the one closest to the
// original client, which is the value these headers are defined to carry.
// Reading the whole string verbatim would produce a scheme like "https, https"
// and a host that no longer parses.
func firstForwardedValue(values []string) string {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				return part
			}
		}
	}
	return ""
}

// parseRemoteAddr strips the optional ":port" suffix from r.RemoteAddr and
// parses the result as a [netip.Addr] through [parseForwardedToken], so IPv6
// literals wrapped in brackets (as net/http writes them) resolve like bare ones.
func parseRemoteAddr(remote string) (netip.Addr, bool) {
	if remote == "" {
		return netip.Addr{}, false
	}
	return parseForwardedToken(remote)
}

// walkForwardedFor returns the first address in the X-Forwarded-For chain
// (read right-to-left) that does not fall inside the trust. This is the RFC
// 7239 §5.2 algorithm and prevents a client from spoofing its IP by writing
// fake values to the left of the chain.
//
// Hardening: malformed tokens are skipped instead of aborting the walk.
// Aborting on the first parse failure was a denial-of-truth vector — an
// attacker who could inject "junk, <client>" into XFF would cause every
// downstream lookup to fall back to the proxy IP. Skip-on-error preserves
// the well-formed entries to the left of the bad token.
//
// IPv6 normalisation: tokens may arrive bare ("2001:db8::1"), bracketed
// ("[::1]"), or bracketed-with-port ("[2001:db8::1]:443") because RFC
// 7239 §4 permits the latter and several reverse proxies emit it
// verbatim into XFF. The walker funnels bracketed / port-suffixed
// tokens through [parseForwardedToken] (the same SplitHostPort path
// [parseRemoteAddr] uses) so the three representations resolve to the
// same [netip.Addr] value and a single CIDR rule covers them all.
func walkForwardedFor(values []string, t *Trust) (netip.Addr, bool) {
	for i := len(values) - 1; i >= 0; i-- {
		for j := len(values[i]); j > 0; {
			comma := strings.LastIndexByte(values[i][:j], ',')
			token := strings.TrimSpace(values[i][comma+1 : j])
			j = comma
			if token == "" {
				continue
			}
			addr, ok := parseForwardedToken(token)
			if !ok {
				// Skip the malformed token and continue — preserve any
				// well-formed entry to the left.
				continue
			}
			if !t.Contains(addr) {
				return addr, true
			}
		}
	}
	return netip.Addr{}, false
}

// parseForwardedToken normalises a single XFF token to a [netip.Addr],
// accepting bare IPs, bracketed IPv6 literals, and IPv6 literals with a
// trailing port. [parseRemoteAddr] delegates here so XFF and RemoteAddr
// share one parsing surface: a token like "[2001:db8::1]:443" resolves to
// the same address regardless of which header it arrived through.
func parseForwardedToken(token string) (netip.Addr, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(token); err == nil {
		token = host
	} else if strings.HasPrefix(token, "[") && strings.HasSuffix(token, "]") {
		// SplitHostPort rejects bracketed-without-port literals; strip
		// the brackets manually so [::1] resolves the same as ::1.
		token = token[1 : len(token)-1]
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(token))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// requestScheme derives the scheme directly from the request, ignoring any
// X-Forwarded-Proto header. The forwarded value is layered on top by
// [Resolve] only after the trust check succeeds.
func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if r.URL != nil && r.URL.Scheme != "" {
		return r.URL.Scheme
	}
	return "http"
}
