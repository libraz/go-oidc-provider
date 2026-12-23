package mtls

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/proxy"
)

// ProxyConfig describes how the OP locates the client certificate on an
// inbound request. The zero value enables only the direct-TLS path: a
// cert is consumed from [http.Request.TLS.PeerCertificates] when one is
// present, and the request is treated as un-authenticated otherwise.
//
// Deployments that terminate TLS at a reverse proxy MUST set
// [ProxyConfig.HeaderName] to the header the proxy uses to forward the
// PEM-encoded leaf cert (commonly "X-Client-Cert" or
// "Ssl-Client-Cert") AND populate [ProxyConfig.TrustedProxies] with
// the CIDRs the OP is willing to accept the header from. The header
// support is opt-in because admitting any header by default would let
// an attacker spoof a client cert merely by setting the header on a
// plain request; the trusted-proxy allow-list closes the symmetric
// vector where an attacker reaches the OP directly (bypassing the
// proxy) and forges the header on a connection the OP would otherwise
// have honoured.
//
// The public counterpart is op.MTLSProxy, which carries the allow-list as
// CIDR strings; op converts it to this shape with [ParseTrustedProxies].
type ProxyConfig struct {
	// HeaderName is the HTTP header carrying a URL-encoded PEM block
	// of the client cert. Empty disables the header path entirely;
	// only direct TLS handshakes can satisfy [CertificateFromRequest].
	//
	// Whether the header value is URL-encoded depends on the proxy.
	// Common deployments (nginx ssl_client_escaped_cert) emit
	// percent-encoded PEM with newlines preserved; the package accepts
	// raw PEM as forwarded and falls back to percent-decoding only
	// when the raw payload does not already hold one certificate.
	//
	// The admitted proxy MUST strip any inbound value and emit exactly
	// one field containing exactly one CERTIFICATE PEM block. Duplicate
	// fields, certificate chains, and trailing non-whitespace data are
	// rejected so different HTTP hops cannot select different leaves.
	HeaderName string

	// TrustedProxies is the set of [netip.Prefix] ranges the OP
	// accepts the cert header from. A request whose [http.Request.RemoteAddr]
	// does not parse to an IP inside one of these prefixes is treated
	// as a direct client connection and the configured header — even
	// when set — is ignored. Empty MUST be paired with an empty
	// [ProxyConfig.HeaderName]; a HeaderName configured without any
	// TrustedProxies surfaces as a configuration error at
	// [CertificateFromRequest] (the function returns
	// [ErrNoClientCert] so an embedder that bypassed the construction-
	// time guard does not silently honour spoofed headers).
	//
	// IPv4 and IPv6 prefixes are both accepted; mix freely. Use
	// [ParseTrustedProxies] to project a string CIDR list onto this
	// shape at construction time.
	TrustedProxies []netip.Prefix
}

// ParseTrustedProxies projects a string CIDR slice onto the
// [ProxyConfig.TrustedProxies] shape. The function rejects every
// malformed entry with a wrapped error so the embedder fails fast at
// startup; callers MUST NOT silently drop bad entries because that
// would erode the allow-list to the empty set and the runtime would
// honour spoofed headers.
//
// IPv4 / IPv6 mixed input is accepted. A single IP without a mask is
// accepted and treated as a /32 (IPv4) or /128 (IPv6) prefix so the
// embedder may pin a single proxy without computing the CIDR mask. An
// entry with an IPv6 zone is refused, because peers are compared without
// their zone. So is a list with a prefix of length 0: any peer could then
// present the public certificate of a client without holding its key.
func ParseTrustedProxies(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for i, raw := range cidrs {
		p, err := parsePrefixOrAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("mtls: TrustedProxies[%d] = %q: %w", i, raw, err)
		}
		out = append(out, p)
	}
	if p, ok := proxy.EveryAddress(out); ok {
		return nil, fmt.Errorf("mtls: TrustedProxies contains %s, so any peer could present a client certificate "+
			"in the forwarding header without holding its key; list the addresses of the proxy instead", p)
	}
	return out, nil
}

// parsePrefixOrAddr adds the bare "10.0.0.1" form, promoted to a host
// prefix, to the CIDR form of [proxy.ParseCIDR].
func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	if strings.Contains(raw, "/") {
		return proxy.ParseCIDR(raw)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not a CIDR or IP literal: %w", err)
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, errors.New("an IPv6 zone is not supported; write the address without it")
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// CertificateFromRequest returns the leaf client certificate associated
// with r. The source it trusts depends on whether the deployment wired
// a reverse-proxy forwarding header:
//
//   - Direct-TLS deployment ([ProxyConfig.HeaderName] empty): the TLS
//     handshake leaf ([http.Request.TLS.PeerCertificates][0]) is the only
//     trusted source. This is the default and is left byte-for-byte
//     unchanged from a handshake-only implementation.
//   - Reverse-proxy deployment ([ProxyConfig.HeaderName] set AND
//     [http.Request.RemoteAddr] inside one of [ProxyConfig.TrustedProxies]):
//     the FORWARDED cert in the configured header is authoritative and
//     identifies the OAuth client. On a dual-mTLS / mesh hop the internal
//     handshake leaf identifies the proxy transport instead. The two
//     certificates deliberately are not compared or substituted for one
//     another; proxy transport authentication is configured on the
//     embedder's HTTP server, while this function returns the forwarded
//     OAuth client leaf for RFC 8705 matching and token binding.
//
// A header from an untrusted source (RemoteAddr outside the allow-list)
// is ignored even when present; the direct handshake leaf, if any, is
// returned and otherwise the function yields [ErrNoClientCert] so the
// caller cannot distinguish "no header" from "untrusted header" through
// the wire response. A [ProxyConfig.HeaderName] configured without any
// [ProxyConfig.TrustedProxies] disables the header path entirely (fail
// closed): falling back to "trust every source" would defeat the §3.1
// binding contract by letting any client forge the header.
//
// The function returns [ErrNoClientCert] when no source yields a cert and
// [ErrCertMalformed] when a header is present, the source is trusted, but
// the payload cannot be parsed. The caller maps the sentinel onto a wire
// status without inspecting the wrapped cause.
//
// The trusted-proxy header must contain one value and one certificate.
// Duplicate values, a PEM chain, or trailing non-whitespace data yield
// [ErrCertMalformed] rather than silently selecting one interpretation.
func CertificateFromRequest(r *http.Request, cfg ProxyConfig) (*x509.Certificate, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil request", ErrNoClientCert)
	}
	// Header-path precedence is gated strictly on (HeaderName configured
	// AND the immediate peer is a trusted proxy). Both conditions must
	// hold so a direct-TLS deployment (HeaderName empty) keeps the
	// handshake-only behaviour exactly.
	if headerPathActive(r, cfg) {
		return certFromTrustedHeader(r, cfg)
	}
	handshake := certFromTLSHandshake(r)
	if handshake != nil {
		return handshake, nil
	}
	// Either no header is configured, or a header is configured but the
	// request did not arrive from a trusted proxy (allow-list empty or
	// RemoteAddr outside it), so the header is ignored to stop a direct
	// client from spoofing a cert. Both collapse onto "no client cert".
	return nil, ErrNoClientCert
}

// headerPathActive reports whether the forwarded-cert header is both
// configured and admissible for this request: a non-empty
// [ProxyConfig.HeaderName], a non-empty [ProxyConfig.TrustedProxies]
// allow-list, and an [http.Request.RemoteAddr] inside that allow-list.
// The direct-TLS default (empty HeaderName) always returns false so the
// handshake-only path stays untouched.
func headerPathActive(r *http.Request, cfg ProxyConfig) bool {
	if cfg.HeaderName == "" {
		return false
	}
	if len(cfg.TrustedProxies) == 0 {
		return false
	}
	return remoteIsTrusted(r.RemoteAddr, cfg.TrustedProxies)
}

// certFromTrustedHeader resolves the client cert for a request that
// arrived from a trusted proxy with a forwarding header configured. The
// forwarded cert is the OAuth client identity. A handshake leaf, when
// present, identifies the proxy transport and is intentionally not read
// here: comparing the two would reject the normal TLS-termination topology.
//
// An absent header yields [ErrNoClientCert]: the client presented no cert
// to the proxy, and any handshake leaf here belongs to the proxy itself
// (mesh / dual mTLS) and MUST NOT be bound. Duplicate header values are
// malformed because accepting the first one creates parser ambiguity
// across proxy layers.
func certFromTrustedHeader(r *http.Request, cfg ProxyConfig) (*x509.Certificate, error) {
	values := r.Header.Values(cfg.HeaderName)
	if len(values) == 0 {
		return nil, ErrNoClientCert
	}
	if len(values) != 1 {
		return nil, fmt.Errorf("%w: header has %d values, want exactly one", ErrCertMalformed, len(values))
	}
	if values[0] == "" {
		return nil, ErrNoClientCert
	}
	return parseHeaderCert(values[0])
}

// remoteIsTrusted reports whether remoteAddr lies inside any of the
// configured prefixes. The function silently returns false for
// malformed inputs because [http.Request.RemoteAddr] is set by the
// std-library transport and a parse failure means the OP is fronting
// a non-IP transport (Unix socket, in-process pipe) where the header
// path is never legitimate anyway.
func remoteIsTrusted(remoteAddr string, prefixes []netip.Prefix) bool {
	addr, ok := parseRemoteAddr(remoteAddr)
	if !ok {
		return false
	}
	addr = addr.WithZone("")
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// parseRemoteAddr extracts the IP from an [http.Request.RemoteAddr]
// value. The std library typically formats the field as "host:port"
// (with IPv6 zones bracketed); the helper tolerates both shapes.
func parseRemoteAddr(remoteAddr string) (netip.Addr, bool) {
	if remoteAddr == "" {
		return netip.Addr{}, false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr // remoteAddr already a bare IP literal.
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// certFromTLSHandshake returns the leaf cert from the TLS handshake or
// nil when no cert is present. The function intentionally does NOT
// distinguish "TLS off" from "TLS on without cert"; both cases yield
// nil because they collapse to the same caller-visible behaviour
// (continue with the proxy header path or surface ErrNoClientCert).
func certFromTLSHandshake(r *http.Request) *x509.Certificate {
	if r.TLS == nil {
		return nil
	}
	if len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

// parseHeaderCert decodes the single-certificate PEM payload commonly
// forwarded by reverse proxies. The payload may be raw PEM with its line
// breaks turned into spaces, percent-encoded PEM (nginx ssl_client_escaped_cert),
// or form-encoded PEM, where the delimiter-line spaces arrive as "+".
//
// The decoders are attempted in order of how much they rewrite the
// payload, and each attempt is validated in full by [decodePEMCert]:
//
//  1. the raw payload, so a proxy that forwards PEM verbatim is never
//     reinterpreted;
//  2. [url.PathUnescape], which resolves percent-escapes and leaves
//     "+" alone;
//  3. [url.QueryUnescape], which additionally rewrites "+" to a space.
//
// Step 3 is last because "+" is a base64 alphabet character, so the
// rewrite changes the certificate bytes of any payload that was not
// form-encoded. That rewrite is not merely lossy: [pem.Decode] strips
// spaces out of the base64 body, so a corrupted block fails to decode
// and the decoder silently advances to the next block in the payload.
// [decodePEMCert] rejects multi-block payloads outright, which closes
// that path independently of the decoder that produced them.
func parseHeaderCert(raw string) (*x509.Certificate, error) {
	if cert, err := decodePEMCert(raw); err == nil {
		return cert, nil
	}
	if decoded, err := url.PathUnescape(raw); err == nil {
		if cert, cerr := decodePEMCert(decoded); cerr == nil {
			return cert, nil
		}
	}
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: header payload contains no PEM block", ErrCertMalformed)
	}
	return decodePEMCert(decoded)
}

// pemBlockBegin opens every PEM block regardless of its type. The
// marker cannot occur inside a base64 body, so counting it is an exact
// block census of the payload.
const pemBlockBegin = "-----BEGIN "

const (
	pemCertBegin = "-----BEGIN CERTIFICATE-----"
	pemCertEnd   = "-----END CERTIFICATE-----"
)

// restorePEMLines puts the line breaks back into a PEM block whose lines
// arrived separated by spaces, the only raw form a header field can
// carry. pem.Decode requires the markers on lines of their own. A payload
// that still has a line break is returned unchanged.
func restorePEMLines(s string) string {
	if strings.Contains(s, "\n") {
		return s
	}
	body, found := strings.CutPrefix(s, pemCertBegin)
	if !found {
		return s
	}
	body, rest, found := strings.Cut(body, pemCertEnd)
	if !found {
		return s
	}
	return pemCertBegin + "\n" + strings.Join(strings.Fields(body), "\n") + "\n" + pemCertEnd + "\n" + rest
}

// decodePEMCert is the strict single-shot PEM → x509 path. It is split out so
// [parseHeaderCert] can attempt the raw and decoded payloads in
// sequence without nesting decoder state. Only surrounding ASCII/Unicode
// whitespace is tolerated; appended certificates or other data are malformed.
//
// The block census runs before decoding rather than relying on the
// remainder [pem.Decode] reports. A block whose base64 body does not
// decode is skipped by the decoder, which then returns the FOLLOWING
// block with an empty remainder — so a payload carrying an undecodable
// leaf ahead of a well-formed certificate would otherwise resolve to
// the trailing one, letting the forwarding channel choose which leaf
// the OP binds.
func decodePEMCert(raw string) (*x509.Certificate, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, pemCertBegin) {
		return nil, fmt.Errorf("%w: header payload must start with a CERTIFICATE PEM block", ErrCertMalformed)
	}
	if n := strings.Count(trimmed, pemBlockBegin); n != 1 {
		return nil, fmt.Errorf("%w: header payload carries %d PEM blocks, want exactly one", ErrCertMalformed, n)
	}
	block, rest := pem.Decode([]byte(restorePEMLines(trimmed)))
	if block == nil {
		return nil, fmt.Errorf("%w: header payload contains no PEM block", ErrCertMalformed)
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%w: PEM block is %q, want CERTIFICATE", ErrCertMalformed, block.Type)
	}
	if len(block.Headers) != 0 {
		return nil, fmt.Errorf("%w: CERTIFICATE PEM block contains unsupported headers", ErrCertMalformed)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: header payload contains data after the client certificate", ErrCertMalformed)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse DER: %w", ErrCertMalformed, err)
	}
	return cert, nil
}
