package mtls

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"strings"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// ClientMatcher is the projection of a registered client's
// tls_client_auth metadata the package needs to decide whether a
// presented certificate authenticates that client (RFC 8705 §2.1.2).
//
// RFC 8705 §2.1.2 has a client register exactly one of the fields;
// [ClientMatcher.Validate] enforces that at registration and before every
// runtime match. [VerifyTLSClientAuth] itself succeeds when any non-empty
// field matches and fails closed with [ErrNoMatcherConfigured] on an empty
// matcher: silently admitting any cert would defeat the §2.1 contract.
type ClientMatcher struct {
	// SubjectDN is the RFC 4514 string form of the cert subject DN.
	// Every attribute must match: see [VerifyTLSClientAuth].
	SubjectDN string

	// SANDNS is the DNS name expected in [x509.Certificate.DNSNames].
	// Comparison is case-insensitive per RFC 5280 §7.2.
	SANDNS string

	// SANURI is the URI expected in [x509.Certificate.URIs]. The
	// match is byte-for-byte; query / fragment differences are NOT
	// normalised away because the spec leaves it to the embedder.
	SANURI string

	// SANIP is the IP literal expected in [x509.Certificate.IPAddresses].
	// Comparison is by [net.IP.Equal] so v4-in-v6 mappings round-trip.
	SANIP string

	// SANEmail is the rfc822Name expected in
	// [x509.Certificate.EmailAddresses]. Comparison is case-
	// insensitive across the entire address (both local-part and
	// domain) via [strings.EqualFold].
	//
	// RFC 5280 §3.4.4 and RFC 5321 §2.4 make only the domain part
	// canonically case-insensitive; the local-part is implementation-
	// defined and RFC 5321 deprecates relying on its case. The
	// matcher takes the conservative "fold everything" stance so a
	// mailbox registered with one casing still authenticates the
	// owner when the cert encodes a different casing — at the cost
	// of admitting two operationally distinct local-parts on a
	// hypothetical mail system that genuinely treats them as
	// distinct (none in modern deployments). The looser-than-RFC
	// stance is intentional and documented here so a future audit
	// finds the rationale next to the implementation.
	SANEmail string
}

// hasAny reports whether the matcher has at least one non-empty field.
// The check exists so [VerifyTLSClientAuth] can fail closed when the
// client has no matcher configured at all rather than silently
// accepting any cert.
func (m ClientMatcher) hasAny() bool {
	return m.count() > 0
}

// count returns how many matcher fields are non-empty.
func (m ClientMatcher) count() int {
	n := 0
	for _, v := range []string{m.SubjectDN, m.SANDNS, m.SANURI, m.SANIP, m.SANEmail} {
		if v != "" {
			n++
		}
	}
	return n
}

// Validate enforces the RFC 8705 §2.1.2 registration rule: exactly one
// field is set, and a SANIP value is an IP literal. It returns
// [ErrNoMatcherConfigured] for none, [ErrAmbiguousMatcher] for several,
// and [ErrMatcherMalformed] for an unparseable IP.
func (m ClientMatcher) Validate() error {
	switch m.count() {
	case 0:
		return ErrNoMatcherConfigured
	case 1:
	default:
		return ErrAmbiguousMatcher
	}
	if m.SANIP != "" && net.ParseIP(m.SANIP) == nil {
		return fmt.Errorf("%w: tls_client_auth_san_ip %q is not an IP address", ErrMatcherMalformed, m.SANIP)
	}
	return nil
}

// MethodTLSClientAuth is the RFC 8705 §2.1 token_endpoint_auth_method
// value naming the PKI-authenticated cert path: the cert is issued
// by a CA the OP trusts AND its subject DN (or one of the SAN
// matchers) matches the value the client metadata registered.
const MethodTLSClientAuth = "tls_client_auth"

// MethodSelfSignedTLSClientAuth is the RFC 8705 §2.2
// token_endpoint_auth_method value naming the JWK-thumbprint
// authenticated cert path: the cert is typically self-signed AND its
// public-key thumbprint appears in the client's registered JWKS.
const MethodSelfSignedTLSClientAuth = "self_signed_tls_client_auth"

// VerifyClientAuth dispatches the inbound cert onto the per-method
// verifier RFC 8705 §2 prescribes, for callers that hold the client's
// JWKS as raw bytes. Callers pass the client's stored
// token_endpoint_auth_method verbatim and the function returns the
// per-method sentinel on failure.
//
//   - tls_client_auth (§2.1) routes to [VerifyTLSClientAuth]; the
//     supplied [ClientMatcher] decides whether the cert's subject DN
//     or one of its SANs satisfies the registered value. Chain
//     validation is the caller's job (see [Verifier.ClientAuthCertificate]).
//
//   - self_signed_tls_client_auth (§2.2) routes to
//     [VerifySelfSignedTLSClientAuth]; the supplied jwks bytes are
//     compared against the cert's public-key thumbprint. The matcher
//     argument is unused on this path.
//
// Any other method value returns [ErrUnsupportedMethod]; the comparison
// is case-sensitive because RFC 8705 spells the method names exactly.
// A nil cert returns [ErrNoClientCert].
func VerifyClientAuth(method string, cert *x509.Certificate, expected ClientMatcher, jwks []byte) error {
	switch method {
	case MethodTLSClientAuth:
		return VerifyTLSClientAuth(cert, expected)
	case MethodSelfSignedTLSClientAuth:
		return VerifySelfSignedTLSClientAuth(cert, jwks)
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedMethod, method)
	}
}

// VerifyTLSClientAuth checks the cert against the client's registered
// matcher per RFC 8705 §2.1.2. It returns nil on a successful match
// and a typed sentinel on failure. It does not validate the chain: the
// caller only passes a cert [Verifier.ClientAuthCertificate] reported
// as chain-verified.
//
// The function does not consult the cert's NotBefore / NotAfter
// either — the TLS layer (or the proxy that terminated TLS) has
// already done that. Re-checking would create a clock dependency the
// package deliberately avoids.
//
// The subject DN is compared attribute by attribute against the subject
// the issuer signed; see [subjectDNMatches].
func VerifyTLSClientAuth(cert *x509.Certificate, expected ClientMatcher) error {
	if cert == nil {
		return fmt.Errorf("%w: nil certificate", ErrNoClientCert)
	}
	if !expected.hasAny() {
		return ErrNoMatcherConfigured
	}
	if expected.SubjectDN != "" {
		if subjectDNMatches(cert, expected.SubjectDN) {
			return nil
		}
		// Subject was configured but did not match. Fall through to
		// the SAN checks: RFC 8705 §2.1.2 lets either the DN OR a
		// SAN satisfy the requirement, so a configured-but-mismatched
		// DN must not short-circuit the SAN attempts.
	}
	if matchSAN(cert, expected) {
		return nil
	}
	if expected.SubjectDN != "" {
		return ErrSubjectMismatch
	}
	return ErrSANMismatch
}

// matchSAN reports whether any configured SAN matcher matches a value
// on the cert. Each comparison is shaped to the SAN type's RFC 5280
// canonicalisation rules.
func matchSAN(cert *x509.Certificate, m ClientMatcher) bool {
	if m.SANDNS != "" && containsFold(cert.DNSNames, m.SANDNS) {
		return true
	}
	if m.SANURI != "" && containsURI(cert.URIs, m.SANURI) {
		return true
	}
	if m.SANIP != "" && containsIP(cert.IPAddresses, m.SANIP) {
		return true
	}
	if m.SANEmail != "" && containsFold(cert.EmailAddresses, m.SANEmail) {
		return true
	}
	return false
}

// containsFold reports whether haystack contains needle under ASCII
// case folding. DNS names are case-insensitive per RFC 5280 §7.2,
// and email addresses are folded across the whole address per the
// matcher policy documented on [ClientMatcher.SANEmail] (more
// permissive than RFC 5280 §3.4.4 / RFC 5321 §2.4 strictly require).
func containsFold(haystack []string, needle string) bool {
	for _, v := range haystack {
		if strings.EqualFold(v, needle) {
			return true
		}
	}
	return false
}

// containsURI reports whether haystack contains the URI needle. The
// match is byte-for-byte after re-serialisation; we deliberately do
// not normalise scheme / host case because the spec leaves the
// comparison policy to the embedder.
func containsURI(haystack []*url.URL, needle string) bool {
	for _, u := range haystack {
		if u == nil {
			continue
		}
		if u.String() == needle {
			return true
		}
	}
	return false
}

// containsIP reports whether haystack contains an IP literal equal to
// needle under [net.IP.Equal]. The wrapping function exists to keep
// the malformed-needle case (a string the parser cannot decode)
// localised: a malformed needle is treated as "no match" rather than
// propagating an error, because validation of the registered client
// metadata happens at registration time.
func containsIP(haystack []net.IP, needle string) bool {
	target := net.ParseIP(needle)
	if target == nil {
		return false
	}
	for _, ip := range haystack {
		if ip.Equal(target) {
			return true
		}
	}
	return false
}

// VerifySelfSignedTLSClientAuth checks that the cert's public-key JWK
// thumbprint appears in jwks (RFC 8705 §2.2.2). It returns nil on a
// match and a typed sentinel otherwise. Chain validation is NOT
// performed: the spec deliberately allows self-signed certs because
// the trust anchor is the registered JWK, not a CA.
//
// jwks is the raw JSON Web Key Set bytes — typically the value of the
// client's "jwks" metadata field. A nil / empty input returns
// [ErrJWKSMalformed] so the caller can distinguish "client has no
// JWKS" from "JWKS does not contain this key".
//
// Decoding runs member by member through [jose.DecodeJWKSet], so a key
// this build cannot represent (an X25519 encryption key published
// alongside the client's EC signing key, say) is skipped instead of
// failing the whole document — RFC 7517 §5 directs implementations to
// ignore JWKs they do not understand, and a client that publishes one
// must still be able to authenticate with the keys that do decode. A
// document whose every member is undecodable yields [ErrJWKSMalformed]:
// no thumbprint can be compared against it.
func VerifySelfSignedTLSClientAuth(cert *x509.Certificate, jwks []byte) error {
	if cert == nil {
		return fmt.Errorf("%w: nil certificate", ErrNoClientCert)
	}
	if len(jwks) == 0 {
		return ErrJWKSMalformed
	}
	set, _, err := jose.DecodeJWKSet(jwks)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrJWKSMalformed, err)
	}
	return VerifySelfSignedTLSClientAuthKeySet(cert, set)
}

// VerifySelfSignedTLSClientAuthKeySet is [VerifySelfSignedTLSClientAuth]
// over an already-decoded key set, the form a resolved jwks_uri arrives
// in. A nil or empty set yields [ErrNoMatchingJWK].
func VerifySelfSignedTLSClientAuthKeySet(cert *x509.Certificate, set *josev4.JSONWebKeySet) error {
	if cert == nil {
		return fmt.Errorf("%w: nil certificate", ErrNoClientCert)
	}
	if set == nil {
		return ErrNoMatchingJWK
	}
	certThumbprint, err := jwkThumbprint(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: derive cert JWK thumbprint: %w", ErrCertMalformed, err)
	}
	// use is not consulted: the JWK only names the certificate, and TLS proves possession of the key.
	for _, key := range set.Keys {
		if key.Key == nil {
			continue
		}
		got, err := key.Thumbprint(crypto.SHA256)
		if err != nil {
			continue
		}
		if bytes.Equal(got, certThumbprint) {
			return nil
		}
	}
	return ErrNoMatchingJWK
}

// jwkThumbprint returns the RFC 7638 SHA-256 JWK thumbprint of pub.
// The function delegates to go-jose so the canonical encoding matches
// the rest of the JOSE ecosystem.
func jwkThumbprint(pub any) ([]byte, error) {
	jwk := josev4.JSONWebKey{Key: pub}
	return jwk.Thumbprint(crypto.SHA256)
}
