package mtls

import (
	"crypto/x509"
	"fmt"
	"net/http"
)

// Verifier is the request-scoped entry point used by the token and
// userinfo handlers. It is constructed once at startup with
// [NewVerifier] and is safe for concurrent use; it merely caches the
// [ProxyConfig] so handlers do not have to thread it through every
// call site.
//
// The shape mirrors internal/dpop.Verifier on purpose: a non-nil
// pointer is the "feature is enabled" signal everywhere the HTTP
// layer touches it, and a nil receiver is never expected (callers
// gate on the field's nilness before invoking any method).
type Verifier struct {
	proxy   ProxyConfig
	rootCAs *x509.CertPool
}

// VerifierConfig is the parameter bundle for [NewVerifier]. The struct
// is in place even though the verifier currently only carries a
// [ProxyConfig] so future fields (a CA pool, a per-deployment
// thumbprint algorithm override) can be added without churning every
// call site.
type VerifierConfig struct {
	// Proxy is the reverse-proxy configuration consulted when a
	// proxy terminated the external OAuth client's TLS connection.
	// The proxy-to-OP hop may independently use TLS and present the
	// proxy's own transport certificate; that certificate is not an
	// OAuth client identity. The zero value disables the header path.
	Proxy ProxyConfig

	// RootCAs, when non-nil, makes the verifier run x509 chain
	// validation on the selected OAuth client leaf before returning it.
	// It never validates the proxy transport certificate. Leave nil when
	// direct TLS or a trusted proxy has already validated the external
	// client chain.
	RootCAs *x509.CertPool
}

// NewVerifier returns a [*Verifier] from cfg. It never fails because
// no field is currently mandatory; the (*Verifier, error) signature is
// preserved so wiring code at op/op_builders.go can mirror the [dpop.NewVerifier]
// shape and so future required fields can be enforced without a
// signature break.
//
//nolint:unparam // error return reserved for future required fields.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	return &Verifier{proxy: cfg.Proxy, rootCAs: cfg.RootCAs}, nil
}

// CertificateFromRequest is the request-scoped wrapper around the
// package-level [CertificateFromRequest] function: it threads the
// stored [ProxyConfig] so callers do not have to.
func (v *Verifier) CertificateFromRequest(r *http.Request) (*x509.Certificate, error) {
	cert, err := CertificateFromRequest(r, v.proxy)
	if err != nil {
		return nil, err
	}
	if v.rootCAs != nil {
		if _, err := cert.Verify(x509.VerifyOptions{
			Roots:         v.rootCAs,
			Intermediates: v.handshakeIntermediates(r),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCertUntrusted, err)
		}
	}
	return cert, nil
}

// handshakeIntermediates returns the certificates the client sent after
// its leaf, so a pool holding only roots validates the same chains the
// handshake does. On the header path the handshake chain is the proxy's
// and is not used.
func (v *Verifier) handshakeIntermediates(r *http.Request) *x509.CertPool {
	if headerPathActive(r, v.proxy) || r.TLS == nil || len(r.TLS.PeerCertificates) < 2 {
		return nil
	}
	pool := x509.NewCertPool()
	for _, c := range r.TLS.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	return pool
}

// ForClient returns the verifier that applies to a client registered with
// method. A self_signed_tls_client_auth client proves its certificate by
// registered key (RFC 8705 §2.2), so its view drops [VerifierConfig.RootCAs]:
// the certificate is read from the same sources, the trusted-proxy rule
// included, and authenticates and binds without a chain check. Every other
// method gets v unchanged. Every certificate read for a request goes through
// the view of its resolved client, so the trust rule is decided once.
func (v *Verifier) ForClient(method string) *Verifier {
	if v == nil || v.rootCAs == nil || method != MethodSelfSignedTLSClientAuth {
		return v
	}
	return &Verifier{proxy: v.proxy}
}

// VerifiesChains reports whether v validates certificate chains against
// [VerifierConfig.RootCAs], the one setting [Verifier.ForClient] varies.
func (v *Verifier) VerifiesChains() bool {
	return v != nil && v.rootCAs != nil
}

// ClientAuthCertificate returns the certificate RFC 8705 §2 client
// authentication judges for a client registered with method, and whether
// its chain is verified. It reads through [Verifier.ForClient] and
// [Verifier.CertificateFromRequest], the same selection the binding helpers
// use, so a client cannot authenticate with one certificate and bind its
// tokens to another.
//
// The chain counts as verified when [VerifierConfig.RootCAs] validated it
// (any source), or when the leaf came from the TLS handshake and the
// server's handshake verification produced [crypto/tls.ConnectionState.VerifiedChains].
// A forwarded certificate without RootCAs is never verified: the OP cannot
// see the proxy's validation.
func (v *Verifier) ClientAuthCertificate(r *http.Request, method string) (*x509.Certificate, bool, error) {
	v = v.ForClient(method)
	cert, err := v.CertificateFromRequest(r)
	if err != nil {
		return nil, false, err
	}
	if v.rootCAs != nil {
		return cert, true, nil
	}
	if headerPathActive(r, v.proxy) {
		return cert, false, nil
	}
	return cert, r.TLS != nil && len(r.TLS.VerifiedChains) > 0, nil
}

// ThumbprintFromRequest returns the RFC 8705 §3.1 thumbprint of the
// request's client cert. It is the high-level entry point the token
// endpoint uses at issuance: the thumbprint goes into cnf.x5t#S256 on
// the issued access token AND onto the persisted refresh-token
// record so subsequent refresh requests can re-verify the binding.
//
// Returns "" with no error when no cert is presented and the
// [ProxyConfig] disables (or does not name) a header — the caller
// interprets that as "issue a bearer token".
//
// Returns "" with [ErrCertMalformed] when a header IS present but its
// payload is not parseable: the request claimed an mTLS binding it
// could not back up, so the caller emits invalid_request.
func (v *Verifier) ThumbprintFromRequest(r *http.Request) (string, error) {
	cert, err := v.CertificateFromRequest(r)
	if err != nil {
		// Distinguish "no cert at all" (which is fine on the bearer
		// path) from "cert payload malformed" (which is a wire
		// fault). The caller switches on the sentinel.
		return "", err
	}
	return Thumbprint(cert), nil
}

// VerifyBoundRequest enforces an existing cnf.x5t#S256 binding on
// requests. The caller passes the bound thumbprint extracted from the
// access token / refresh-token record; the function locates the
// request's client cert, computes its thumbprint, and returns nil
// when the two match.
//
// The error taxonomy is distinct from [ThumbprintFromRequest]:
//   - [ErrNoClientCert] when the request does not present any cert
//     while the token claims a binding;
//   - [ErrCertMalformed] when a header is present but unparseable;
//   - [ErrThumbprintMismatch] when a cert IS present but the digest
//     differs from boundThumbprint.
//
// All three sentinels collapse onto the same wire response
// (invalid_token at /userinfo, invalid_grant at /token) so the
// granularity is for logs, not the client.
func (v *Verifier) VerifyBoundRequest(r *http.Request, boundThumbprint string) error {
	if boundThumbprint == "" {
		// Defensive: a zero binding should not have reached this
		// helper. Fail closed because silently admitting any cert
		// would defeat the §3.2 contract.
		return ErrThumbprintMismatch
	}
	cert, err := v.CertificateFromRequest(r)
	if err != nil {
		return err
	}
	got := Thumbprint(cert)
	if got == "" || got != boundThumbprint {
		return ErrThumbprintMismatch
	}
	return nil
}
