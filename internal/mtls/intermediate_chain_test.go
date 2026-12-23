package mtls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/mtls"
)

// issueChain returns a root, an intermediate it signed and a client leaf
// the intermediate signed.
func issueChain(t *testing.T) (root, intermediate, leaf *x509.Certificate) {
	t.Helper()
	issue := func(name string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(len(name))),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:              time.Date(2125, 1, 1, 0, 0, 0, 0, time.UTC),
			IsCA:                  isCA,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		if isCA {
			tmpl.KeyUsage, tmpl.ExtKeyUsage = x509.KeyUsageCertSign, nil
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		return cert, key
	}
	root, rootKey := issue("root", true, nil, nil)
	intermediate, intermediateKey := issue("intermediate", true, root, rootKey)
	leaf, _ = issue("rp", false, intermediate, intermediateKey)
	return root, intermediate, leaf
}

// TestVerifier_RootCAs_HandshakeIntermediates pins that a roots-only pool
// validates the chain a direct-TLS client presented, and that a forwarded
// certificate gains nothing from the proxy's own handshake chain.
func TestVerifier_RootCAs_HandshakeIntermediates(t *testing.T) {
	t.Parallel()
	root, intermediate, leaf := issueChain(t)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	v, err := mtls.NewVerifier(mtls.VerifierConfig{
		RootCAs: roots,
		Proxy:   mtls.ProxyConfig{HeaderName: "X-Client-Cert", TrustedProxies: mustParsePrefixes(t, "192.0.2.0/24")},
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	request := func(remote string, chain ...*x509.Certificate) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://op.example/token", http.NoBody)
		r.RemoteAddr = remote
		r.TLS = &tls.ConnectionState{PeerCertificates: chain}
		return r
	}
	if _, err := v.CertificateFromRequest(request("198.51.100.7:1", leaf, intermediate)); err != nil {
		t.Errorf("leaf with its intermediate: %v", err)
	}
	if _, err := v.CertificateFromRequest(request("198.51.100.7:1", leaf)); !errors.Is(err, mtls.ErrCertUntrusted) {
		t.Errorf("leaf alone: err=%v, want ErrCertUntrusted", err)
	}
	forwarded := request("192.0.2.1:1", root, intermediate)
	forwarded.Header.Set("X-Client-Cert", pemEncode(t, leaf))
	if _, err := v.CertificateFromRequest(forwarded); !errors.Is(err, mtls.ErrCertUntrusted) {
		t.Errorf("forwarded leaf completed by the proxy's chain: err=%v, want ErrCertUntrusted", err)
	}
}
