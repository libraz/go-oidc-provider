package endpointsupport_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/mtls"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// clientAnswer answers every client lookup with client and err, and counts them.
type clientAnswer struct {
	store.ClientStore
	client *store.Client
	err    error
	reads  *int
}

func (s clientAnswer) GetClient(context.Context, string) (*store.Client, error) {
	*s.reads++
	return s.client, s.err
}

// issuedBearerCert returns a certificate authority and a client certificate it
// issued.
func issuedBearerCert(t *testing.T) (root, leaf *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	issue := func(tmpl, parent *x509.Certificate) *x509.Certificate {
		tmpl.NotBefore = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
		tmpl.NotAfter = time.Date(2125, 1, 1, 0, 0, 0, 0, time.UTC)
		tmpl.BasicConstraintsValid = true
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		return cert
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca.example"},
		IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root = issue(ca, ca)
	return root, issue(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "rp.example"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, root)
}

// TestAcceptBearer_MTLSClientLookup presents a certificate-bound token under
// RootCAs. The answer is a server error only when the client that cannot be
// read decides it, and no other request reads the client. A client the store
// does not know keeps the RootCAs rule.
func TestAcceptBearer_MTLSClientLookup(t *testing.T) {
	t.Parallel()
	const (
		accepted = "accepted"
		refused  = "refused"
		fault    = "fault"
	)
	down := clientAnswer{err: errStoreDown}
	for name, tc := range map[string]struct {
		answer clientAnswer
		// trusted has the certificate issued under RootCAs, other presents one the
		// token is not bound to, and absent presents none.
		trusted, other, absent bool
		want                   string
		reads                  int
	}{
		"store fault":                      {answer: down, want: fault, reads: 1},
		"store fault, trusted certificate": {answer: down, trusted: true, want: accepted},
		"store fault, other certificate":   {answer: down, other: true, want: refused},
		"store fault, no certificate":      {answer: down, absent: true, want: refused},
		"not found":                        {answer: clientAnswer{err: store.ErrNotFound}, want: refused, reads: 1},
		"no client no error":               {want: refused, reads: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newBearerFixture(t)
			cert, roots := bearerTestCert(t), x509.NewCertPool()
			if tc.trusted {
				var root *x509.Certificate
				root, cert = issuedBearerCert(t)
				roots.AddCert(root)
			}
			v, err := mtls.NewVerifier(mtls.VerifierConfig{RootCAs: roots})
			if err != nil {
				t.Fatalf("mtls.NewVerifier: %v", err)
			}
			reads := 0
			tc.answer.reads = &reads
			f.deps.Clients, f.deps.MTLS = tc.answer, v
			// The revocation check reads the client too, under any other strategy.
			f.deps.RevocationStrategy = store.RevocationStrategyNone
			raw := f.jwt(t, func(c *tokens.AccessTokenClaims) {
				c.Confirmation = map[string]string{tokens.CnfX5tS256: mtls.Thumbprint(cert)}
			})
			r := bearerRequest(t, "Bearer "+raw)
			if tc.other {
				cert = bearerTestCert(t)
			}
			if !tc.absent {
				r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
			}
			_, err = endpointsupport.AcceptBearer(r, f.deps)
			if reads != tc.reads {
				t.Errorf("the client was read %d times, want %d", reads, tc.reads)
			}
			switch tc.want {
			case accepted:
				if err != nil {
					t.Fatalf("AcceptBearer: %v", err)
				}
			case fault:
				requireBearerFault(t, err)
			default:
				requireBearerRejection(t, err, endpointsupport.BearerSchemeBearer, "client certificate does not match the bound thumbprint")
			}
		})
	}
}

// TestRejectBearer_MTLSClientFaultIsLogged writes the failed read of the client
// to the operational log once, and nothing when the caller has left.
func TestRejectBearer_MTLSClientFaultIsLogged(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err   error
		left  bool
		lines int
	}{
		"store fault": {err: errStoreDown, lines: 1},
		"caller left": {err: context.Canceled, left: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newBearerFixture(t)
			v, err := mtls.NewVerifier(mtls.VerifierConfig{RootCAs: x509.NewCertPool()})
			if err != nil {
				t.Fatalf("mtls.NewVerifier: %v", err)
			}
			f.deps.Clients, f.deps.MTLS = clientAnswer{err: tc.err, reads: new(int)}, v
			cert := bearerTestCert(t)
			raw := f.jwt(t, func(c *tokens.AccessTokenClaims) {
				c.Confirmation = map[string]string{tokens.CnfX5tS256: mtls.Thumbprint(cert)}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.left {
				cancel()
			}
			r := bearerRequest(t, "Bearer "+raw).WithContext(ctx)
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
			_, err = endpointsupport.AcceptBearer(r, f.deps)

			var log bytes.Buffer
			rec := httptest.NewRecorder()
			endpointsupport.RejectBearer(ctx, rec, audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), nil), auditevent.EndpointUserInfo, err)
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", rec.Code)
			}
			if got := strings.Count(log.String(), "\n"); got != tc.lines {
				t.Errorf("%d log lines, want %d: %s", got, tc.lines, log.String())
			}
			if tc.lines > 0 && !strings.Contains(log.String(), errStoreDown.Error()) {
				t.Errorf("log = %q, want the store fault", log.String())
			}
		})
	}
}
