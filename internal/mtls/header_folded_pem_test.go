package mtls_test

import (
	"bufio"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/mtls"
)

// TestCertificateFromRequest_HeaderFoldedPEM pins the raw form a header
// can really carry: a field value has no newline, so a proxy either
// writes the PEM lines separated by spaces or folds them, which net/http
// unfolds to the same bytes.
func TestCertificateFromRequest_HeaderFoldedPEM(t *testing.T) {
	t.Parallel()
	// The leaf has "+" in its body, which an unescaping pass would corrupt.
	cert := parsePEMCert(t, smugglingLeadPEM)
	lines := strings.TrimSpace(smugglingLeadPEM)
	proxy := mtls.ProxyConfig{HeaderName: "X-Client-Cert", TrustedProxies: mustParsePrefixes(t, "192.0.2.0/24")}
	read := func(value string) *http.Request {
		wire := "POST /token HTTP/1.1\r\nHost: op.example\r\nX-Client-Cert: " + value + "\r\n\r\n"
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
		if err != nil {
			t.Fatalf("ReadRequest: %v", err)
		}
		r.RemoteAddr = "192.0.2.1:1"
		return r
	}
	for name, value := range map[string]string{
		"spaces": strings.ReplaceAll(lines, "\n", " "),
		"folded": strings.ReplaceAll(lines, "\n", "\r\n\t"),
	} {
		got, err := mtls.CertificateFromRequest(read(value), proxy)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if mtls.Thumbprint(got) != mtls.Thumbprint(cert) {
			t.Errorf("%s: thumbprint differs from the forwarded certificate", name)
		}
	}
	one := strings.ReplaceAll(lines, "\n", " ")
	for name, value := range map[string]string{"two blocks": one + " " + one, "trailing data": one + " x"} {
		if _, err := mtls.CertificateFromRequest(read(value), proxy); !errors.Is(err, mtls.ErrCertMalformed) {
			t.Errorf("%s: err=%v, want ErrCertMalformed", name, err)
		}
	}
}
