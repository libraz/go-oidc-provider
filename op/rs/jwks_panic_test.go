package rs_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/rs"
)

type panickingTransport struct{}

func (panickingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("directory row 4711")
}

// TestVerifier_PanickingTransportIsServerFault pins that a transport that
// panics while the JWK Set is read refuses the request and is logged. The read
// runs on a goroutine the resource server cannot recover on.
func TestVerifier_PanickingTransportIsServerFault(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	raw := f.token(t, nil)
	var log bytes.Buffer
	v := f.verifier(t, func(c *rs.Config) {
		c.HTTPClient = &http.Client{Transport: panickingTransport{}}
		c.Logger = slog.New(slog.NewTextHandler(&log, nil))
	})
	_, err := v.Verify(newRequest(t, "Bearer", raw))
	wantError(t, err, http.StatusServiceUnavailable, "")
	if out := log.String(); !strings.Contains(out, `unit="remote document: fetch" panic_type=string`) || strings.Contains(out, "4711") {
		t.Errorf("log = %q, want the line of the panic without its text", out)
	}
}
