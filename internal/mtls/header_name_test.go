package mtls_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/mtls"
)

func TestCheckHeaderName(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"X-Client-Cert", "ssl_client_cert", "x", "!#$%&'*+-.^_`|~09azAZ"} {
		if err := mtls.CheckHeaderName(name); err != nil {
			t.Errorf("CheckHeaderName(%q) = %v", name, err)
		}
	}
	for _, name := range []string{
		"", " ", " X-Client-Cert", "X-Client-Cert ", "X-Client-Cert\t", "X-Client-Cert\r\n", "X-Client-Cert:",
		"X Client Cert", "X-Clïent-Cert", "X-Client-Cert\x00", "X-Client-Cert\x7f", "X-Client-Cert\xff", "(X)", "X/Cert", "\"X\"",
	} {
		if err := mtls.CheckHeaderName(name); err == nil {
			t.Errorf("CheckHeaderName(%q) accepted it", name)
		}
	}
}
