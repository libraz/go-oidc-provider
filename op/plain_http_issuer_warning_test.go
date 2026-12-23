package op_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/profile"
)

// TestNew_WarnsAboutAPlainHTTPIssuer pins one startup warning for an http
// issuer, whichever loopback host it names and whatever the profile.
func TestNew_WarnsAboutAPlainHTTPIssuer(t *testing.T) {
	t.Parallel()

	for profileName, profileOpts := range map[string][]op.Option{
		"no profile":     nil,
		"OIDC Core":      {op.WithProfile(profile.OIDCCore)},
		"FAPI2 Baseline": {op.WithProfile(profile.FAPI2Baseline)},
	} {
		for _, tc := range []struct {
			issuer string
			opts   []op.Option
			want   string
		}{
			{"http://127.0.0.1:8080", nil, "plain http"},
			{"http://127.0.0.2", nil, "plain http"},
			{"http://[::1]:8080", nil, "plain http"},
			{"http://localhost:8080", []op.Option{op.WithAllowLocalhostIssuerForDev()}, "WithAllowLocalhostIssuerForDev is a development option"},
			{"https://op.example.com", nil, ""},
			{"https://127.0.0.1:8443", nil, ""},
			{"https://localhost:8443", nil, ""},
		} {
			t.Run(profileName+" "+tc.issuer, func(t *testing.T) {
				t.Parallel()
				opts := append(validBaseOpts(t), op.WithIssuer(tc.issuer))
				opts = append(append(opts, profileOpts...), tc.opts...)
				logged, err := newWithInfoLog(t, opts...)
				if err != nil {
					t.Fatalf("op.New: %v", err)
				}
				warnings := 0
				for line := range strings.Lines(logged) {
					if !strings.Contains(line, "plain http") && !strings.Contains(line, "WithAllowLocalhostIssuerForDev") {
						continue
					}
					warnings++
					if !strings.Contains(line, "WARN") || tc.want == "" || !strings.Contains(line, tc.want) {
						t.Errorf("unexpected issuer record: %s", line)
					}
				}
				if want := min(len(tc.want), 1); warnings != want {
					t.Errorf("issuer warnings = %d, want %d; log:\n%s", warnings, want, logged)
				}
			})
		}
	}
}
