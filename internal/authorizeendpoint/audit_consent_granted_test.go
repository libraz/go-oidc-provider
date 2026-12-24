package authorizeendpoint_test

import (
	"log/slog"
	"net/http/cookiejar"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestEndToEnd_AuditConsentGrantedNeedsAPage pins that consent.granted stands
// for an approval the user gave on a page. A login that an earlier grant
// covers shows none and records only its code.
func TestEndToEnd_AuditConsentGrantedNeedsAPage(t *testing.T) {
	t.Parallel()

	for name, again := range map[string]func(*testing.T, *e2eFlow) string{
		"live session, prompt=login": func(t *testing.T, f *e2eFlow) string {
			t.Helper()
			values := f.values()
			values.Set("prompt", "login")
			return f.completeLogin(t, f.authorize(t, values), "user-consent")
		},
		"no session": func(t *testing.T, f *e2eFlow) string {
			t.Helper()
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatalf("cookiejar.New: %v", err)
			}
			f.client = f.tk.HTTPClient(jar)
			return f.completeLogin(t, f.authorize(t, f.values()), "user-consent")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sink := &auditSink{}
			f := newE2EFlow(t, "rp-consent-audit",
				testkit.WithOptions(op.WithAuditLogger(slog.New(slog.NewJSONHandler(sink, nil)))))
			f.completeLogin(t, f.authorize(t, f.values()), "user-consent")
			granted := auditExtrasFor(t, sink.String(), "consent.granted")
			if len(granted) != 1 {
				t.Fatalf("consent.granted recorded %d times after an approval, want once", len(granted))
			}
			for _, rec := range auditRecords(t, sink.String()) {
				if rec["event"] == "consent.granted" && (rec["actor_id"] != "user-consent" || rec["client_id"] != f.rp.ID) {
					t.Errorf("consent.granted names %v at %v, want user-consent at %s", rec["actor_id"], rec["client_id"], f.rp.ID)
				}
			}

			if again(t, f) == "" {
				t.Fatal("the second login brought no code")
			}
			stream := sink.String()
			if got := len(auditExtrasFor(t, stream, "consent.granted")); got != 1 {
				t.Errorf("consent.granted recorded %d times, want only the approval on the page", got)
			}
			issued := auditExtrasFor(t, stream, "code.issued")
			if len(issued) != 2 || issued[1]["grant_id"] != granted[0]["grant_id"] {
				t.Errorf("code.issued = %v, want a second code under grant %v", issued, granted[0]["grant_id"])
			}
		})
	}
}
