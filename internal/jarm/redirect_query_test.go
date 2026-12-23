package jarm_test

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jarm"
)

// TestBuildRedirect_KeepsRegisteredBytes pins that the registered URL reaches
// the client unchanged, including a query pair Go's parser refuses, and that
// only what a URI cannot carry is escaped.
func TestBuildRedirect_KeepsRegisteredBytes(t *testing.T) {
	t.Parallel()

	for registered, sent := range map[string]string{
		"https://rp.example.com/%e6%2f?z=1&a;b=2": "https://rp.example.com/%e6%2f?z=1&a;b=2",
		`https://rp.example.com/a\b/日?z=1`:        "https://rp.example.com/a%5Cb/%E6%97%A5?z=1",
	} {
		for mode, want := range map[jarm.ResponseMode]string{
			jarm.ResponseModeQueryJWT:    sent + "&response=h.p.s",
			jarm.ResponseModeFragmentJWT: sent + "#response=h.p.s",
		} {
			got, err := jarm.BuildRedirect(mode, registered, "h.p.s")
			if err != nil {
				t.Fatalf("BuildRedirect(%s): %v", mode, err)
			}
			if got != want {
				t.Errorf("%s: got %s want %s", mode, got, want)
			}
		}
	}
}

// The form posts to the URL a redirect would go to.
func TestWriteParamsFormPost_EscapesWhatAURICannotCarry(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	if err := jarm.WriteParamsFormPost(rec, `https://rp.example.com/a\b`, url.Values{"code": {"c"}}); err != nil {
		t.Fatal(err)
	}
	if body := rec.Body.String(); !strings.Contains(body, `action="https://rp.example.com/a%5Cb"`) {
		t.Errorf("form action is not the escaped URL: %s", body)
	}
}
