package authorize_test

import (
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
)

// TestRequest_Validate_RegisteredQueryAdmitsNoExtraParameter requires a
// redirect_uri registered with a query to match only byte for byte, so a
// request cannot add a response parameter of its own to it.
//
// Tracks: CVE-2026-137431
func TestRequest_Validate_RegisteredQueryAdmitsNoExtraParameter(t *testing.T) {
	t.Parallel()

	const registered = "https://rp.example.com/cb?tenant=a"
	for uri, want := range map[string]error{
		registered:                                  nil,
		registered + "&code=x":                      authorize.ErrRedirectURIInvalid,
		registered + "?code=x":                      authorize.ErrRedirectURIInvalid,
		"https://rp.example.com/cb":                 authorize.ErrRedirectURIInvalid,
		"https://rp.example.com/cb?code=x&tenant=a": authorize.ErrRedirectURIInvalid,
	} {
		if err := validateRedirect(t, registered, uri); !errors.Is(err, want) {
			t.Errorf("redirect_uri=%q: err=%v want %v", uri, err, want)
		}
	}
}

// TestRequest_Validate_RefusesScriptRedirectTarget requires a target the
// browser would execute to be refused even when the client record lists
// it, and never to be reported as safe to redirect to.
func TestRequest_Validate_RefusesScriptRedirectTarget(t *testing.T) {
	t.Parallel()

	for _, uri := range []string{
		"javascript:alert(1)",
		"JavaScript://rp.example.com/%0Aalert(1)",
		"java\nscript:alert(1)",
		"\x01javascript:alert(1)",
		" javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"vbscript:msgbox(1)",
		"//rp.example.com/cb",
		"/cb",
	} {
		err := validateRedirect(t, uri, uri)
		if !errors.Is(err, authorize.ErrRedirectURIInvalid) {
			t.Errorf("registered redirect_uri=%q: err=%v want ErrRedirectURIInvalid", uri, err)
		}
		if authorize.IsRedirectSafe(err) {
			t.Errorf("registered redirect_uri=%q: reported as redirect-safe", uri)
		}
		if authorize.SafeRedirectTarget(uri) {
			t.Errorf("SafeRedirectTarget(%q) = true, want false", uri)
		}
	}
	for _, uri := range []string{"https://rp.example.com/cb", "http://127.0.0.1/cb", "com.example.app:/cb"} {
		if err := validateRedirect(t, uri, uri); err != nil {
			t.Errorf("registered redirect_uri=%q: %v", uri, err)
		}
		if !authorize.SafeRedirectTarget(uri) {
			t.Errorf("SafeRedirectTarget(%q) = false, want true", uri)
		}
	}
}

// TestRequest_Validate_RefusesWebTargetWithoutHost requires an http or https
// target in which Go finds no host to be refused even when the client record
// lists it: a browser takes the host from what Go reads as the path.
func TestRequest_Validate_RefusesWebTargetWithoutHost(t *testing.T) {
	t.Parallel()

	for _, uri := range []string{
		`https:/\other.example.com/cb`,
		`https:\\other.example.com/cb`,
		"https:///other.example.com/cb",
		"https:/other.example.com/cb",
		"https:other.example.com/cb",
		`HTTP:/\other.example.com/cb`,
		"https://:443/cb",
	} {
		if err := validateRedirect(t, uri, uri); !errors.Is(err, authorize.ErrRedirectURIInvalid) {
			t.Errorf("registered redirect_uri=%q: err=%v want ErrRedirectURIInvalid", uri, err)
		}
		if authorize.SafeRedirectTarget(uri) {
			t.Errorf("SafeRedirectTarget(%q) = true, want false", uri)
		}
	}
}

func validateRedirect(t *testing.T, registered, requested string) error {
	t.Helper()
	values := goodValues()
	values.Set("redirect_uri", requested)
	req, err := authorize.ParseValues(values)
	if err != nil {
		t.Fatalf("ParseValues(%q): %v", requested, err)
	}
	client := goodClient()
	client.RedirectURIs = []string{registered}
	return req.Validate(client, nil, authorize.Policy{PKCERequired: true, StateOrNonceRequired: true})
}
