package op_test

import (
	"net/url"
	"testing"
	"time"
)

// TestRedirectStep_FreshAuthForwarding pins which requests send the
// browser upstream with prompt=login, and what a silent answer from a
// ten-minute-old upstream session is worth: a first sign-in accepts it and
// reports the upstream's auth_time, a request that demanded a fresh
// authentication refuses it.
func TestRedirectStep_FreshAuthForwarding(t *testing.T) {
	t.Parallel()

	const silver = "urn:mace:incommon:iap:silver"
	for _, tc := range []struct {
		name    string
		session bool // the browser holds a downstream session of the same age
		extra   url.Values
		fresh   bool
		// wantError is the error the RP receives after a silent answer the
		// step accepted; empty means a code.
		wantError string
	}{
		{name: "first sign-in"},
		{name: "first sign-in, voluntary acr", extra: url.Values{"acr_values": {silver}}},
		{
			name:      "first sign-in, essential acr above the step's level",
			extra:     url.Values{"claims": {`{"id_token":{"acr":{"essential":true,"value":"` + silver + `"}}}`}},
			wantError: "unmet_authentication_requirements",
		},
		{name: "first sign-in, prompt=login", extra: url.Values{"prompt": {"login"}}, fresh: true},
		{name: "first sign-in, max_age", extra: url.Values{"max_age": {"3600"}}, fresh: true},
		{name: "session, prompt=login", session: true, extra: url.Values{"prompt": {"login"}}, fresh: true},
		{name: "session, exceeded max_age", session: true, extra: url.Values{"max_age": {"60"}}, fresh: true},
		{name: "session, acr step-up", session: true, extra: url.Values{"acr_values": {silver}}, fresh: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newRSEnv(t, rsOptions{})
			b := e.newBrowser()
			upstreamLogin := e.clock.Now()
			// Leaving the callback unvisited signs the browser in upstream only.
			_, cb := b.beginAndLogin(nil)
			if tc.session {
				b.finish(cb)
			}
			e.clock.advance(10 * time.Minute)

			if tc.extra.Get("claims") == "" {
				if tc.extra == nil {
					tc.extra = url.Values{}
				}
				tc.extra.Set("claims", `{"id_token":{"auth_time":{"essential":true}}}`)
			}
			wantPrompt := ""
			if tc.fresh {
				wantPrompt = "login"
			}
			out := b.toUpstream(b.startDown(tc.extra))
			if got := out.loc().Query().Get("prompt"); got != wantPrompt {
				t.Fatalf("outbound prompt = %q, want %q", got, wantPrompt)
			}

			// A Redirector that drops prompt=login gets the silent answer.
			e.reds[0].ignoreReauth.Store(true)
			out = b.toUpstream(b.startDown(tc.extra))
			r := b.get(out.loc().String())
			if loc := r.loc(); loc == nil || !rsIsDownCallback(loc) {
				t.Fatalf("upstream did not answer silently: status=%d body=%s", r.status, r.body)
			}
			if tc.fresh {
				cr := b.get(r.loc().String())
				if cr.status < 400 || cr.status > 499 {
					t.Fatalf("callback with an old auth_time: status=%d body=%s, want 4xx", cr.status, cr.body)
				}
				requireNoRedirectToRP(t, cr)
				return
			}
			_, rp := b.finish(r.loc())
			if got := rp.Query().Get("error"); got != tc.wantError {
				t.Fatalf("RP error = %q, want %q", got, tc.wantError)
			}
			if tc.wantError != "" {
				if rp.Query().Has("code") {
					t.Errorf("refused request carries a code: %s", rp)
				}
				return
			}
			claims := e.redeem(b.rpCode(rp))
			if got, _ := claims["auth_time"].(float64); int64(got) != upstreamLogin.Unix() {
				t.Errorf("auth_time = %v, want the upstream's %d", claims["auth_time"], upstreamLogin.Unix())
			}
			if claims["acr"] == silver {
				t.Errorf("acr = %v, want no level the step did not reach", claims["acr"])
			}
		})
	}
}
