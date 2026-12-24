package metrics_test

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/metrics"
)

// labelAllowlist is the closed set of label names the OP is permitted
// to emit. A new label name appearing on any registered metric MUST
// be added here on purpose; until it is, the regression assertion
// below fails so the cardinality posture is reviewed before the
// label lands in production scrapes.
var labelAllowlist = map[string]struct{}{
	"grant_type":  {},
	"client_id":   {},
	"factor":      {},
	"result":      {},
	"auth_method": {},
	"reason":      {},
	"event":       {},
	"kind":        {},
	// issuer is a constant label sourced from configuration, not from
	// request input; its cardinality is the number of Providers in the
	// process.
	"issuer": {},
}

func TestCardinality_LabelAllowlist(t *testing.T) {
	t.Parallel()

	reg := prometheus.NewRegistry()
	c, err := metrics.New(reg, metrics.Options{
		StaticClientIDs: map[string]struct{}{"client-1": {}},
		Issuer:          testIssuer,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Drive every emission path so every metric has at least one
	// sample for Gather to surface. The synthetic high-cardinality
	// values below would slip into labels if a future change forgot
	// to gate them through the static / known maps.
	bridge := metrics.NewBridge(c, nil, nil)
	for _, ev := range []audit.Event{
		{
			Name:     "token.issued",
			ClientID: "dynamic-deadbeef-1234",
			Extras: map[string]any{
				"grant_type": "refresh_token", // no label reads this key.
				"sub":        "user-abc",
				"ip":         "203.0.113.7",
			},
		},
		{
			Name:     "token.refreshed",
			ClientID: "dynamic-deadbeef-1234",
			Extras:   map[string]any{"grant_id": "g-99"},
		},
		{
			Name:     "login.success",
			ClientID: "dynamic-deadbeef-1234",
			ActorID:  "user-xyz",
			Extras:   map[string]any{"factor": "password"},
		},
		{
			Name:   "login.failed",
			Extras: map[string]any{"factor": "totp"},
		},
		{Name: "refresh.replay_detected"},
		{Name: "code.replay_detected"},
		{
			Name: "client_authn.failure",
			Extras: map[string]any{
				"method": "client_secret_basic",
				"reason": "invalid_client_credentials",
			},
		},
		{Name: "dcr.client.registered"},
		{Name: "dcr.iat.invalid"},
		{Name: "device_authorization.issued"},
		{Name: "device_code.token.issued"},
		{Name: "device_code.poll_abuse.lockout"},
		{Name: "device_code.verification.user_code_brute_force"},
		{Name: "ciba.authorization.issued"},
		{Name: "ciba.poll_abuse.lockout"},
		{Name: "token_exchange.granted"},
		{Name: "token_exchange.policy_denied"},
		{Name: "custom_grant.failed"},
		{Name: "logout.back_channel.delivered"},
		{Name: "logout.back_channel.failed"},
		{Name: "session.destroy_failed"},
		{Name: "bcl.no_sessions_for_subject"},
		{Name: "introspection.error"},
		{Name: "token.revoke_failed"},
		{Name: "refresh.chain_revoke_failed"},
		{Name: "refresh.grant_revoke_failed"},
		{Name: "dpop.loose_method_case_admitted"},
		{Name: "key.retired_kid_presented"},
	} {
		bridge.Emit(context.Background(), ev)
	}
	for i := range 100 {
		bridge.Emit(context.Background(), audit.Event{Name: "token_exchange.attacker_controlled_" + string(rune('a'+i%26))})
	}

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, fam := range families {
		for _, m := range fam.GetMetric() {
			for _, lp := range m.GetLabel() {
				name := lp.GetName()
				if _, ok := labelAllowlist[name]; !ok {
					t.Errorf("metric %s carries label %q outside the allowlist", fam.GetName(), name)
				}
			}
		}
	}
	for _, fam := range families {
		if fam.GetName() != "oidc_token_exchange_events_total" {
			continue
		}
		if got, limit := len(fam.GetMetric()), 3; got > limit {
			t.Fatalf("token_exchange metrics = %d, want <= %d after attacker-controlled names", got, limit)
		}
	}
}

// TestCardinality_LabelValueOwnership pins which labels the bridge
// bounds and which it forwards, because the package doc makes exactly
// that split and an operator sizes their scrape budget on it.
//
// client_id is the label whose value can arrive from the wire, so the
// bridge projects it through the closed static-client set. factor is
// supplied by the emitting path from its own fixed vocabulary and is
// forwarded verbatim — which means an embedder whose Authenticator
// returns an unbounded Type() widens the series themselves. Asserting
// the pass-through rather than a fallback keeps the doc and the code
// saying the same thing; if a future change starts gating factor, this
// test is the one that has to be updated deliberately.
func TestCardinality_LabelValueOwnership(t *testing.T) {
	t.Parallel()

	reg := prometheus.NewRegistry()
	c, err := metrics.New(reg, metrics.Options{
		StaticClientIDs: map[string]struct{}{"client-1": {}},
		Issuer:          testIssuer,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	bridge := metrics.NewBridge(c, nil, nil)
	bridge.Emit(context.Background(), audit.Event{
		Name:     "login.success",
		ClientID: "dynamic-deadbeef-1234",
		Extras:   map[string]any{"factor": "tenant-42-webauthn-platform"},
	})

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	got := map[string]string{}
	for _, fam := range families {
		if fam.GetName() != "oidc_login_attempts_total" {
			continue
		}
		for _, m := range fam.GetMetric() {
			for _, lp := range m.GetLabel() {
				got[lp.GetName()] = lp.GetValue()
			}
		}
	}
	if len(got) == 0 {
		t.Fatal("oidc_login_attempts_total carries no sample; the emission path changed")
	}
	if _, ok := got["client_id"]; ok {
		t.Errorf("oidc_login_attempts_total carries client_id = %q; the counter is not client-scoped", got["client_id"])
	}
	if want := "tenant-42-webauthn-platform"; got["factor"] != want {
		t.Errorf("factor = %q, want %q forwarded verbatim: the doc says the emitting path owns this value", got["factor"], want)
	}

	// The counter that does carry client_id is where the closed
	// projection has to hold.
	bridge.Emit(context.Background(), audit.Event{
		Name:     "token.refreshed",
		ClientID: "dynamic-deadbeef-1234",
	})
	families, err = reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, fam := range families {
		if fam.GetName() != "oidc_tokens_refreshed_total" {
			continue
		}
		for _, m := range fam.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "client_id" && lp.GetValue() != "" {
					t.Errorf("client_id = %q for a client with no static-seed entry; want the empty sink", lp.GetValue())
				}
			}
		}
	}
}
