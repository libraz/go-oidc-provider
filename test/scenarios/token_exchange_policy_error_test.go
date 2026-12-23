package scenarios_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
)

// txErrorPolicy answers every exchange with err.
type txErrorPolicy struct{ err error }

func (p txErrorPolicy) Allow(context.Context, op.TokenExchangeRequest) (*op.TokenExchangeDecision, error) {
	return nil, p.err
}

// TestTokenExchangePolicy_ErrorOnTheWireAndInTheAudit returns each kind of
// error a policy can. An outage the policy reports by its code is an outage in
// the audit stream too, and a refusal is a denial. The event tells a denial by
// what the client was told, never by the text of an error.
func TestTokenExchangePolicy_ErrorOnTheWireAndInTheAudit(t *testing.T) {
	t.Parallel()

	secret := errors.New("dial db.internal:5432")
	for name, tc := range map[string]struct {
		err    error
		status int
		body   string
		own    audit.Event
		extras map[string]string
	}{
		"server_error": {
			&op.Error{Code: "server_error", Cause: secret},
			http.StatusInternalServerError, `{"error":"server_error"}`, audit.TokenExchangePolicyError,
			map[string]string{"cause": "policy_failed"},
		},
		"temporarily_unavailable": {
			&op.Error{Code: "temporarily_unavailable", Description: "try again"},
			http.StatusInternalServerError, `{"error":"temporarily_unavailable","error_description":"try again"}`, audit.TokenExchangePolicyError,
			map[string]string{"cause": "policy_failed"},
		},
		"refusal with a code": {
			&op.Error{Code: "invalid_target"},
			http.StatusBadRequest, `{"error":"invalid_target"}`, audit.TokenExchangePolicyDenied,
			map[string]string{"error_code": "invalid_target", "reason": ""},
		},
		"refusal with a description and a cause": {
			fmt.Errorf("tenant check: %w", &op.Error{Code: "invalid_target", Description: "tenant é is closed", Cause: secret}),
			http.StatusBadRequest, `{"error":"invalid_target","error_description":"tenant é is closed"}`, audit.TokenExchangePolicyDenied,
			map[string]string{"error_code": "invalid_target", "reason": "tenant é is closed"},
		},
		"plain error": {
			secret,
			http.StatusBadRequest, `{"error":"invalid_grant","error_description":"token-exchange policy denied the request"}`, audit.TokenExchangePolicyError,
			map[string]string{"cause": "policy_failed"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, op.WithTokenExchangeGrant(op.TokenExchangeGrant{Policy: txErrorPolicy{tc.err}}))
			resp := f.post(t, "/token", f.exchangeForm(t), nil)
			defer resp.Body.Close()
			requireWire(t, resp, tc.status, tc.body)

			requireOwnEvent(t, f.events, tc.own, "")
			event := f.events.EventsByName(string(tc.own))[0]
			for key, want := range tc.extras {
				if got := auditValue(event, key); got != want {
					t.Errorf("%s %s = %q, want %q", tc.own, key, got, want)
				}
			}
			if text := fmt.Sprintf("%v", f.events.Events()); strings.Contains(text, "db.internal") {
				t.Errorf("an event carries the text of the policy's error: %s", text)
			}
			wantLines := 0
			if tc.own == audit.TokenExchangePolicyError || errors.Is(tc.err, secret) {
				wantLines = 1
			}
			if got := linesWith(f.operational.String(), tc.err.Error()); got != wantLines {
				t.Errorf("%d log lines name the policy's error, want %d: %s", got, wantLines, f.operational.String())
			}
			for _, other := range []audit.Event{audit.TokenExchangePolicyError, audit.TokenExchangePolicyDenied} {
				if n := len(f.events.EventsByName(string(other))); other != tc.own && n != 0 {
					t.Errorf("%d %s events, want none", n, other)
				}
			}
			if tc.status == http.StatusInternalServerError {
				requireServerErrorEvent(t, f.events, "token", "custom_grant", f.client.ID, true)
			} else if n := len(f.events.EventsByName(string(audit.EndpointServerError))); n != 0 {
				t.Errorf("%d %s events, want none", n, audit.EndpointServerError)
			}
		})
	}
}
