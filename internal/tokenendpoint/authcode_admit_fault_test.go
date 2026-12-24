package tokenendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/op/store"
)

const (
	grantedPayment = `[{"type":"payment","amount":"1"}]`
	otherPayment   = `[{"type":"payment","amount":"9"}]`
)

// unreadableGrants fails the next faults reads of a grant.
type unreadableGrants struct {
	store.GrantStore
	faults int
}

func (s *unreadableGrants) Find(ctx context.Context, id string) (*store.Grant, error) {
	if s.faults > 0 {
		s.faults--
		return nil, errors.New("dial tcp 10.1.2.3:5432: connection refused")
	}
	return s.GrantStore.Find(ctx, id)
}

// admitFixture seeds a code under a grant that carries grantedPayment, and a
// refresh token issued from the same grant.
func admitFixture(t *testing.T) (*scopeClaimsHarness, *unreadableGrants, *recordingEmitter, *bytes.Buffer, url.Values) {
	t.Helper()
	h := newScopeClaimsHarness(t, nil, true)
	grants := &unreadableGrants{GrantStore: h.store.Grants()}
	events, log := &recordingEmitter{}, &bytes.Buffer{}
	h.deps.Grants = grants
	h.deps.Audit = audit.LogCause(slog.New(slog.NewTextHandler(log, nil)), events)
	h.deps.AuthorizationDetailTypes = anyDetailType()
	scope, details := []string{"openid"}, []map[string]any{{"type": "payment", "amount": "1"}}
	ctx, now := t.Context(), h.clock.now
	if err := h.store.Grants().Save(ctx, &store.Grant{
		ID: "grant-sc", Subject: scopeClaimsSubject, ClientID: scopeClaimsClientID, Scope: scope,
		AuthorizationDetails: details, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("Grants.Save: %v", err)
	}
	if err := h.store.RefreshTokens().Save(ctx, &store.RefreshToken{
		ID: "rt-live", ClientID: scopeClaimsClientID, Subject: scopeClaimsSubject, GrantID: "grant-sc",
		Scope: scope, ExpiresAt: now.Add(time.Hour), CreatedAt: now, AuthorizationRecorded: true,
	}); err != nil {
		t.Fatalf("RefreshTokens.Save: %v", err)
	}
	verifier, challenge := pkcePair()
	if err := h.store.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{
		ID: "code-admit", ClientID: scopeClaimsClientID, Subject: scopeClaimsSubject, GrantID: "grant-sc",
		RedirectURI: scopeClaimsRedirect, Scope: scope, CodeChallenge: challenge, CodeChallengeMethod: "S256",
		ExpiresAt: now.Add(time.Minute), CreatedAt: now, AuthorizationDetails: details, AuthorizationRecorded: true,
	}); err != nil {
		t.Fatalf("AuthorizationCodes.Save: %v", err)
	}
	return h, grants, events, log, authCodeForm("code-admit", scopeClaimsRedirect, verifier)
}

// TestAuthCode_UnreadableGrantLeavesTheCodeUnspent asks for
// authorization_details while the grant cannot be read. The answer is a server
// error whatever was asked for, reported once as one to try again, and the code
// is redeemed by the next request.
func TestAuthCode_UnreadableGrantLeavesTheCodeUnspent(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		faults  int
		details string
	}{
		"store down":                      {100, grantedPayment},
		"first read, within the grant":    {1, grantedPayment},
		"first read, more than the grant": {1, otherPayment},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, grants, events, log, form := admitFixture(t)
			grants.faults = tc.faults
			form.Set("authorization_details", tc.details)
			rec := h.post(t, form)
			jbExpectError(t, rec, http.StatusInternalServerError, "server_error")
			reported := eventsNamed(events.events, string(auditevent.AuditEndpointServerError))
			if len(reported) != 1 {
				t.Fatalf("%d server error events, want 1: %+v", len(reported), reported)
			}
			if x := reported[0].Extras; x["retryable"] != true || x["failure_stage"] != string(auditevent.StageGrantLookup) {
				t.Errorf("extras = %v, want a retryable grant lookup", x)
			}
			if !strings.Contains(log.String(), "connection refused") {
				t.Errorf("log = %q, want the store fault", log)
			}
			code, err := h.store.AuthorizationCodes().Find(t.Context(), "code-admit")
			if err != nil || code.ConsumedAt != nil {
				t.Fatalf("code = %+v, %v, want it unspent", code, err)
			}
			grants.faults = 0
			form.Set("authorization_details", grantedPayment)
			if again := h.post(t, form); again.Code != http.StatusOK {
				t.Errorf("next request = %d %s, want 200", again.Code, again.Body)
			}
		})
	}
}

// TestAuthCode_UnreadableGrantDoesNotHideAReplay replays a code with
// authorization_details while the grant cannot be read. The tokens issued from
// the code are revoked, and the failed read writes a line.
func TestAuthCode_UnreadableGrantDoesNotHideAReplay(t *testing.T) {
	t.Parallel()
	h, grants, _, log, form := admitFixture(t)
	if first := h.post(t, form); first.Code != http.StatusOK {
		t.Fatalf("first use = %d %s", first.Code, first.Body)
	}
	log.Reset()
	grants.faults = 100
	form.Set("authorization_details", grantedPayment)
	jbExpectError(t, h.post(t, form), http.StatusBadRequest, "invalid_grant")
	rec, err := h.store.RefreshTokens().Find(t.Context(), "rt-live")
	if err != nil || !rec.Revoked {
		t.Errorf("refresh token = %+v, %v, want it revoked", rec, err)
	}
	wrote := log.String()
	for _, want := range []string{"level=ERROR", "endpoint=token", "failure_stage=grant_lookup", "client_id=" + scopeClaimsClientID, "connection refused"} {
		if !strings.Contains(wrote, want) {
			t.Errorf("log = %q, want %q in it", wrote, want)
		}
	}
	if strings.Contains(wrote, "code-admit") {
		t.Errorf("log = %q names the code", wrote)
	}
}
