package tokenendpoint_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/devicecode"
	"github.com/libraz/go-oidc-provider/op/store"
)

const refusedDetails = `[{"type":"payment"}]`

func anyDetailType() map[string]authorizationdetails.Validator {
	return map[string]authorizationdetails.Validator{
		"payment": func(context.Context, map[string]any, *store.Client) error { return nil },
	}
}

func expectDetailsRefused(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	jbExpectError(t, rec, http.StatusBadRequest, "invalid_request")
	if desc, _ := jbBody(t, rec)["error_description"].(string); !strings.Contains(desc, "authorization_details") {
		t.Errorf("error_description = %q, want it to name authorization_details", desc)
	}
}

// TestPollGrants_AuthorizationDetailsRefused pins that a poll carrying
// authorization_details is refused and audited without touching the record,
// which the same client can still redeem, and that an omitted value or an OP
// without the feature leaves the poll unaffected.
func TestPollGrants_AuthorizationDetailsRefused(t *testing.T) {
	t.Parallel()
	seedDevice := func(t *testing.T, h *scopeClaimsHarness) url.Values {
		t.Helper()
		ctx, now := t.Context(), h.clock.now
		if err := h.store.DeviceCodes().Save(ctx, &store.DeviceCode{
			ID: "dc-ad", UserCode: "ABCD-EFGH", ClientID: scopeClaimsClientID, Scope: []string{"openid"},
			IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute),
			Interval: devicecode.DefaultInterval, Status: store.DeviceCodeStatusPending,
		}); err != nil {
			t.Fatalf("DeviceCodes.Save: %v", err)
		}
		if err := h.store.DeviceCodes().Approve(ctx, "dc-ad", scopeClaimsSubject, time.Time{}); err != nil {
			t.Fatalf("DeviceCodes.Approve: %v", err)
		}
		return url.Values{"grant_type": {devCodeGrantURN}, "device_code": {"dc-ad"}}
	}
	seedCIBA := func(t *testing.T, h *scopeClaimsHarness) url.Values {
		t.Helper()
		ctx, now := t.Context(), h.clock.now
		if err := h.store.CIBARequests().Save(ctx, &store.CIBARequest{
			ID: "ar-ad", ClientID: scopeClaimsClientID, Scope: []string{"openid"},
			IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute),
			Interval: ciba.DefaultInterval, Status: store.CIBARequestStatusPending,
		}); err != nil {
			t.Fatalf("CIBARequests.Save: %v", err)
		}
		if err := h.store.CIBARequests().Approve(ctx, "ar-ad", scopeClaimsSubject, "", time.Time{}); err != nil {
			t.Fatalf("CIBARequests.Approve: %v", err)
		}
		return url.Values{"grant_type": {scopeClaimsCIBAURN}, "auth_req_id": {"ar-ad"}}
	}
	for _, g := range []struct {
		name  string
		seed  func(*testing.T, *scopeClaimsHarness) url.Values
		event string
	}{
		{"device_code", seedDevice, devicecode.AuditTokenRejected},
		{"ciba", seedCIBA, ciba.AuditTokenRejected},
	} {
		t.Run(g.name+"/refused", func(t *testing.T) {
			t.Parallel()
			h := newScopeClaimsHarness(t, nil, true)
			events := &recordingEmitter{}
			h.deps.Audit = events
			h.deps.AuthorizationDetailTypes = anyDetailType()
			form := g.seed(t, h)
			form.Set("authorization_details", refusedDetails)
			expectDetailsRefused(t, h.post(t, form))
			var reasons []any
			for _, ev := range events.events {
				if ev.Name == g.event {
					reasons = append(reasons, ev.Extras["reason"])
				}
			}
			if len(reasons) != 1 || reasons[0] != "invalid_request" {
				t.Errorf("%s reasons = %v, want [invalid_request]", g.event, reasons)
			}
			form.Del("authorization_details")
			if rec := h.post(t, form); rec.Code != http.StatusOK {
				t.Errorf("poll after the refusal: status = %d body=%s, want 200", rec.Code, rec.Body.String())
			}
		})
		t.Run(g.name+"/empty value", func(t *testing.T) {
			t.Parallel()
			h := newScopeClaimsHarness(t, nil, true)
			h.deps.AuthorizationDetailTypes = anyDetailType()
			form := g.seed(t, h)
			form.Set("authorization_details", "")
			if rec := h.post(t, form); rec.Code != http.StatusOK {
				t.Errorf("status = %d body=%s, want 200", rec.Code, rec.Body.String())
			}
		})
		t.Run(g.name+"/not enabled", func(t *testing.T) {
			t.Parallel()
			h := newScopeClaimsHarness(t, nil, true)
			form := g.seed(t, h)
			form.Set("authorization_details", refusedDetails)
			if rec := h.post(t, form); rec.Code != http.StatusOK {
				t.Errorf("status = %d body=%s, want 200", rec.Code, rec.Body.String())
			}
		})
	}
}

// TestJWTBearer_AuthorizationDetailsRefused pins that a jwt-bearer request
// carrying authorization_details is refused and audited with the assertion
// left unspent, and that an omitted value or an OP without the feature
// leaves the request unaffected.
func TestJWTBearer_AuthorizationDetailsRefused(t *testing.T) {
	t.Parallel()
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		f := newJBFixture(t)
		f.deps.AuthorizationDetailTypes = anyDetailType()
		assertion := f.plain(t, "alice")
		expectDetailsRefused(t, f.post(t, jbClient, jbForm(assertion, "authorization_details", refusedDetails)))
		f.expectRejectedReason(t, "authorization_details")
		f.expectOK(t, f.post(t, jbClient, jbForm(assertion)))
	})
	t.Run("empty value", func(t *testing.T) {
		t.Parallel()
		f := newJBFixture(t)
		f.deps.AuthorizationDetailTypes = anyDetailType()
		f.expectOK(t, f.post(t, jbClient, jbForm(f.plain(t, "alice"), "authorization_details", "")))
	})
	t.Run("not enabled", func(t *testing.T) {
		t.Parallel()
		f := newJBFixture(t)
		f.expectOK(t, f.post(t, jbClient, jbForm(f.plain(t, "alice"), "authorization_details", refusedDetails)))
	})
}
