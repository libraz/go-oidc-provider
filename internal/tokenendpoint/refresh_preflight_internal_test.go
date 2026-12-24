package tokenendpoint

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/dpop"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// admitRefresh reads the token and runs the checks before its Consume.
func admitRefresh(
	ctx context.Context, w http.ResponseWriter, r *http.Request, deps Deps, client *store.Client, in refreshInputs, dpopOut *dpopOutcome,
) bool {
	rec, ok := findPresentedRefresh(ctx, ctx, w, deps, in.Token)
	return ok && (rec == nil || preflightRefreshBeforeConsume(ctx, w, r, deps, client, in, dpopOut, rec))
}

// TestRefreshPreflight_SenderConstraintRefusalLeavesTokenUnconsumed pins that
// a refresh request the deployment refuses for lacking a DPoP proof or client
// certificate is turned away before Consume, so it cannot spend the chain.
func TestRefreshPreflight_SenderConstraintRefusalLeavesTokenUnconsumed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := inmem.New()
	const tokenID = "rt-sender-constraint-preflight" //nolint:gosec // opaque test fixture id.
	if err := st.RefreshTokens().Save(ctx, &store.RefreshToken{
		ID:        tokenID,
		ClientID:  "client-1",
		Subject:   "user-1",
		GrantID:   "grant-1",
		Scope:     []string{"openid"},
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed refresh token: %v", err)
	}
	deps := Deps{RefreshTokens: st.RefreshTokens(), RequireSenderConstrainedTokens: true}
	client := &store.Client{ID: "client-1", Scopes: []string{"openid"}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token", strings.NewReader(""))
	rec := httptest.NewRecorder()

	ok := admitRefresh(ctx, rec, r, deps, client,
		refreshInputs{Token: tokenID}, &dpopOutcome{})
	if ok {
		t.Fatal("preflight admitted a bearer refresh where sender-constrained tokens are required")
	}
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), errInvalidRequest) {
		t.Fatalf("status=%d body=%s, want 400 invalid_request", rec.Code, rec.Body.String())
	}
	stored, err := st.RefreshTokens().Find(ctx, tokenID)
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if stored.ConsumedAt != nil {
		t.Fatalf("ConsumedAt=%v; a refused refresh must not spend the token", stored.ConsumedAt)
	}

	rec = httptest.NewRecorder()
	if ok := admitRefresh(ctx, rec, r, deps, client,
		refreshInputs{Token: tokenID}, &dpopOutcome{JKT: "jkt-1", Presented: true}); !ok {
		t.Fatalf("preflight refused a proof-carrying refresh: %s", rec.Body.String())
	}
}

// TestRefreshPreflight_RefusesATokenAtItsExpiryInstant pins the preflight to
// the exclusive expiry bound the exchange applies, so an expired token is
// refused without being spent.
func TestRefreshPreflight_RefusesATokenAtItsExpiryInstant(t *testing.T) {
	t.Parallel()
	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	st := inmem.New()
	const tokenID = "rt-expiry-boundary" //nolint:gosec // opaque test fixture id.
	if err := st.RefreshTokens().Save(t.Context(), &store.RefreshToken{
		ID: tokenID, ClientID: "client-1", Subject: "user-1", GrantID: "grant-1",
		Scope: []string{"openid"}, CreatedAt: expiry.Add(-time.Hour), ExpiresAt: expiry,
	}); err != nil {
		t.Fatalf("seed refresh token: %v", err)
	}
	client := &store.Client{ID: "client-1", Scopes: []string{"openid"}}
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"just before", expiry.Add(-time.Nanosecond), true},
		{"at expiry", expiry, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			deps := Deps{
				RefreshTokens: st.RefreshTokens(),
				Clock:         timex.ClockFunc(func() time.Time { return tc.now }),
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token", strings.NewReader(""))
			rec := httptest.NewRecorder()
			ok := admitRefresh(t.Context(), rec, r, deps, client,
				refreshInputs{Token: tokenID}, &dpopOutcome{})
			if ok != tc.want {
				t.Fatalf("admitted=%v want %v (body %s)", ok, tc.want, rec.Body.String())
			}
		})
	}
}

// TestRefresh_UnboundChainRefusalNamesTheRemedy pins the description a client
// gets when sender-constrained tokens are required and the chain is bound to
// neither a key nor a certificate. A certificate it presents does not help, so
// the text must not suggest one.
func TestRefresh_UnboundChainRefusalNamesTheRemedy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		dpop *dpop.Verifier
		want string
	}{
		{"DPoP enabled", &dpop.Verifier{}, "sender-constrained access token required: the refresh token is not bound to a client certificate, present a DPoP proof"},
		{"DPoP disabled", nil, "sender-constrained access token required: the refresh token is not bound to a client certificate, obtain a new authorization"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			deps := Deps{RequireSenderConstrainedTokens: true, DPoP: tc.dpop}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token", strings.NewReader(""))
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("leaf")}}}
			rec := httptest.NewRecorder()
			if preflightRefreshSenderConstraint(rec, r, deps, &store.Client{ID: "client-1"},
				&store.RefreshToken{ID: "rt-unbound"}, &dpopOutcome{}) {
				t.Fatal("an unbound chain was admitted")
			}
			var body httpx.ErrorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode %s: %v", rec.Body.String(), err)
			}
			if rec.Code != http.StatusBadRequest || body.Error != errInvalidRequest || body.ErrorDescription != tc.want {
				t.Errorf("status=%d body=%+v, want 400 invalid_request %q", rec.Code, body, tc.want)
			}
		})
	}
}

// TestRefreshPreflight_ZeroExpiryIsExpired pins that a refresh record without
// an expiry is refused before it is spent, with the error the exchange gives.
func TestRefreshPreflight_ZeroExpiryIsExpired(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	const tokenID = "rt-zero-expiry" //nolint:gosec // opaque test fixture id.
	if err := st.RefreshTokens().Save(t.Context(), &store.RefreshToken{
		ID: tokenID, ClientID: "client-1", Subject: "user-1", GrantID: "grant-1",
		Scope: []string{"openid"}, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("seed refresh token: %v", err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token", strings.NewReader(""))
	rec := httptest.NewRecorder()
	if ok := admitRefresh(t.Context(), rec, r, Deps{RefreshTokens: st.RefreshTokens()},
		&store.Client{ID: "client-1", Scopes: []string{"openid"}}, refreshInputs{Token: tokenID}, &dpopOutcome{}); ok {
		t.Fatal("a refresh token without an expiry was admitted")
	}
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), errInvalidGrant) {
		t.Errorf("status=%d body=%s, want 400 invalid_grant", rec.Code, rec.Body.String())
	}
	stored, err := st.RefreshTokens().Find(t.Context(), tokenID)
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if stored.ConsumedAt != nil {
		t.Error("the refused refresh spent the token")
	}
}
