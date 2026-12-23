//nolint:testpackage // drives Handle against the unexported handler fields
package tokenexchange

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/customgrant"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// signBindingToken signs an access token for subject under h's key; a
// non-empty jkt binds it to a DPoP key.
func signBindingToken(t *testing.T, entry keys.Entry, now time.Time, subject, jkt string) string {
	t.Helper()
	claims := tokens.AccessTokenClaims{
		Issuer: "https://op.example", Subject: subject, Audience: []string{"https://api.example"},
		ClientID: "caller", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
		JTI: "jti-" + subject, Scope: []string{"read"}, Confirmation: tokens.Confirmation(jkt, ""),
	}
	raw, err := tokens.SignAccessToken(tokens.FromInternalEntry(entry), claims)
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	return raw
}

// TestHandle_TokenBindingRejectionsAreAudited pins that a verified token
// refused for whom or what it is bound to raises the failure-class event
// with its own reason, for both tokens and on both issuance branches.
func TestHandle_TokenBindingRejectionsAreAudited(t *testing.T) {
	t.Parallel()
	const accessToken, idToken = TokenTypeAccessToken, TokenTypeIDToken
	tests := []struct {
		name        string
		subject     func(at, bound, foreignID string) (string, string)
		actor       func(at, bound, foreignID string) (string, string)
		idjag       bool
		wantReason  string
		wantSubject bool
	}{
		{
			name:       "subject id_token for another client",
			subject:    func(_, _, id string) (string, string) { return id, idToken },
			wantReason: "audience_mismatch", wantSubject: true,
		},
		{
			name:       "subject token without its proof",
			subject:    func(_, bound, _ string) (string, string) { return bound, accessToken },
			wantReason: "sender_constraint_mismatch", wantSubject: true,
		},
		{
			name:       "actor id_token for another client",
			subject:    func(at, _, _ string) (string, string) { return at, accessToken },
			actor:      func(_, _, id string) (string, string) { return id, idToken },
			wantReason: "audience_mismatch",
		},
		{
			name:       "actor token without its proof",
			subject:    func(at, _, _ string) (string, string) { return at, accessToken },
			actor:      func(_, bound, _ string) (string, string) { return bound, accessToken },
			wantReason: "sender_constraint_mismatch",
		},
		{
			name:       "ID-JAG subject id_token for another client",
			subject:    func(_, _, id string) (string, string) { return id, idToken },
			idjag:      true,
			wantReason: "audience_mismatch", wantSubject: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRequestedAuditFixture(t, "another-client")
			f.handler.idjagPolicy = func(context.Context, IDJAGRequest) (*IDJAGDecision, error) {
				t.Error("ID-JAG policy ran for a refused token")
				return nil, ErrIDJAGDenied
			}
			entry, now := f.handler.keys.Active(), f.handler.now()
			at := signBindingToken(t, entry, now, "user-at", "")
			bound := signBindingToken(t, entry, now, "user-bound", "jkt-bound")

			form := url.Values{"audience": {"https://api.example"}}
			raw, urn := tc.subject(at, bound, f.idToken)
			form.Set("subject_token", raw)
			form.Set("subject_token_type", urn)
			if tc.actor != nil {
				raw, urn = tc.actor(at, bound, f.idToken)
				form.Set("actor_token", raw)
				form.Set("actor_token_type", urn)
			}
			if tc.idjag {
				form.Set("requested_token_type", TokenTypeIDJAG)
			}
			_, err := f.handler.Handle(context.Background(), customgrant.Request{
				Client: &store.Client{ID: "caller", TokenEndpointAuthMethod: "client_secret_basic", Resources: []string{"https://api.example"}},
				Form:   form,
			})
			if err == nil || oauthCodeOf(t, err) != "invalid_grant" {
				t.Fatalf("err = %v, want invalid_grant", err)
			}
			var got []map[string]any
			for _, ev := range f.emitter.events {
				if ev.Name == auditSubjectTokenInvalid {
					got = append(got, ev.Extras)
				}
			}
			if len(got) != 1 || got[0]["reason"] != tc.wantReason || got[0]["is_subject"] != tc.wantSubject {
				t.Errorf("rejection events = %v, want one {reason:%s is_subject:%t}", got, tc.wantReason, tc.wantSubject)
			}
		})
	}
}
