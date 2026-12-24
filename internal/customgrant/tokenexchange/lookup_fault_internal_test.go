package tokenexchange

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/customgrant"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestHandle_OpaqueTokenNotJudged pins that a failure inside the OP is never
// answered as a defect of the presented token, and that a token that was
// judged still is.
func TestHandle_OpaqueTokenNotJudged(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC)
	boom := errors.New("injected fault")
	for _, tc := range []struct {
		name, token, wantCode, wantEvent, wantReason string
		project                                      error
	}{
		{"projection failed", "at-1", "server_error", auditSubjectTokenRegistryError, "subject_projection", boom},
		{"unknown token", "at-2", "invalid_grant", auditSubjectTokenInvalid, "unknown", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			st := inmem.New()
			client := &store.Client{ID: "caller", Source: store.ClientSourceStatic}
			if err := st.RegisterClient(t.Context(), client); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			if err := st.Grants().Save(t.Context(), &store.Grant{ID: "g-1", Subject: "raw", ClientID: "caller", CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatalf("Save grant: %v", err)
			}
			if err := st.OpaqueAccessTokens().Save(t.Context(), &store.OpaqueAccessToken{
				ID: "at-1", ClientID: "caller", Subject: "raw", GrantID: "g-1", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				t.Fatalf("Save token: %v", err)
			}
			emitter := &recordingEmitter{}
			h := &Handler{
				policy: func(context.Context, RequestView) (*Decision, error) { return nil, errors.New("policy reached") },
				issuer: "https://op.example", clock: fixedClock{now: now}, audit: emitter,
				opaqueAccessTokens: st.OpaqueAccessTokens(), clients: st, grants: st.Grants(),
				subjectProjector: func(context.Context, string, *store.Client) (string, error) { return "", tc.project },
			}
			_, err := h.Handle(t.Context(), customgrant.Request{Client: client, Form: url.Values{
				"subject_token": {tc.token}, "subject_token_type": {TokenTypeAccessToken},
			}})
			var coded oauthCoded
			if !errors.As(err, &coded) || coded.OAuthCode() != tc.wantCode {
				t.Fatalf("Handle = %v, want %s", err, tc.wantCode)
			}
			if tc.project != nil && !errors.Is(err, tc.project) {
				t.Errorf("the cause is lost: %v", err)
			}
			if n := len(emitter.events); n != 2 || emitter.events[0].Name != auditRequested {
				t.Fatalf("events = %v, want the request and one refusal", eventNames(emitter.events))
			}
			ev := emitter.events[1]
			if ev.Name != tc.wantEvent || ev.Extras["reason"] != tc.wantReason {
				t.Errorf("event = %s %v, want %s with reason %s", ev.Name, ev.Extras, tc.wantEvent, tc.wantReason)
			}
			if tc.project != nil && ev.Level != audit.LevelError {
				t.Errorf("level = %v, want error", ev.Level)
			}
		})
	}
}

// TestHandle_OpaqueTokenWithoutARecordedSubject exchanges an opaque token
// whose record holds no issued sub, as one stored before the field existed.
// The policy sees the sub the client derives.
func TestHandle_OpaqueTokenWithoutARecordedSubject(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC)
	st := inmem.New()
	client := &store.Client{ID: "caller", Source: store.ClientSourceStatic}
	if err := st.RegisterClient(t.Context(), client); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	if err := st.Grants().Save(t.Context(), &store.Grant{ID: "g-1", Subject: "raw", ClientID: "caller", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("Save grant: %v", err)
	}
	if err := st.OpaqueAccessTokens().Save(t.Context(), &store.OpaqueAccessToken{
		ID: "at-1", ClientID: "caller", Subject: "raw", GrantID: "g-1", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Save token: %v", err)
	}
	var seen string
	h := &Handler{
		policy: func(_ context.Context, req RequestView) (*Decision, error) {
			seen = req.SubjectToken.Subject
			return nil, errors.New("policy reached")
		},
		issuer: "https://op.example", clock: fixedClock{now: now}, audit: &recordingEmitter{},
		opaqueAccessTokens: st.OpaqueAccessTokens(), clients: st, grants: st.Grants(),
		subjectProjector: func(_ context.Context, raw string, _ *store.Client) (string, error) { return "sub-" + raw, nil },
	}
	if _, err := h.Handle(t.Context(), customgrant.Request{Client: client, Form: url.Values{
		"subject_token": {"at-1"}, "subject_token_type": {TokenTypeAccessToken},
	}}); err == nil {
		t.Fatal("Handle = nil, want the policy's refusal")
	}
	if seen != "sub-raw" {
		t.Errorf("the policy saw subject %q, want sub-raw", seen)
	}
}
