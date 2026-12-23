package authorize_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

const subjectIssuer = "https://op.example"

// hintPolicy returns an extension policy that verifies hints, and the key
// the OP signs them with.
func hintPolicy(t *testing.T) (authorize.ExtensionPolicy, keys.Entry) {
	t.Helper()
	entry, err := keys.GenerateES256("op-kid")
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	set, err := keys.NewSet([]keys.Entry{entry})
	if err != nil {
		t.Fatalf("NewSet: %v", err)
	}
	return authorize.ExtensionPolicy{IDTokenHintKeys: set, Issuer: subjectIssuer}, entry
}

func signSubjectHint(t *testing.T, entry keys.Entry, change func(*tokens.IDTokenClaims)) string {
	t.Helper()
	claims := tokens.IDTokenClaims{
		Issuer:    subjectIssuer,
		Subject:   "user-1",
		Audience:  []string{"client-1"},
		IssuedAt:  fixedNow.Unix(),
		ExpiresAt: fixedNow.Unix() + 600,
	}
	if change != nil {
		change(&claims)
	}
	raw, err := tokens.SignIDToken(tokens.FromInternalEntry(entry), claims)
	if err != nil {
		t.Fatalf("SignIDToken: %v", err)
	}
	return raw
}

func subClaim(value any, values ...any) *authorize.ClaimsRequest {
	return &authorize.ClaimsRequest{IDToken: map[string]authorize.ClaimSpec{"sub": {Value: value, Values: values}}}
}

// TestValidateExtensions_IDTokenHint pins which id_token_hint is accepted:
// an ID Token this OP issued to the requesting client, however old.
func TestValidateExtensions_IDTokenHint(t *testing.T) {
	t.Parallel()

	policy, entry := hintPolicy(t)
	_, foreign := hintPolicy(t)
	valid := signSubjectHint(t, entry, nil)
	cut := strings.LastIndex(valid, ".")

	for name, tc := range map[string]struct {
		hint   string
		policy authorize.ExtensionPolicy
		want   error
	}{
		"issued to the client": {hint: valid, policy: policy},
		"expired": {policy: policy, hint: signSubjectHint(t, entry, func(c *tokens.IDTokenClaims) {
			c.IssuedAt, c.ExpiresAt = 1, 2
		})},
		"one audience of several, azp naming the client": {policy: policy, hint: signSubjectHint(t, entry, func(c *tokens.IDTokenClaims) {
			c.Audience, c.AZP = []string{"client-2", "client-1"}, "client-1"
		})},
		"another audience": {policy: policy, want: authorize.ErrIDTokenHintInvalid, hint: signSubjectHint(t, entry, func(c *tokens.IDTokenClaims) {
			c.Audience = []string{"client-2"}
		})},
		"azp naming another client": {policy: policy, want: authorize.ErrIDTokenHintInvalid, hint: signSubjectHint(t, entry, func(c *tokens.IDTokenClaims) {
			c.Audience, c.AZP = []string{"client-2", "client-1"}, "client-2"
		})},
		"another issuer": {policy: policy, want: authorize.ErrIDTokenHintInvalid, hint: signSubjectHint(t, entry, func(c *tokens.IDTokenClaims) {
			c.Issuer = "https://other.example"
		})},
		"another key under the OP's kid": {policy: policy, want: authorize.ErrIDTokenHintInvalid, hint: signSubjectHint(t, foreign, nil)},
		"a broken signature":             {policy: policy, want: authorize.ErrIDTokenHintInvalid, hint: valid[:cut+1] + strings.Repeat("A", len(valid)-cut-1)},
		"not a JWS":                      {policy: policy, want: authorize.ErrIDTokenHintInvalid, hint: "garbage"},
		"no keyset to verify with":       {want: authorize.ErrIDTokenHintUnsupported, hint: valid},
	} {
		req := &authorize.Request{ClientID: "client-1", IDTokenHint: tc.hint}
		got := req.ValidateExtensions(context.Background(), &store.Client{ID: "client-1"}, tc.policy)
		if tc.want != nil {
			if got == nil || !errors.Is(got, tc.want) {
				t.Errorf("%s: rejection=%v want %v", name, got, tc.want)
			}
			continue
		}
		if got != nil {
			t.Errorf("%s: rejected with %v", name, got)
			continue
		}
		if !req.NamesSubject() || !req.AdmitsSubject("user-1") || req.AdmitsSubject("user-2") || req.AdmitsSubject("") {
			t.Errorf("%s: the verified hint does not hold the request to user-1", name)
		}
	}
}

// TestValidateExtensions_RequestedSubject pins the sub constraints no
// End-User could satisfy, and what each admissible one admits.
func TestValidateExtensions_RequestedSubject(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		claims *authorize.ClaimsRequest
		hint   string
		prompt []string
		want   error
		names  bool
	}{
		"no claims":                {},
		"sub without a constraint": {claims: subClaim(nil)},
		"create alone":             {prompt: []string{"create"}},
		"value":                    {claims: subClaim("user-1"), names: true},
		"values":                   {claims: subClaim(nil, "user-1", "user-3"), names: true},
		"value within values":      {claims: subClaim("user-1", "user-1", "user-3"), names: true},
		"hint agreeing with value": {claims: subClaim("user-1"), hint: "user-1", names: true},
		"hint within values":       {claims: subClaim(nil, "user-3", "user-1"), hint: "user-1", names: true},
		"value outside values":     {claims: subClaim("user-1", "user-3"), want: authorize.ErrRequestedSubjectInvalid},
		"numeric value":            {claims: subClaim(1), want: authorize.ErrRequestedSubjectInvalid},
		"empty value":              {claims: subClaim(""), want: authorize.ErrRequestedSubjectInvalid},
		"one non-string in values": {claims: subClaim(nil, "user-1", true), want: authorize.ErrRequestedSubjectInvalid},
		"hint against value":       {claims: subClaim("user-1"), hint: "user-2", want: authorize.ErrRequestedSubjectConflict},
		"create with value":        {claims: subClaim("user-1"), prompt: []string{"create"}, want: authorize.ErrRequestedSubjectWithCreate},
		"create with hint":         {hint: "user-1", prompt: []string{"create"}, want: authorize.ErrRequestedSubjectWithCreate},
	} {
		req := &authorize.Request{ClientID: "client-1", Claims: tc.claims, IDTokenHintSubject: tc.hint, Prompt: tc.prompt}
		got := req.ValidateExtensions(context.Background(), &store.Client{ID: "client-1"}, authorize.ExtensionPolicy{})
		if tc.want != nil {
			if got == nil || !errors.Is(got, tc.want) {
				t.Errorf("%s: rejection=%v want %v", name, got, tc.want)
			} else if !authorize.IsRedirectSafe(got) {
				t.Errorf("%s: %v is raised after redirect_uri was matched, so it must be redirect-safe", name, got)
			}
			continue
		}
		if got != nil {
			t.Errorf("%s: rejected with %v", name, got)
			continue
		}
		if req.NamesSubject() != tc.names || !req.AdmitsSubject("user-1") || req.AdmitsSubject("user-2") == tc.names {
			t.Errorf("%s: names=%v admits user-1=%v user-2=%v", name,
				req.NamesSubject(), req.AdmitsSubject("user-1"), req.AdmitsSubject("user-2"))
		}
	}
}

// TestSnapshot_KeepsTheVerifiedHintSubjectOnly requires a pushed request to
// carry the verified subject to the authorization endpoint, and the signed
// token itself to stay out of the store.
func TestSnapshot_KeepsTheVerifiedHintSubjectOnly(t *testing.T) {
	t.Parallel()

	policy, entry := hintPolicy(t)
	client := &store.Client{ID: "client-1"}
	raw := signSubjectHint(t, entry, nil)
	req := &authorize.Request{ClientID: "client-1", IDTokenHint: raw}
	if err := req.ValidateExtensions(context.Background(), client, policy); err != nil {
		t.Fatalf("ValidateExtensions: %v", err)
	}
	blob, err := authorize.MarshalState(authorize.RequestState{Library: authorize.SnapshotFrom(req, fixedNow)})
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if strings.Contains(string(blob), raw) {
		t.Error("the persisted snapshot carries the raw id_token_hint")
	}
	state, err := authorize.UnmarshalState(blob)
	if err != nil {
		t.Fatalf("UnmarshalState: %v", err)
	}
	replayed := state.Library.ToRequest()
	if err := replayed.ValidateExtensions(context.Background(), client, policy); err != nil {
		t.Fatalf("replayed ValidateExtensions: %v", err)
	}
	if !replayed.NamesSubject() || replayed.AdmitsSubject("user-2") {
		t.Error("the replayed request is no longer held to the hint's subject")
	}
}
