package tokens_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/tokens"
)

// signedPayload signs payload verbatim as an at+jwt, so a member can appear
// twice or in another case.
func signedPayload(tb testing.TB, entry keys.Entry, payload string) string {
	tb.Helper()
	signer, err := josev4.NewSigner(
		josev4.SigningKey{Algorithm: josev4.ES256, Key: entry.Signer},
		(&josev4.SignerOptions{}).WithHeader("kid", entry.KeyID).WithType("at+jwt"),
	)
	if err != nil {
		tb.Fatalf("NewSigner: %v", err)
	}
	obj, err := signer.Sign([]byte(payload))
	if err != nil {
		tb.Fatalf("Sign: %v", err)
	}
	raw, err := obj.CompactSerialize()
	if err != nil {
		tb.Fatalf("CompactSerialize: %v", err)
	}
	return raw
}

// TestVerify_ReadsClaimsByExactNameOnce pins the strict reading of the
// payload: names are case-sensitive (RFC 7519 §4) and a repeated one is
// refused, in cnf as well.
func TestVerify_ReadsClaimsByExactNameOnce(t *testing.T) {
	t.Parallel()

	set, entry := mustKeySet(t, "kid-1")
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	base := fmt.Sprintf(`"iss":"https://op.example.com","sub":"user-1","aud":"client-1",`+
		`"client_id":"client-1","jti":"j","iat":%d,"exp":%d,"scope":"openid"`, now.Unix()-60, now.Unix()+60)

	for _, tc := range []struct {
		name    string
		extra   string
		wantErr error
	}{
		{"plain", ``, nil},
		{"other case is another claim", `,"SUB":"user-2","Client_ID":"client-2","Scope":"admin","CNF":{"jkt":"other"}`, nil},
		{"repeated member", `,"sub":"user-2"`, tokens.ErrAccessTokenMalformed},
		{"repeated cnf member", `,"cnf":{"jkt":"a","jkt":"b"}`, tokens.ErrAccessTokenMalformed},
		{"cnf is not an object", `,"cnf":"a"`, tokens.ErrAccessTokenMalformed},
		{"cnf member is not a string", `,"cnf":{"jkt":1}`, tokens.ErrAccessTokenMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v := &tokens.AccessTokenVerifier{Keys: set, Issuer: "https://op.example.com", Clock: fakeClock{now: now}}
			claims, _, err := v.Verify(t.Context(), signedPayload(t, entry, "{"+base+tc.extra+"}"))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err=%v want %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if claims.Subject != "user-1" || claims.ClientID != "client-1" ||
				!slices.Equal(claims.Scope, []string{"openid"}) || len(claims.Confirmation) != 0 {
				t.Fatalf("claims took a differently cased member: %+v", claims)
			}
		})
	}
}
