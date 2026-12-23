//nolint:testpackage // exercises the unexported lookup boundary
package tokenexchange

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestLookup_ReadsClaimsByExactNameOnce pins the strict reading of both JWT
// token types: names are case-sensitive (RFC 7519 §4) and a repeated one is
// refused, in cnf and at every level of the act chain as well.
func TestLookup_ReadsClaimsByExactNameOnce(t *testing.T) {
	t.Parallel()

	entry, err := keys.GenerateES256("tx-strict-claims-kid")
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	keySet, err := keys.NewSet([]keys.Entry{entry})
	if err != nil {
		t.Fatalf("keys.NewSet: %v", err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	h := &Handler{
		issuer:             "https://op.example",
		keys:               keySet,
		clock:              fixedClock{now: now},
		revocationStrategy: store.RevocationStrategyNone,
		grants: staticGrantStore{grant: &store.Grant{
			ID: "grant-strict", Subject: "user-123", ClientID: "caller-client", Scope: []string{"openid"},
		}},
	}
	sign := func(t *testing.T, typ, payload string) string {
		t.Helper()
		signer, err := josev4.NewSigner(
			josev4.SigningKey{Algorithm: josev4.ES256, Key: entry.Signer},
			(&josev4.SignerOptions{}).WithHeader("kid", entry.KeyID).WithType(josev4.ContentType(typ)),
		)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		obj, err := signer.Sign([]byte(payload))
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		raw, err := obj.CompactSerialize()
		if err != nil {
			t.Fatalf("CompactSerialize: %v", err)
		}
		return raw
	}
	base := fmt.Sprintf(`"iss":"https://op.example","sub":"user-123","aud":"caller-client",`+
		`"client_id":"caller-client","jti":"j","iat":%d,"exp":%d`, now.Unix()-60, now.Unix()+60)

	cases := []struct {
		name      string
		extra     string
		malformed bool
		depth     int
	}{
		{name: "nested act", extra: `,"act":{"sub":"svc-1","act":{"sub":"svc-2"}}`, depth: 2},
		{name: "null act", extra: `,"act":null`},
		{name: "other case is another claim", extra: `,"SUB":"user-9","Client_ID":"c9","ACT":{"sub":"x"},"CNF":{"jkt":"x"}`},
		{name: "repeated member", extra: `,"sub":"user-9"`, malformed: true},
		{name: "repeated cnf member", extra: `,"cnf":{"jkt":"a","jkt":"b"}`, malformed: true},
		{name: "repeated act member", extra: `,"act":{"sub":"svc-1","sub":"svc-2"}`, malformed: true},
		{name: "repeated nested act member", extra: `,"act":{"sub":"s","act":{"sub":"a","sub":"b"}}`, malformed: true},
		{name: "lone surrogate in act sub", extra: `,"act":{"sub":"s\udfff"}`, malformed: true},
		{name: "act is not an object", extra: `,"act":"svc-1"`, malformed: true},
		{name: "nested act is not an object", extra: `,"act":{"sub":"s","act":"svc-1"}`, malformed: true},
	}
	for typ, urn := range map[string]string{"JWT": TokenTypeIDToken, "at+jwt": TokenTypeAccessToken} {
		for _, sub := range []string{`user\ud800`, "user\xff"} {
			raw := sign(t, typ, "{"+strings.Replace(base, "user-123", sub, 1)+"}")
			lookup := func() (lookupResult, error) { return h.lookupJWT(t.Context(), raw, urn) }
			if urn == TokenTypeIDToken {
				lookup = func() (lookupResult, error) { return h.lookupIDToken(t.Context(), raw) }
			}
			if got, err := lookup(); err == nil || got.reason != "malformed" {
				t.Errorf("%s with sub %q: reason=%q err=%v, want malformed", typ, sub, got.reason, err)
			}
		}
		for _, tc := range cases {
			t.Run(typ+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				raw := sign(t, typ, "{"+base+tc.extra+"}")
				var got lookupResult
				var lookupErr error
				if urn == TokenTypeIDToken {
					got, lookupErr = h.lookupIDToken(t.Context(), raw)
				} else {
					got, lookupErr = h.lookupJWT(t.Context(), raw, urn)
				}
				if tc.malformed {
					if lookupErr == nil || got.reason != "malformed" {
						t.Fatalf("reason=%q err=%v, want malformed", got.reason, lookupErr)
					}
					return
				}
				if lookupErr != nil {
					t.Fatalf("lookup: %v (reason %q)", lookupErr, got.reason)
				}
				v := got.view
				if v.Subject != "user-123" || v.ClientID != "caller-client" || v.Confirmation != nil || v.ActChainDepth != tc.depth {
					t.Fatalf("view=%+v, want the exactly named claims and act depth %d", v, tc.depth)
				}
			})
		}
	}
}

// TestIDTokenAuthContext_ReadsClaimsByExactName pins the acr and amr an
// ID-JAG copies from the subject token to the exactly named claims.
func TestIDTokenAuthContext_ReadsClaimsByExactName(t *testing.T) {
	t.Parallel()
	payload := base64.RawURLEncoding.EncodeToString([]byte(
		`{"acr":"urn:a","ACR":"urn:b","amr":["pwd"],"AMR":["hwk"]}`,
	))
	acr, amr := idTokenAuthContext("h." + payload + ".s")
	if acr != "urn:a" || !equalStrings(amr, []string{"pwd"}) {
		t.Fatalf("acr=%q amr=%v, want the exactly named claims", acr, amr)
	}
}
