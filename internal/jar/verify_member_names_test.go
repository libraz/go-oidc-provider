package jar_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jar"
)

// signWithExtraMember signs the happy claims with member appended, so a name
// can appear twice.
func signWithExtraMember(t *testing.T, now time.Time, member string) (string, *josev4.JSONWebKeySet) {
	t.Helper()
	b, err := json.Marshal(happyClaims(now))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return signPayload(t, strings.TrimSuffix(string(b), "}")+","+member+"}")
}

// signPayload signs payload byte for byte, which the claims builder of
// makeRequestObject cannot do.
func signPayload(t *testing.T, payload string) (string, *josev4.JSONWebKeySet) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := josev4.NewSigner(josev4.SigningKey{
		Algorithm: josev4.ES256, Key: josev4.JSONWebKey{Key: priv, KeyID: testKID},
	}, nil)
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
	return raw, &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: testKID, Algorithm: string(josev4.ES256), Use: "sig",
	}}}
}

// TestVerify_RejectsRepeatedMember pins that a request object naming a
// member twice is refused at every endpoint that takes one: another reader
// of the same signed bytes could keep the other value.
func TestVerify_RejectsRepeatedMember(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	for _, member := range []string{`"state":"other"`, `"iss":"` + testClientID + `"`} {
		raw, keys := signWithExtraMember(t, now, member)
		v := newTestVerifier(t, now, keys)
		if _, err := v.Verify(context.Background(), raw, testClientID, newClient()); !errors.Is(err, jar.ErrParse) {
			t.Errorf("Verify with a second %s: err=%v want ErrParse", member, err)
		}
		if _, err := v.VerifyCIBA(context.Background(), raw, testClientID, newClient()); !errors.Is(err, jar.ErrParse) {
			t.Errorf("VerifyCIBA with a second %s: err=%v want ErrParse", member, err)
		}
	}
}

// TestVerify_KeepsJSONParameterDocument pins that a parameter which is
// itself a JSON document reaches its own parser with a repeated member still
// in it, so signed and unsigned requests are refused alike.
func TestVerify_KeepsJSONParameterDocument(t *testing.T) {
	t.Parallel()

	const doc = `{"id_token":{"acr":null},"id_token":{}}`
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	raw, keys := signWithExtraMember(t, now, `"claims":`+doc)
	obj, err := newTestVerifier(t, now, keys).Verify(context.Background(), raw, testClientID, newClient())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	merged, err := jar.Merge(url.Values{}, obj, jar.MergeObjectOnly)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if got := merged.Get("claims"); got != doc {
		t.Errorf("claims=%s want %s", got, doc)
	}
}
