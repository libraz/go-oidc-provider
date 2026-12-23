package rpjwks_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
)

const handedECMembers = `"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"`

// TestParseHandedKeySet_RefusesUnusableKey pins that an unusable key beside a
// usable one fails a set handed over, with an error the caller can tell apart
// and name the key from.
func TestParseHandedKeySet_RefusesUnusableKey(t *testing.T) {
	t.Parallel()
	const usable = `{` + handedECMembers + `,"kid":"usable"}`
	weakRSA := `{"kty":"RSA","kid":"bad","e":"AQAB","n":"` + "gA" + strings.Repeat("A", 168) + "E" + `"}`
	for name, tc := range map[string]struct {
		key   string
		want  error
		named bool
	}{
		"weak RSA":         {weakRSA, jose.ErrUnsupportedKeyShape, true},
		"alg does not fit": {`{` + handedECMembers + `,"kid":"bad","alg":"RS256"}`, jose.ErrUnsupportedKeyShape, true},
		"use against alg":  {`{` + handedECMembers + `,"kid":"bad","use":"enc","alg":"ES256"}`, jose.ErrKeyUseConflictsWithAlg, true},
		"unknown use":      {`{` + handedECMembers + `,"kid":"bad","use":"tls"}`, jose.ErrUnsupportedKeyUse, true},
		"symmetric key":    {`{"kty":"oct","kid":"bad","k":"AAAA"}`, jose.ErrUnsupportedKeyShape, false},
		"unknown key type": {`{"kty":"XYZ","kid":"other"}`, nil, false},
		"encryption key":   {`{` + handedECMembers + `,"kid":"other","use":"enc"}`, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			keys, err := rpjwks.ParseHandedKeySet([]byte(`{"keys":[` + usable + `,` + tc.key + `]}`))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want == nil && len(keys.Key("usable")) != 1 {
				t.Errorf("keys = %+v, want the usable key kept", keys)
			}
			var unusable *jose.UnusableKeyError
			if errors.As(err, &unusable) != tc.named || (tc.named && unusable.KeyID != "bad") {
				t.Errorf("err = %v, want the key named = %t", err, tc.named)
			}
		})
	}
	_, err := rpjwks.ParseHandedKeySet([]byte(`{"keys":[{` + handedECMembers + `,"kid":"bad","key_ops":["sign"]}]}`))
	var restricted *jose.KeyRestrictionError
	if !errors.As(err, &restricted) || restricted.KeyID != "bad" {
		t.Errorf("err = %v, want the restricted key named", err)
	}
	if _, err := rpjwks.ParseHandedKeySet([]byte(`{"keys":[{"kty":"XYZ"}]}`)); !errors.Is(err, jose.ErrNoUsableJWK) {
		t.Errorf("nothing decodable: err = %v, want ErrNoUsableJWK", err)
	}
	over := `{"keys":[` + strings.TrimSuffix(strings.Repeat(usable+",", rpjwks.MaxKeys+1), ",") + `]}`
	if _, err := rpjwks.ParseHandedKeySet([]byte(over)); err == nil {
		t.Error("a set over the member cap was accepted")
	}
}
