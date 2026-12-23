package jose_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

const (
	ecMembers  = `"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"`
	rsaMembers = `"kty":"RSA","e":"AQAB","n":"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw"`
	edMembers  = `"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"`
)

// TestDecodeJWKSet_KeyOps pins how "key_ops" narrows a key's purpose
// (RFC 7517 §4.3). want is the resulting use; dropped means the key serves
// no purpose or its members disagree.
func TestDecodeJWKSet_KeyOps(t *testing.T) {
	t.Parallel()
	const dropped = "dropped"
	for _, tc := range []struct{ members, extra, want string }{
		{ecMembers, ``, ""},
		{ecMembers, `"use":"sig"`, "sig"},
		{ecMembers, `"key_ops":null`, ""},
		{ecMembers, `"key_ops":["verify"]`, "sig"},
		{ecMembers, `"key_ops":["sign","verify"]`, "sig"},
		{ecMembers, `"key_ops":["sign"]`, dropped},
		{ecMembers, `"key_ops":["deriveKey"]`, "enc"},
		{ecMembers, `"key_ops":["deriveBits"]`, "enc"},
		{ecMembers, `"key_ops":["verify","deriveBits"]`, ""},
		{ecMembers, `"key_ops":["encrypt","wrapKey"]`, dropped},
		{ecMembers, `"key_ops":[]`, "enc"},
		{ecMembers, `"key_ops":[],"use":"sig"`, dropped},
		{ecMembers, `"key_ops":"verify"`, dropped},
		{ecMembers, `"key_ops":["verify"],"use":"sig"`, "sig"},
		{ecMembers, `"key_ops":["verify"],"use":"enc"`, dropped},
		{ecMembers, `"key_ops":["deriveKey"],"use":"sig"`, dropped},
		{ecMembers, `"key_ops":["verify","deriveKey"],"use":"sig"`, dropped},
		{ecMembers, `"key_ops":["verify"],"use":"tls"`, "tls"},
		{rsaMembers, `"key_ops":["verify"]`, "sig"},
		{rsaMembers, `"key_ops":["encrypt"]`, "enc"},
		{rsaMembers, `"key_ops":["wrapKey"],"use":"enc"`, "enc"},
		{rsaMembers, `"key_ops":["deriveKey"]`, dropped},
		{rsaMembers, `"key_ops":["decrypt","unwrapKey"]`, dropped},
		{rsaMembers, `"key_ops":[]`, dropped},
		{edMembers, `"key_ops":["verify"]`, "sig"},
		{edMembers, `"key_ops":["deriveKey"]`, dropped},
		{edMembers, `"key_ops":[]`, dropped},
	} {
		member := "{" + tc.members + "}"
		if tc.extra != "" {
			member = "{" + tc.members + "," + tc.extra + "}"
		}
		t.Run(tc.members[7:10]+tc.extra, func(t *testing.T) {
			t.Parallel()
			set, _, err := jose.DecodeJWKSet([]byte(fmt.Sprintf(`{"keys":[%s]}`, member)))
			if tc.want == dropped {
				if !errors.Is(err, jose.ErrNoUsableJWK) {
					t.Errorf("set = %+v, err = %v, want ErrNoUsableJWK", set, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("DecodeJWKSet: %v", err)
			}
			if got := set.Keys[0].Use; got != tc.want {
				t.Errorf("use = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestParseJWKSet_PrivateKeyWithKeyOpsIsRefused confirms that key_ops does
// not turn the refusal of a private key into a silent skip.
func TestParseJWKSet_PrivateKeyWithKeyOpsIsRefused(t *testing.T) {
	t.Parallel()
	private := `{` + ecMembers + `,"d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI","key_ops":["sign"]}`
	if _, err := jose.ParseJWKSet([]byte(`{"keys":[` + private + `,` + ecSigJWK + `]}`)); !errors.Is(err, jose.ErrUnsupportedKeyShape) {
		t.Errorf("err = %v, want ErrUnsupportedKeyShape", err)
	}
}

// TestParseJWKSet_RestrictedKeyIsNamed pins that a key [jose.DecodeJWKSet]
// drops for its restrictions fails the whole parse and is named, beside a
// usable key and on its own.
func TestParseJWKSet_RestrictedKeyIsNamed(t *testing.T) {
	t.Parallel()
	const usable = `{` + ecMembers + `,"kid":"usable"},`
	for _, restriction := range []string{
		`"key_ops":["sign"]`,
		`"key_ops":["verify"],"use":"enc"`,
		`"key_ops":"verify"`,
	} {
		for _, before := range []string{"", usable} {
			doc := `{"keys":[` + before + `{` + ecMembers + `,"kid":"restricted",` + restriction + `}]}`
			_, err := jose.ParseJWKSet([]byte(doc))
			var got *jose.KeyRestrictionError
			if !errors.As(err, &got) || got.KeyID != "restricted" {
				t.Errorf("%s, usable key present = %v: err = %v, want the key named", restriction, before != "", err)
			}
		}
	}
}

// TestParseFetchedJWKSet_RestrictedKeyIsIgnored pins that a fetched set is
// read without the restricted key, and refused when nothing else is left. A
// private key stays a refusal.
func TestParseFetchedJWKSet_RestrictedKeyIsIgnored(t *testing.T) {
	t.Parallel()
	const restricted = `{` + ecMembers + `,"key_ops":["sign"]}`
	keys, err := jose.ParseFetchedJWKSet([]byte(`{"keys":[` + restricted + `,` + ecSigJWK + `]}`))
	if err != nil || len(keys) != 1 {
		t.Errorf("keys = %+v, err = %v, want the usable key alone", keys, err)
	}
	if _, err := jose.ParseFetchedJWKSet([]byte(`{"keys":[` + restricted + `]}`)); !errors.Is(err, jose.ErrNoUsableJWK) {
		t.Errorf("err = %v, want ErrNoUsableJWK", err)
	}
	private := `{` + ecMembers + `,"d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}`
	if _, err := jose.ParseFetchedJWKSet([]byte(`{"keys":[` + private + `]}`)); !errors.Is(err, jose.ErrUnsupportedKeyShape) {
		t.Errorf("err = %v, want ErrUnsupportedKeyShape", err)
	}
}
