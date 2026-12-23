package clientauth_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
)

// TestCheckStoredSecret holds the provisioning check to the verifier: a
// refused value must never verify, and an accepted one must.
func TestCheckStoredSecret(t *testing.T) {
	t.Parallel()

	const secret = "correct-horse-battery-staple-0123456789"
	argon, err := (&clientauth.Argon2id{}).Hash(secret)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	keyed, err := clientauth.HashHighEntropySecret(secret)
	if err != nil {
		t.Fatalf("HashHighEntropySecret: %v", err)
	}
	const saltAndTag = "$MTIzNDU2Nzg5MDEyMzQ1Ng$MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI"

	for _, tc := range []struct {
		name, stored string
		ok           bool
	}{
		{"argon2id", argon, true},
		{"high entropy", keyed, true},
		{"empty", "", false},
		{"plaintext", secret, false},
		{"truncated argon2id", "$argon2id$v=19$m=1", false},
		{"argon2id without a hash", argon[:strings.LastIndex(argon, "$")], false},
		{"argon2id memory below the floor", "$argon2id$v=19$m=1024,t=2,p=1" + saltAndTag, false},
		{"argon2id iterations below the floor", "$argon2id$v=19$m=19456,t=1,p=1" + saltAndTag, false},
		{"argon2i", "$argon2i$v=19$m=19456,t=2,p=1" + saltAndTag, false},
		{"bcrypt", "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW", false},
		{"truncated high entropy", keyed[:len(keyed)-4], false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := clientauth.CheckStoredSecret(tc.stored)
			if (err == nil) != tc.ok {
				t.Fatalf("CheckStoredSecret = %v, want usable: %t", err, tc.ok)
			}
			if verified := (&clientauth.Argon2id{}).Verify(secret, tc.stored) == nil; verified != tc.ok {
				t.Errorf("Verify accepted = %t, want %t", verified, tc.ok)
			}
			if err == nil {
				return
			}
			if !errors.Is(err, clientauth.ErrStoredSecretUnusable) {
				t.Errorf("err = %v, want ErrStoredSecretUnusable", err)
			}
			if tc.stored != "" && strings.Contains(err.Error(), tc.stored) {
				t.Errorf("error carries the stored value: %v", err)
			}
		})
	}
}
