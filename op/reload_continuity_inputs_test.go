package op_test

import (
	"crypto/ecdsa"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestReload_NilSignerIsRefused pins that a keyset whose active entry lost
// its private half is an error from Reload, not a panic in the goroutine
// that called it.
func TestReload_NilSignerIsRefused(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		key  op.SigningKey
	}{
		{"nil", op.SigningKey{KeyID: "k1"}},
		{"typed-nil", op.SigningKey{KeyID: "k1", Signer: (*ecdsa.PrivateKey)(nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newReloadFixture(t, false)
			build := func(ks op.Keyset) []op.Option {
				return []op.Option{
					op.WithIssuer(validIssuer), op.WithStore(f.st), op.WithUserStore(f.st.Users()),
					op.WithCookieKeys(f.cookieKey), fixtureAuthenticator(), op.WithKeyset(ks),
				}
			}
			r, err := op.NewReloadable(build(op.Keyset{newTestKey(t, "k1")})...)
			if err != nil {
				t.Fatalf("NewReloadable: %v", err)
			}
			before := r.Provider()
			err = r.Reload(t.Context(), build(op.Keyset{tc.key})...)
			if err == nil {
				t.Fatal("Reload accepted a keyset without a usable signer")
			}
			if r.Provider() != before {
				t.Error("a refused reload replaced the running provider")
			}
		})
	}
}

// TestReload_InPlaceKeyRotationIsRefused pins that rotating the caller's own
// slices in place cannot hide the loss of the running key: the provider
// compares against what it was built with.
func TestReload_InPlaceKeyRotationIsRefused(t *testing.T) {
	t.Parallel()

	t.Run("signing-keyset", func(t *testing.T) {
		t.Parallel()
		f := newReloadFixture(t, false)
		ks := op.Keyset{newTestKey(t, "k1")}
		base := func() []op.Option {
			return []op.Option{
				op.WithIssuer(validIssuer), op.WithStore(f.st), op.WithUserStore(f.st.Users()),
				op.WithCookieKeys(f.cookieKey), fixtureAuthenticator(), op.WithKeyset(ks),
			}
		}
		r, err := op.NewReloadable(base()...)
		if err != nil {
			t.Fatalf("NewReloadable: %v", err)
		}
		ks[0] = newTestKey(t, "k2")
		if err := r.Reload(t.Context(), base()...); !errors.Is(err, op.ErrReloadIncompatible) {
			t.Errorf("Reload = %v, want ErrReloadIncompatible", err)
		}
	})

	t.Run("totp-step-key", func(t *testing.T) {
		t.Parallel()
		f := newReloadFixture(t, false)
		ks := op.Keyset{newTestKey(t, "k1")}
		stepKey := newRandomCookieKey(t)
		base := func() []op.Option {
			return []op.Option{
				op.WithIssuer(validIssuer), op.WithStore(f.st), op.WithUserStore(f.st.Users()),
				op.WithCookieKeys(f.cookieKey), op.WithKeyset(ks),
				op.WithLoginFlow(op.LoginFlow{
					Primary: op.PrimaryPassword{Store: f.st.UserPasswords()},
					Rules:   []op.Rule{op.RuleAlways(op.StepTOTP{Store: f.st.TOTPs(), EncryptionKey: stepKey})},
				}),
			}
		}
		r, err := op.NewReloadable(base()...)
		if err != nil {
			t.Fatalf("NewReloadable: %v", err)
		}
		copy(stepKey, newRandomCookieKey(t))
		if err := r.Reload(t.Context(), base()...); !errors.Is(err, op.ErrReloadIncompatible) {
			t.Errorf("Reload = %v, want ErrReloadIncompatible", err)
		}
	})
}
