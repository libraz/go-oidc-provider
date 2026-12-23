package password_test

import (
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/argon2id"
	"github.com/libraz/go-oidc-provider/internal/authn/password"
	"github.com/libraz/go-oidc-provider/op/store"
)

const (
	defaultMemory     = 64 * 1024
	defaultIterations = 3
)

func storedCost(t *testing.T, f *legacyFixture) (memory, iterations uint32) {
	t.Helper()
	p, err := argon2id.ParsePHC(f.storedHash(t), argon2id.DefaultPolicy())
	if err != nil {
		t.Fatalf("ParsePHC: %v", err)
	}
	return p.Memory, p.Iterations
}

// TestRehash_RaisesACheapArgon2idHash pins that a hash cheaper than the check
// an unknown user gets is replaced by the first successful login only.
func TestRehash_RaisesACheapArgon2idHash(t *testing.T) {
	t.Parallel()

	f := newLegacyFixture(t, string(hashWith(t, testPassword, 19*1024, 2, 1, []byte("0123456789abcdef"))), nil, true)
	if _, err := f.try("wrong"); !errors.Is(err, password.ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if m, i := storedCost(t, f); m != 19*1024 || i != 2 {
		t.Fatalf("cost after a failed login = m=%d t=%d, want it unchanged", m, i)
	}
	for range 2 {
		if _, err := f.try(testPassword); err != nil {
			t.Fatalf("login: %v", err)
		}
	}
	if m, i := storedCost(t, f); m != defaultMemory || i != defaultIterations {
		t.Errorf("cost after a login = m=%d t=%d, want the default", m, i)
	}
	if n := f.updater.calls.Load(); n != 1 {
		t.Errorf("hash written %d times, want 1", n)
	}
}

func TestRehash_LeavesACostlierArgon2idHash(t *testing.T) {
	t.Parallel()

	for name, cost := range map[string][2]uint32{
		"more iterations":               {64 * 1024, 4},
		"more memory, fewer iterations": {128 * 1024, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newLegacyFixture(t, string(hashWith(t, testPassword, cost[0], cost[1], 1, []byte("0123456789abcdef"))), nil, true)
			if _, err := f.try(testPassword); err != nil {
				t.Fatalf("login: %v", err)
			}
			if n := f.updater.calls.Load(); n != 0 {
				t.Errorf("hash written %d times, want 0", n)
			}
		})
	}
}

func TestRehash_CheapArgon2idHashStaysWhereTheStoreCannotUpdate(t *testing.T) {
	t.Parallel()

	for name, f := range map[string]*legacyFixture{
		"no updater":  newLegacyFixture(t, string(hashWith(t, testPassword, 19*1024, 2, 1, []byte("0123456789abcdef"))), nil, false),
		"unsupported": newLegacyFixture(t, string(hashWith(t, testPassword, 19*1024, 2, 1, []byte("0123456789abcdef"))), store.ErrPasswordHashUpdateUnsupported, true),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := f.try(testPassword); err != nil {
				t.Fatalf("login: %v", err)
			}
			if m, i := storedCost(t, f); m != 19*1024 || i != 2 {
				t.Errorf("cost = m=%d t=%d, want it unchanged", m, i)
			}
		})
	}
}
