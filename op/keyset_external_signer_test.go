package op_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// remoteKey is a signer whose private half is not the one public names, or
// that fails with err.
type remoteKey struct {
	crypto.Signer
	public crypto.PublicKey
	err    error
	calls  *atomic.Int32 // counts Sign, when set
}

func (k remoteKey) Public() crypto.PublicKey { return k.public }

func (k remoteKey) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k.calls != nil {
		k.calls.Add(1)
	}
	if k.err != nil {
		return nil, k.err
	}
	return k.Signer.Sign(random, digest, opts)
}

// TestNew_ActiveKeyMustSign pins that op.New refuses an active key that cannot
// sign or signs for another public key, and does not ask a retiring key.
func TestNew_ActiveKeyMustSign(t *testing.T) {
	t.Parallel()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	key, other := newKey(), newKey()
	denied := errors.New("access denied")
	working := op.SigningKey{KeyID: "active", Signer: remoteKey{Signer: key, public: key.Public()}}
	failing := remoteKey{Signer: key, public: key.Public(), err: denied}

	for name, tc := range map[string]struct {
		keys  op.Keyset
		cause error
		want  string
	}{
		"external key":          {keys: op.Keyset{working}},
		"retiring key disabled": {keys: op.Keyset{working, {KeyID: "old", Signer: failing}}},
		"active key denied":     {keys: op.Keyset{{KeyID: "active", Signer: failing}}, cause: denied, want: "active keyset entry active cannot sign with ES256"},
		"public key of another": {keys: op.Keyset{{KeyID: "active", Signer: remoteKey{Signer: key, public: other.Public()}}}, want: "does not verify"},
		"no coordinates":        {keys: op.Keyset{{KeyID: "active", Signer: remoteKey{Signer: key, public: &ecdsa.PublicKey{Curve: elliptic.P256()}}}}, want: "keyset entry active presents an invalid public key"},
		"retiring, off curve": {keys: op.Keyset{working, {KeyID: "old", Signer: remoteKey{
			Signer: key, public: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, //nolint:staticcheck // an invalid key on purpose.
		}}}, want: "keyset entry old presents an invalid public key"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			_, err := op.New(op.WithIssuer("https://op.example.com"), op.WithStore(st), op.WithUserStore(st.Users()),
				op.WithGrants(grant.ClientCredentials), op.WithKeyset(tc.keys))
			if tc.want == "" {
				if err != nil {
					t.Fatalf("op.New refused the keyset: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Errorf("err = %v does not carry the signer's error", err)
			}
		})
	}
}

// TestNew_AsksTheActiveKeyOnce pins the cost of the check, since a remote key
// may bill or log every signature.
func TestNew_AsksTheActiveKeyOnce(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var active, retiring atomic.Int32
	st := inmem.New()
	if _, err := op.New(op.WithIssuer("https://op.example.com"), op.WithStore(st), op.WithUserStore(st.Users()),
		op.WithGrants(grant.ClientCredentials), op.WithKeyset(op.Keyset{
			{KeyID: "active", Signer: remoteKey{Signer: key, public: key.Public(), calls: &active}},
			{KeyID: "old", Signer: remoteKey{Signer: key, public: key.Public(), calls: &retiring}},
		})); err != nil {
		t.Fatalf("op.New: %v", err)
	}
	if active.Load() != 1 || retiring.Load() != 0 {
		t.Errorf("Sign calls: active %d, retiring %d; want 1 and 0", active.Load(), retiring.Load())
	}
}
