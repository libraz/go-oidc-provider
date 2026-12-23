package rs_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/rs"
)

// remoteKey signs with its Signer, or fails with err, and names public as its
// public half.
type remoteKey struct {
	crypto.Signer
	public crypto.PublicKey
	err    error
	junk   bool // answer with bytes that are no signature
}

func (k remoteKey) Public() crypto.PublicKey { return k.public }

func (k remoteKey) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k.err != nil {
		return nil, k.err
	}
	if k.junk {
		return []byte("not a signature"), nil
	}
	return k.Signer.Sign(random, digest, opts)
}

// TestNew_PrivateKeyMustSign pins that a resource server whose client key
// cannot sign, or signs for another public key, fails at construction.
func TestNew_PrivateKeyMustSign(t *testing.T) {
	t.Parallel()
	denied := errors.New("access denied")
	for alg, key := range map[string]crypto.Signer{"ES256": newECKey(t, elliptic.P256()), "PS256": newRSAKey(t)} {
		other := crypto.Signer(newECKey(t, elliptic.P256()))
		if alg == "PS256" {
			other = newRSAKey(t)
		}
		for name, tc := range map[string]struct {
			key   crypto.Signer
			cause error
			want  string
		}{
			"external key":          {key: remoteKey{Signer: key, public: key.Public()}},
			"denied":                {remoteKey{Signer: key, public: key.Public(), err: denied}, denied, "Config.Introspection.PrivateKey: cannot sign with " + alg},
			"not a signature":       {remoteKey{Signer: key, public: key.Public(), junk: true}, nil, "Config.Introspection.PrivateKey"},
			"invalid public key":    {remoteKey{Signer: key, public: &ecdsa.PublicKey{Curve: elliptic.P256()}}, nil, "Config.Introspection.PrivateKey"},
			"public key of another": {remoteKey{Signer: key, public: other.Public()}, nil, "does not verify"},
		} {
			t.Run(alg+"/"+name, func(t *testing.T) {
				t.Parallel()
				_, err := rs.New(rs.Config{
					Issuer: testIssuer, Audience: testAudience, JWKSURI: "https://issuer.example.com/jwks",
					Introspection: &rs.IntrospectionConfig{
						Endpoint: "https://issuer.example.com/introspect", ClientID: "rs", PrivateKey: tc.key, KeyID: "k",
					},
				})
				if tc.want == "" {
					if err != nil {
						t.Fatalf("rs.New: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tc.want) || (tc.cause != nil && !errors.Is(err, tc.cause)) {
					t.Errorf("err = %v, want %q and the signer's own error", err, tc.want)
				}
			})
		}
	}
}
