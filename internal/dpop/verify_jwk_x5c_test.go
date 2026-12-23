package dpop_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/libraz/go-oidc-provider/internal/dpop"
)

// TestVerify_JWKCertificateChainNeverSubstitutesTheKey presents proofs
// whose RSA jwk carries an x5c chain. A chain certifying another key is
// refused whichever of the two keys signed the proof, and a chain for the
// same key leaves both the verification key and the thumbprint those of
// the jwk's own members.
//
// Tracks: GHSA-qqfr-626g-64rp, GHSA-rhcf-m7hh-vpm7 (another implementation
// took the verification key or thumbprint from x5c)
func TestVerify_JWKCertificateChainNeverSubstitutesTheKey(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	own, foreign := newPS256Key(t), newPS256Key(t)
	ownJKT, err := dpop.Thumbprint(&josev4.JSONWebKey{Key: own.priv.Public()})
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	for _, tc := range []struct {
		name      string
		signer    signKey
		certified signKey
		wantErr   error
	}{
		{"foreign chain, signed with the jwk key", own, foreign, dpop.ErrProofMalformed},
		{"foreign chain, signed with the certified key", foreign, foreign, dpop.ErrProofMalformed},
		{"matching chain, signed with another key", foreign, own, dpop.ErrProofSignature},
		{"matching chain, signed with the jwk key", own, own, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := signProofWithChain(t, tc.signer, own, tc.certified, goodClaims(now))
			res, err := newVerifier(t, now).Verify(context.Background(), dpop.VerifyInput{
				ProofHeader: raw,
				Method:      "POST",
				URL:         mustParseURL(t, "https://op.example/oidc/token"),
				TLS:         true,
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err=%v want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if res != nil {
					t.Fatalf("refused proof returned a result: %+v", res)
				}
				return
			}
			if res.JKT != ownJKT {
				t.Errorf("jkt=%q want the jwk key's own thumbprint %q", res.JKT, ownJKT)
			}
		})
	}
}

// signProofWithChain signs claims with signer under a jwk header holding
// named's public members and an x5c certificate for certified.
func signProofWithChain(t *testing.T, signer, named, certified signKey, claims map[string]any) string {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader,
		&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "proof"}},
		&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "proof"}},
		certified.priv.Public(), certified.priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	encoded, err := josev4.JSONWebKey{Key: named.priv.Public()}.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	header := map[string]any{}
	if err := json.Unmarshal(encoded, &header); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	header["x5c"] = []string{base64.StdEncoding.EncodeToString(der)}
	s, err := josev4.NewSigner(
		josev4.SigningKey{Algorithm: signer.alg, Key: signer.priv},
		(&josev4.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", header),
	)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	raw, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	return raw
}
