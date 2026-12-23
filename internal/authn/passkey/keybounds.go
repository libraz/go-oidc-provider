package passkey

import (
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"math/big"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

// registrationMaxBytes caps the registration response. An attestation
// carries a certificate chain, so it is larger than an assertion.
const registrationMaxBytes = 32 * 1024

// maxCredentialIDBytes is the longest credential ID a registration may mint:
// the VARBINARY(512) the sql store adapter keys its MySQL table by.
const maxCredentialIDBytes = 512

// maxLookupIDBytes is the WebAuthn limit on a credential ID. A longer one is
// registered nowhere, and its DynamoDB key would exceed the size limit.
const maxLookupIDBytes = 1023

// RSA modulus bounds. Verification time grows with the modulus, and the
// key comes from the client. The upper bound is the one JWKS keys meet.
const (
	minRSAModulusBits = 2048
	maxRSAModulusBits = 4096
)

// checkCredentialKey refuses a COSE credential key whose parameters are
// out of bounds, before anything is verified with it. The algorithm must
// be one a registration offers, which fixes the curve of an EC2 or OKP
// key; the parser checks the coordinates against that curve.
func checkCredentialKey(cose []byte) error {
	parsed, err := webauthncose.ParsePublicKey(cose)
	if err != nil {
		return fmt.Errorf("credential key: %w", err)
	}
	var alg int64
	switch k := parsed.(type) {
	case webauthncose.RSAPublicKeyData:
		if err := checkRSAModulus(new(big.Int).SetBytes(k.Modulus)); err != nil {
			return fmt.Errorf("credential key: %w", err)
		}
		alg = k.Algorithm
	case webauthncose.EC2PublicKeyData:
		alg = k.Algorithm
	case webauthncose.OKPPublicKeyData:
		alg = k.Algorithm
	default:
		return fmt.Errorf("credential key: unsupported key type %T", parsed)
	}
	if !slices.ContainsFunc(webauthn.CredentialParametersDefault(), func(p protocol.CredentialParameter) bool {
		return int64(p.Algorithm) == alg
	}) {
		return fmt.Errorf("credential key: algorithm %d is not offered", alg)
	}
	return nil
}

func checkRSAModulus(n *big.Int) error {
	if bits := n.BitLen(); bits < minRSAModulusBits || bits > maxRSAModulusBits {
		return fmt.Errorf("RSA modulus is %d bits, want %d to %d", bits, minRSAModulusBits, maxRSAModulusBits)
	}
	return nil
}

// checkAttestationKeys refuses an attestation holding a certificate with
// an out-of-bounds RSA key; the attestation signature is verified with the
// leaf's. A certificate that does not parse is left to the format verifier.
func checkAttestationKeys(att protocol.AttestationObject) error {
	statements := make([]map[string]any, 0, 1+len(att.SubStatements))
	statements = append(statements, att.AttStatement)
	for _, sub := range att.SubStatements {
		statements = append(statements, sub.AttStatement)
	}
	for _, stmt := range statements {
		chain, _ := stmt["x5c"].([]any)
		for i, entry := range chain {
			der, _ := entry.([]byte)
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				continue
			}
			if key, ok := cert.PublicKey.(*rsa.PublicKey); ok {
				if err := checkRSAModulus(key.N); err != nil {
					return fmt.Errorf("x5c[%d]: %w", i, err)
				}
			}
		}
	}
	return nil
}
