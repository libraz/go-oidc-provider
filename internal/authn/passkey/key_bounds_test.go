package passkey_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/libraz/go-oidc-provider/internal/authn/passkey"
	"github.com/libraz/go-oidc-provider/op/store"
)

const coseRS256 = -257

func rsaCOSEKey(t *testing.T, n *big.Int) []byte {
	t.Helper()
	return mustCBOR(t, map[int]any{1: 3, 3: coseRS256, -1: n.Bytes(), -2: []byte{1, 0, 1}})
}

func mustCBOR(t *testing.T, v any) []byte {
	t.Helper()
	out, err := cbor.Marshal(v)
	if err != nil {
		t.Fatalf("encode CBOR: %v", err)
	}
	return out
}

// modulus returns an odd number of exactly bits bits. Nothing is signed
// with it, so it need not be a product of primes.
func modulus(bits int) *big.Int {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	return n.Add(n, big.NewInt(1))
}

func authenticatorData(rpID string, flags byte, count uint32) []byte {
	h := sha256.Sum256([]byte(rpID))
	return binary.BigEndian.AppendUint32(append(h[:], flags), count)
}

func clientData(t *testing.T, typ, origin string, challenge []byte) []byte {
	t.Helper()
	out, err := json.Marshal(map[string]any{
		"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin,
	})
	if err != nil {
		t.Fatalf("encode client data: %v", err)
	}
	return out
}

func publicKeyCredential(t *testing.T, id []byte, response map[string][]byte) []byte {
	t.Helper()
	encoded := map[string]string{}
	for k, v := range response {
		encoded[k] = base64.RawURLEncoding.EncodeToString(v)
	}
	b64ID := base64.RawURLEncoding.EncodeToString(id)
	out, err := json.Marshal(map[string]any{
		"id": b64ID, "rawId": b64ID, "type": "public-key",
		"response": encoded, "clientExtensionResults": map[string]any{},
	})
	if err != nil {
		t.Fatalf("encode credential: %v", err)
	}
	return out
}

// createWithKey is a registration response with "none" attestation for a
// credential whose COSE key is coseKey.
func createWithKey(t *testing.T, challenge, coseKey []byte) []byte {
	t.Helper()
	return createWithID(t, challenge, coseKey, []byte("credential-with-given-key"))
}

// createWithID is [createWithKey] for the credential ID id.
func createWithID(t *testing.T, challenge, coseKey, id []byte) []byte {
	t.Helper()
	authData := append(authenticatorData(roundTripRPID, 0x45, 0), make([]byte, 16)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(id))) //nolint:gosec // short constant.
	authData = append(append(authData, id...), coseKey...)
	return publicKeyCredential(t, id, map[string][]byte{
		"clientDataJSON":    clientData(t, "webauthn.create", roundTripOrigin, challenge),
		"attestationObject": mustCBOR(t, map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData}),
	})
}

// TestFinishRegistration_BoundsCredentialKey pins the key parameters a
// registration accepts.
//
// Tracks: CVE-2026-137560 — a client-supplied RSA key of unbounded modulus
// size turned each later signature verification into a CPU sink.
func TestFinishRegistration_BoundsCredentialKey(t *testing.T) {
	t.Parallel()

	generator := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		return b
	}
	secp256k1 := mustCBOR(t, map[int]any{
		1: 2, 3: -47, -1: 8,
		-2: generator("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
		-3: generator("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
	})
	ed25519Key := mustCBOR(t, map[int]any{1: 1, 3: -8, -1: 6, -2: bytes.Repeat([]byte{1}, 32)})
	for _, tc := range []struct {
		name string
		key  []byte
		ok   bool
	}{
		{name: "rsa 1024", key: rsaCOSEKey(t, modulus(1024))},
		{name: "rsa 2047", key: rsaCOSEKey(t, modulus(2047))},
		{name: "rsa 2048", key: rsaCOSEKey(t, modulus(2048)), ok: true},
		{name: "rsa 4096", key: rsaCOSEKey(t, modulus(4096)), ok: true},
		{name: "rsa 4097", key: rsaCOSEKey(t, modulus(4097))},
		{name: "rsa 65536", key: rsaCOSEKey(t, modulus(65536))},
		{name: "ed25519", key: ed25519Key, ok: true},
		{name: "secp256k1", key: secp256k1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := finishWith(t, newTestVerifier(t, time.Now()), func(challenge []byte) []byte {
				return createWithKey(t, challenge, tc.key)
			})
			if tc.ok && err != nil {
				t.Errorf("err = %v, want the key accepted", err)
			}
			if !tc.ok && !errors.Is(err, passkey.ErrAttestationInvalid) {
				t.Errorf("err = %v, want ErrAttestationInvalid", err)
			}
		})
	}
}

// TestFinishRegistration_BoundsCredentialID pins that a credential ID the
// shipped stores cannot hold is refused by the ceremony, not by the store.
func TestFinishRegistration_BoundsCredentialID(t *testing.T) {
	t.Parallel()

	for length, ok := range map[int]bool{16: true, 512: true, 513: false, 1023: false} {
		_, err := finishWith(t, newTestVerifier(t, time.Now()), func(challenge []byte) []byte {
			return createWithID(t, challenge, rsaCOSEKey(t, modulus(2048)), bytes.Repeat([]byte{7}, length))
		})
		if ok && err != nil {
			t.Errorf("%d bytes: err = %v, want the ID accepted", length, err)
		}
		if !ok && !errors.Is(err, passkey.ErrAttestationInvalid) {
			t.Errorf("%d bytes: err = %v, want ErrAttestationInvalid", length, err)
		}
	}
}

// TestFinishRegistration_BoundsResponseLength pins that an otherwise valid
// response over the limit is refused.
func TestFinishRegistration_BoundsResponseLength(t *testing.T) {
	t.Parallel()

	_, err := finishWith(t, newTestVerifier(t, time.Now()), func(challenge []byte) []byte {
		return append(createWithKey(t, challenge, rsaCOSEKey(t, modulus(2048))), bytes.Repeat([]byte(" "), 32*1024)...)
	})
	if !errors.Is(err, passkey.ErrInvalidResponse) {
		t.Errorf("err = %v, want ErrInvalidResponse", err)
	}
}

// TestFinishRegistration_BoundsAttestationKey pins that an oversized RSA
// key in the attestation certificate is refused by its size, before the
// attestation signature is verified with it.
func TestFinishRegistration_BoundsAttestationKey(t *testing.T) {
	t.Parallel()

	now := time.Now()
	ca := newTestRoot(t, "Root", now)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: newSerial(t),
		Subject:      pkix.Name{CommonName: "Leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}, ca.cert, &rsa.PublicKey{N: modulus(8192), E: 65537}, ca.key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	_, err = finishWith(t, newTestVerifier(t, now), func(challenge []byte) []byte {
		return packedCreate(t, challenge, make([]byte, 16), [][]byte{der}, newTestKey(t))
	})
	if !errors.Is(err, passkey.ErrAttestationInvalid) || !strings.Contains(err.Error(), "RSA modulus is 8192 bits") {
		t.Errorf("err = %v, want the modulus refused", err)
	}
}

// TestLogin_BoundsStoredKey pins that a credential enrolled with an
// out-of-bounds key cannot sign in, although its signature is valid.
func TestLogin_BoundsStoredKey(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, subject string
		bits          int
		ok            bool
	}{
		{name: "known subject, in bounds", subject: discSubject, bits: 2048, ok: true},
		{name: "known subject, out of bounds", subject: discSubject, bits: 1024},
		{name: "discoverable, in bounds", bits: 2048, ok: true},
		{name: "discoverable, out of bounds", bits: 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key, err := rsa.GenerateKey(rand.Reader, tc.bits)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			id := []byte("rsa-credential")
			f := newDiscFixture(t, true)
			f.seed(t, store.PasskeyRecord{
				CredentialID: id, Subject: discSubject, PublicKey: rsaCOSEKey(t, key.N),
				AAGUID: make([]byte, 16), AttestationType: "none",
			})
			prompt, scratch := f.begin(t, tc.subject)

			cd := clientData(t, "webauthn.get", discOrigin, prompt.Challenge)
			cdHash := sha256.Sum256(cd)
			authData := authenticatorData(discRPID, 0x05, 1)
			digest := sha256.Sum256(append(bytes.Clone(authData), cdHash[:]...))
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			step, err := f.submit(t, tc.subject, scratch, publicKeyCredential(t, id, map[string][]byte{
				"clientDataJSON": cd, "authenticatorData": authData, "signature": sig, "userHandle": []byte(discSubject),
			}))
			if !tc.ok {
				requireRetry(t, step, err)
				return
			}
			if err != nil || step.Result == nil {
				t.Errorf("Continue = %+v, %v; want a Result", step, err)
			}
		})
	}
}
