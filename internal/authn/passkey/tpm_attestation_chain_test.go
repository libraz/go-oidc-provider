package passkey_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/passkey"
)

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// aikLeaf mints a certificate shaped like a TPM AIK certificate: an empty
// subject and a critical SAN holding only a directoryName, plus extra.
func (ca *testCA) aikLeaf(t *testing.T, now time.Time, extra ...pkix.Extension) []byte {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: "TPM Vendor"}.ToRDNSequence())
	if err != nil {
		t.Fatalf("marshal directoryName: %v", err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{
		Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: name,
	}})
	if err != nil {
		t.Fatalf("marshal SAN: %v", err)
	}
	key := newTestKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          newSerial(t),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtraExtensions: append([]pkix.Extension{
			{Id: oidSubjectAltName, Critical: true, Value: san},
		}, extra...),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create AIK leaf: %v", err)
	}
	return der
}

// TestAttestationChain_TPMCriticalDirectoryNameSAN pins that the SAN a TPM
// AIK certificate must carry does not fail the chain check, and that the
// tolerance covers that one extension of that one format.
func TestAttestationChain_TPMCriticalDirectoryNameSAN(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	vendor := newTestRoot(t, "Vendor Attestation Root", now)
	leaf := vendor.aikLeaf(t, now)

	parsed, err := x509.ParseCertificate(leaf)
	if err != nil {
		t.Fatalf("parse AIK leaf: %v", err)
	}
	if !slices.ContainsFunc(parsed.UnhandledCriticalExtensions, oidSubjectAltName.Equal) {
		t.Fatalf("fixture SAN is handled by crypto/x509: %v", parsed.UnhandledCriticalExtensions)
	}

	verify := func(t *testing.T, format string, der []byte) error {
		t.Helper()
		v := newAllowlistVerifier(t, now, vendor.cert)
		return v.VerifyAttestationChainForTest(format, map[string]any{"x5c": []any{der}}, allowedAAGUIDBytes)
	}

	t.Run("tpm is accepted", func(t *testing.T) {
		t.Parallel()
		if err := verify(t, "tpm", leaf); err != nil {
			t.Fatalf("chain check: %v", err)
		}
	})
	t.Run("another format is refused", func(t *testing.T) {
		t.Parallel()
		if err := verify(t, "packed", leaf); !errors.Is(err, passkey.ErrAttestationInvalid) {
			t.Fatalf("err=%v, want ErrAttestationInvalid", err)
		}
	})
	t.Run("another unknown critical extension is refused", func(t *testing.T) {
		t.Parallel()
		unknown := vendor.aikLeaf(t, now, pkix.Extension{
			Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: asn1.NullBytes,
		})
		if err := verify(t, "tpm", unknown); !errors.Is(err, passkey.ErrAttestationInvalid) {
			t.Fatalf("err=%v, want ErrAttestationInvalid", err)
		}
	})
	t.Run("an untrusted root is refused", func(t *testing.T) {
		t.Parallel()
		attacker := newTestRoot(t, "Attacker Root", now)
		if err := verify(t, "tpm", attacker.aikLeaf(t, now)); !errors.Is(err, passkey.ErrAttestationInvalid) {
			t.Fatalf("err=%v, want ErrAttestationInvalid", err)
		}
	})
}
