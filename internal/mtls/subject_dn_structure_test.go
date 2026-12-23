package mtls_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/mtls"
)

//nolint:gochecknoglobals // immutable attribute OIDs.
var (
	oidCN    = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidO     = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidOU    = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidDC    = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	oidUID   = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}
	oidEmail = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
)

func rdn(pairs ...pkix.AttributeTypeAndValue) pkix.RelativeDistinguishedNameSET { return pairs }

func attr(oid asn1.ObjectIdentifier, value any) pkix.AttributeTypeAndValue {
	return pkix.AttributeTypeAndValue{Type: oid, Value: value}
}

func ia5(value string) asn1.RawValue {
	return asn1.RawValue{Tag: asn1.TagIA5String, Bytes: []byte(value)}
}

// leafWithSubject issues a certificate whose subject is exactly seq,
// root-first, so shapes pkix.Name cannot express reach the matcher.
func leafWithSubject(t *testing.T, seq pkix.RDNSequence) *x509.Certificate {
	t.Helper()
	raw, err := asn1.Marshal(seq)
	if err != nil {
		t.Fatalf("marshal subject: %v", err)
	}
	return generateLeafWith(t, func(c *x509.Certificate) { c.RawSubject = raw })
}

// TestVerifyTLSClientAuth_SubjectDN_EveryAttributeCounts pins that no
// attribute on either side is dropped before the comparison: a name that
// differs only in a DC, a UID or a repeated CN is another identity.
func TestVerifyTLSClientAuth_SubjectDN_EveryAttributeCounts(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		subject    pkix.RDNSequence
		registered string
	}{
		"registered DC missing from certificate": {
			pkix.RDNSequence{rdn(attr(oidCN, "svc"))}, "CN=svc,DC=corp,DC=example",
		},
		"registered UID missing from certificate": {
			pkix.RDNSequence{rdn(attr(oidO, "Example"))}, "UID=alice,O=Example",
		},
		"DC-only registration against an empty subject": {
			pkix.RDNSequence{}, "DC=corp,DC=example",
		},
		"certificate carries a second CN": {
			pkix.RDNSequence{rdn(attr(oidO, "Example Org")), rdn(attr(oidCN, "other")), rdn(attr(oidCN, "rp.example"))},
			"CN=rp.example,O=Example Org",
		},
		"DC labels in another order": {
			pkix.RDNSequence{rdn(attr(oidDC, ia5("corp"))), rdn(attr(oidDC, ia5("example")))}, "DC=corp,DC=example",
		},
		"plus sign inside a certificate value": {
			pkix.RDNSequence{rdn(attr(oidCN, "alice+UID=evil"))}, "CN=alice+UID=evil",
		},
		"certificate carries an unregistered email": {
			pkix.RDNSequence{rdn(attr(oidCN, "svc")), rdn(attr(oidEmail, ia5("ops@example.org")))}, "CN=svc",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := mtls.VerifyTLSClientAuth(leafWithSubject(t, tc.subject), mtls.ClientMatcher{SubjectDN: tc.registered})
			if !errors.Is(err, mtls.ErrSubjectMismatch) {
				t.Errorf("err=%v, want ErrSubjectMismatch", err)
			}
		})
	}
}

// TestVerifyTLSClientAuth_SubjectDN_EquivalentSpellings pins that the
// RFC 4514 string of a certificate's own subject authenticates it, both
// as the RFC spells it and as pkix.Name.String prints it.
func TestVerifyTLSClientAuth_SubjectDN_EquivalentSpellings(t *testing.T) {
	t.Parallel()
	dcSubject := pkix.RDNSequence{
		rdn(attr(oidDC, ia5("example"))), rdn(attr(oidDC, ia5("corp"))), rdn(attr(oidUID, "u1")), rdn(attr(oidCN, "svc")),
	}
	ouSubject := pkix.RDNSequence{
		rdn(attr(oidO, "Example")), rdn(attr(oidOU, "a")), rdn(attr(oidOU, "b")), rdn(attr(oidCN, "svc")),
	}
	cases := map[string]struct {
		subject    pkix.RDNSequence
		registered []string
	}{
		"DC and UID":      {dcSubject, []string{"CN=svc,UID=u1,DC=corp,DC=example"}},
		"repeated OU":     {ouSubject, []string{"CN=svc,OU=b,OU=a,O=Example"}},
		"multi-valued":    {pkix.RDNSequence{rdn(attr(oidCN, "alice"), attr(oidUID, "u1"))}, []string{"CN=alice+UID=u1", "UID=u1+CN=alice"}},
		"escaped comma":   {pkix.RDNSequence{rdn(attr(oidO, "Example, Inc.")), rdn(attr(oidCN, "svc"))}, []string{`CN=svc,O=Example\, Inc.`, `CN=svc, O=Example\2C Inc.`}},
		"escaped padding": {pkix.RDNSequence{rdn(attr(oidCN, " svc "))}, []string{`CN=\ svc\ `}},
		"UTF-8 encoding":  {pkix.RDNSequence{rdn(attr(oidCN, asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte("svc")}))}, []string{"CN=svc"}},
		"email as OID": {
			pkix.RDNSequence{rdn(attr(oidEmail, ia5("a@b"))), rdn(attr(oidCN, "svc"))},
			[]string{"CN=svc,1.2.840.113549.1.9.1=#1603614062"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cert := leafWithSubject(t, tc.subject)
			for _, dn := range append(tc.registered, cert.Subject.String()) {
				if err := mtls.VerifyTLSClientAuth(cert, mtls.ClientMatcher{SubjectDN: dn}); err != nil {
					t.Errorf("SubjectDN %q: %v", dn, err)
				}
			}
		})
	}
}
