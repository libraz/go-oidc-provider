package mtls

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// dnValues holds a distinguished name as attribute OID → values, each
// list root-first.
//
// Two names are equal when every attribute type carries the same values
// in the same order. The order between different types, and whether
// values share one multi-valued RDN, is not significant: pkix.Name.String
// regroups both, and operators register what it prints. Everything that
// tells two subjects apart is kept, which a pkix.Name does not do: it
// drops DC and UID when re-encoded and keeps only the last CN.
type dnValues map[string][]string

func (a dnValues) equal(b dnValues) bool {
	if len(a) != len(b) {
		return false
	}
	for oid, values := range a {
		if !slices.Equal(values, b[oid]) {
			return false
		}
	}
	return true
}

// subjectDNMatches reports whether expected, an RFC 4514 string, names
// the certificate's subject. A string or a subject that does not parse
// in full matches nothing.
func subjectDNMatches(cert *x509.Certificate, expected string) bool {
	want, ok := parseDNString(expected)
	if !ok {
		return false
	}
	got, ok := certificateDN(cert)
	return ok && got.equal(want)
}

// certificateDN reads the subject the issuer signed. An attribute whose
// value is not a string cannot be compared, so it refuses the name.
func certificateDN(cert *x509.Certificate) (dnValues, bool) {
	var seq pkix.RDNSequence
	rest, err := asn1.Unmarshal(cert.RawSubject, &seq)
	if err != nil || len(rest) != 0 {
		return nil, false
	}
	out := dnValues{}
	for _, set := range seq {
		for _, a := range set {
			value, ok := a.Value.(string)
			if !ok {
				return nil, false
			}
			oid := a.Type.String()
			out[oid] = append(out[oid], value)
		}
	}
	return out, true
}

// knownDNAttributes maps the attribute names [parseDNString] accepts to
// their OIDs. Any other attribute is spelled as a dotted-decimal OID.
//
//nolint:gochecknoglobals // closed catalogue; immutable.
var knownDNAttributes = map[string]string{
	"CN":           "2.5.4.3",
	"SERIALNUMBER": "2.5.4.5",
	"C":            "2.5.4.6",
	"L":            "2.5.4.7",
	"ST":           "2.5.4.8",
	"STREET":       "2.5.4.9",
	"O":            "2.5.4.10",
	"OU":           "2.5.4.11",
	"POSTALCODE":   "2.5.4.17",
	"DC":           "0.9.2342.19200300.100.1.25",
	"UID":          "0.9.2342.19200300.100.1.1",
}

// parseDNString parses an RFC 4514 string. The string lists RDNs
// most-specific first, so they are read in reverse to give the
// certificate's root-first order.
func parseDNString(dn string) (dnValues, bool) {
	if strings.TrimSpace(dn) == "" {
		return nil, false
	}
	out := dnValues{}
	rdns := splitUnescaped(dn, ',')
	for _, rdn := range slices.Backward(rdns) {
		for _, raw := range splitUnescaped(rdn, '+') {
			oid, value, ok := parseDNAttribute(raw)
			if !ok {
				return nil, false
			}
			out[oid] = append(out[oid], value)
		}
	}
	return out, true
}

// parseDNAttribute parses one "type=value".
func parseDNAttribute(raw string) (oid, value string, ok bool) {
	key, rawValue, found := strings.Cut(raw, "=")
	if !found {
		return "", "", false
	}
	key = strings.TrimSpace(key)
	oid, known := knownDNAttributes[strings.ToUpper(key)]
	if !known {
		if !isDottedOID(key) {
			return "", "", false
		}
		oid = key
	}
	rawValue = trimUnescapedSpace(rawValue)
	if encoded, isHex := strings.CutPrefix(rawValue, "#"); isHex {
		value, ok = decodeHexValue(encoded)
	} else {
		value, ok = unescapeDNValue(rawValue)
	}
	return oid, value, ok
}

func isDottedOID(s string) bool {
	arcs := strings.Split(s, ".")
	if len(arcs) < 2 {
		return false
	}
	for _, arc := range arcs {
		if n, err := strconv.ParseUint(arc, 10, 31); err != nil || strconv.FormatUint(n, 10) != arc {
			return false
		}
	}
	return true
}

// decodeHexValue decodes the "#" form of RFC 4514 §2.4: the hex of the
// value's BER encoding.
func decodeHexValue(encoded string) (string, bool) {
	der, err := hex.DecodeString(encoded)
	if err != nil {
		return "", false
	}
	var value any
	rest, err := asn1.Unmarshal(der, &value)
	if err != nil || len(rest) != 0 {
		return "", false
	}
	s, ok := value.(string)
	return s, ok
}

// unescapeDNValue resolves the RFC 4514 §2.4 escapes: a backslash before
// a special character, or before two hex digits naming one byte.
func unescapeDNValue(s string) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch {
		case i < len(s) && strings.IndexByte(` "#+,;<=>\`, s[i]) >= 0:
			b.WriteByte(s[i])
		case i+1 < len(s):
			decoded, err := hex.DecodeString(s[i : i+2])
			if err != nil {
				return "", false
			}
			b.Write(decoded)
			i++
		default:
			return "", false
		}
	}
	out := b.String()
	return out, utf8.ValidString(out)
}

// splitUnescaped splits s on every sep that no backslash escapes,
// leaving the escapes in place.
func splitUnescaped(s string, sep byte) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case sep:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// trimUnescapedSpace trims the spaces around a value but keeps a
// trailing one that a backslash escapes.
func trimUnescapedSpace(s string) string {
	s = strings.TrimLeft(s, " ")
	trimmed := strings.TrimRight(s, " ")
	backslashes := len(trimmed) - len(strings.TrimRight(trimmed, `\`))
	if backslashes%2 == 1 && len(trimmed) < len(s) {
		return s[:len(trimmed)+1]
	}
	return trimmed
}
