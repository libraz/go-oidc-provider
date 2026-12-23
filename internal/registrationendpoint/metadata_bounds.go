package registrationendpoint

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/internal/oidcscope"
)

// The narrowest limit among the shipped store adapters. A longer value would
// fail in one store and pass in another.
const (
	// maxClientNameChars is the MySQL column client_name VARCHAR(255).
	maxClientNameChars = 255
	// maxTextBytes is a MySQL TEXT column, and the BLOB column jwks.
	maxTextBytes = 65535
	// maxRecordBytes keeps a client under the 400 KB of a DynamoDB item,
	// which holds jwks twice: 350 KiB = 358,400 bytes leaves 41,600 for
	// attribute names, hashes and the members the OP sets.
	maxRecordBytes = 350 * 1024
)

// textMember is one string member; listMember is one array member.
type (
	textMember struct{ name, value string }
	listMember struct {
		name   string
		values []string
	}
)

// textMembers lists the string members whose value the client chooses freely.
// The enumerated members are held to closed sets that fit their columns.
func (m *ClientMetadata) textMembers() []textMember {
	return []textMember{
		{"client_name", m.ClientName},
		{"client_uri", m.ClientURI},
		{"logo_uri", m.LogoURI},
		{"policy_uri", m.PolicyURI},
		{"tos_uri", m.TosURI},
		{"jwks_uri", m.JWKsURI},
		{"sector_identifier_uri", m.SectorIdentifierURI},
		{"initiate_login_uri", m.InitiateLoginURI},
		{"backchannel_logout_uri", m.BackchannelLogoutURI},
		{"tls_client_auth_subject_dn", m.TLSClientAuthSubjectDN},
		{"tls_client_auth_san_dns", m.TLSClientAuthSANDNS},
		{"tls_client_auth_san_uri", m.TLSClientAuthSANURI},
		{"tls_client_auth_san_ip", m.TLSClientAuthSANIP},
		{"tls_client_auth_san_email", m.TLSClientAuthSANEmail},
	}
}

// listMembers lists the array members, with scope as its values.
func (m *ClientMetadata) listMembers() []listMember {
	return []listMember{
		{"redirect_uris", m.RedirectURIs},
		{"post_logout_redirect_uris", m.PostLogoutRedirectURIs},
		{"request_uris", m.RequestURIs},
		{"contacts", m.Contacts},
		{"default_acr_values", m.DefaultACRValues},
		{"scope", oidcscope.Parse(m.Scope)},
	}
}

// storedBytes is the size of the free members in a DynamoDB item, which adds
// one byte for each list element.
func (m *ClientMetadata) storedBytes() int {
	n := 2 * len(m.JWKs)
	for _, t := range m.textMembers() {
		n += len(t.value)
	}
	for _, l := range m.listMembers() {
		for _, v := range l.values {
			n += len(v) + 1
		}
	}
	return n
}

// validateStorageBounds refuses metadata one of the shipped store adapters
// cannot hold. A member that keeps its stored value passes: the store in use
// already holds it.
func validateStorageBounds(m ClientMetadata, stored *ClientMetadata) error {
	if stored == nil {
		stored = &ClientMetadata{}
	}
	if err := validateTextBounds(m.textMembers(), stored.textMembers()); err != nil {
		return err
	}
	if err := validateListBounds(m.listMembers(), stored.listMembers()); err != nil {
		return err
	}
	if len(m.JWKs) > max(maxTextBytes, len(stored.JWKs)) {
		return errTooManyBytes("jwks")
	}
	if m.storedBytes() > max(maxRecordBytes, stored.storedBytes()) {
		return errInvalidClientMetadata("the client metadata must not be larger than " +
			strconv.Itoa(maxRecordBytes) + " bytes in total, counting jwks twice")
	}
	return nil
}

// validateTextBounds checks each string member that differs from its stored
// value. Both slices come from textMembers, so they line up by index.
func validateTextBounds(members, stored []textMember) error {
	for i, t := range members {
		if t.value == stored[i].value {
			continue
		}
		if !storableText(t.value) {
			return errUnstorableText(t.name)
		}
		if t.name == "client_name" && utf8.RuneCountInString(t.value) > maxClientNameChars {
			return errInvalidClientMetadata(t.name + " must not be longer than " + strconv.Itoa(maxClientNameChars) + " characters")
		}
		if len(t.value) > maxTextBytes {
			return errTooManyBytes(t.name)
		}
	}
	return nil
}

// validateListBounds checks each array element the stored member lacks.
func validateListBounds(members, stored []listMember) error {
	for i, l := range members {
		for _, v := range l.values {
			if !storableText(v) && !slices.Contains(stored[i].values, v) {
				return errUnstorableText(l.name)
			}
		}
	}
	return nil
}

// storableText reports whether a PostgreSQL text column takes s.
func storableText(s string) bool {
	return utf8.ValidString(s) && !strings.Contains(s, "\x00")
}

func errUnstorableText(name string) error {
	return errInvalidClientMetadata(name + " must be valid UTF-8 without a NUL character")
}

func errTooManyBytes(name string) error {
	return errInvalidClientMetadata(name + " must not be longer than " + strconv.Itoa(maxTextBytes) + " bytes")
}
