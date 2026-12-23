package redact

import (
	"context"
	"log/slog"
	"reflect"
	"regexp"
	"strings"

	internallog "github.com/libraz/go-oidc-provider/internal/log"
)

// Sentinel is the fixed string that replaces a redacted attribute
// value. The value is intentionally short so a redacted record is
// trivially greppable; the string is a constant so test fixtures can
// match on it without a moving target.
const Sentinel = "[REDACTED]"

// sensitiveKeys is the closed list of attribute keys (lowercased) the
// redactor matches verbatim. Matching is case-insensitive and
// structural — an attribute group called "code" matches even if the
// caller wrote it as "Code". The list covers the OIDC / OAuth
// credential-bearing fields the OP itself produces (access_token,
// refresh_token, id_token, client_secret, code, code_verifier,
// password) plus the request-binding fields whose disclosure breaks
// CSRF / replay defences (state, nonce).
//
// Keys MAY appear with surrounding HTTP-header punctuation (`Set-
// Cookie`, `Authorization`); the matcher canonicalises hyphens and
// underscores so a single entry covers both forms.
//
//nolint:gochecknoglobals // closed enumeration of credential-bearing OIDC / OAuth fields.
var sensitiveKeys = []string{
	"access_token",
	"refresh_token",
	"id_token",
	"client_secret",
	"code",
	"code_verifier",
	"password",
	"state",
	"nonce",
	"dpop",
	"dpop_proof",
	"authorization",
	"cookie",
	"set_cookie",
	"registration_access_token",
	"initial_access_token",
	"request",
	"request_uri",
	"assertion",
	"client_assertion",
	"device_code",
	"device_code_id",
	"auth_req_id",
	"user_code",
}

// sensitiveSubstrings is the closed list of needles that mark a key as
// sensitive when they appear *anywhere* inside the canonicalised name.
// The list catches naming variants the exact-match catalogue cannot
// enumerate (e.g. `password_hash`, `new_refresh_token`,
// `client_secret_jwt`, `bearer_token`). Substring matching trades a
// little precision for a regression-resistant default; legitimate
// false-positives are covered by [substringAllowlist].
//
//nolint:gochecknoglobals // closed enumeration; mirrors sensitiveKeys.
var sensitiveSubstrings = []string{
	"secret",
	"token",
	"password",
	"assertion",
	"bearer",
	"private_key",
	"pwd",
	"passcode",
}

// substringAllowlist is the canonical-form catalogue of keys that
// would otherwise trip [sensitiveSubstrings] but are known to carry
// only category metadata, never the secret itself. The list is
// intentionally small; embedders wanting broader exemption SHOULD
// route through their own [slog.HandlerOptions.ReplaceAttr].
//
//nolint:gochecknoglobals // closed enumeration paired with sensitiveSubstrings.
var substringAllowlist = []string{
	"keypair_kid",
	"token_type",
	"secret_type",
	"token_endpoint",
	"token_endpoint_auth_method",
	"token_endpoint_auth_signing_alg",
	"id_token_signed_response_alg",
	"id_token_encrypted_response_alg",
	"id_token_encrypted_response_enc",
	"userinfo_signed_response_alg",
	"request_object_signing_alg",
	"introspection_endpoint",
	"revocation_endpoint",
	// Configuration values carried by the startup.profile record.
	// They describe the issuance policy — a lifetime in seconds, a
	// wire-format or strategy name — and never a token. Redacting them would
	// leave an operator unable to read the OP's posture out of the
	// one record written for that purpose.
	"access_token_ttl_seconds",
	"refresh_token_ttl_seconds",
	"access_token_format",
	"access_token_revocation",
	// Cascade tallies carried by the device-code revocation record.
	// Their values are a count or a boolean describing how far the
	// revocation reached — never a credential. Public godoc names
	// them as the evidence an operator reads to tell a complete
	// cascade from a partial one, so redacting them would blind the
	// one record written for that purpose.
	"revoked_access_tokens",
	"revoked_opaque_access_tokens",
	"refresh_token_cascade_complete",
}

// Lookup sets built once from the catalogues above, so classifying an
// attribute is a map probe instead of a scan over each list.
//
//nolint:gochecknoglobals // immutable lookup tables derived from the closed catalogues.
var (
	sensitiveSet = toSet(sensitiveKeys)
	allowlistSet = toSet(substringAllowlist)
)

func toSet(list []string) map[string]struct{} {
	set := make(map[string]struct{}, len(list))
	for _, s := range list {
		set[s] = struct{}{}
	}
	return set
}

// IsSensitive reports whether key (after canonicalisation) names a
// sensitive attribute. Callers SHOULD use this helper rather than
// re-implementing the comparison so the catalogue stays single-source.
//
// The match is layered: an exact-match against [sensitiveKeys] wins
// first; otherwise a substring-match against [sensitiveSubstrings]
// is consulted, with [substringAllowlist] suppressing known
// false-positives.
func IsSensitive(key string) bool {
	canon := canonicalise(key)
	if canon == "" {
		return false
	}
	if _, ok := sensitiveSet[canon]; ok {
		return true
	}
	if _, ok := allowlistSet[canon]; ok {
		return false
	}
	for _, needle := range sensitiveSubstrings {
		if strings.Contains(canon, needle) {
			return true
		}
	}
	return false
}

// canonicalise lowercases s and rewrites hyphens to underscores so
// the matcher treats `Set-Cookie`, `set_cookie`, and `set-cookie`
// uniformly. A key already in canonical form is returned as is, without
// allocating.
func canonicalise(s string) string {
	if !needsCanonicalising(s) {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			out = append(out, c+('a'-'A'))
		case c == '-':
			out = append(out, '_')
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

// needsCanonicalising reports whether s holds an uppercase letter or a
// hyphen, the only bytes [canonicalise] rewrites.
func needsCanonicalising(s string) bool {
	for i := range len(s) {
		if c := s[i]; c == '-' || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// ReplaceAttr is the [slog.HandlerOptions.ReplaceAttr] hook that
// performs single-attribute redaction. [WrapHandler] applies it to
// every leaf attribute, and it has the shape a handler built from
// [slog.HandlerOptions] expects.
//
// Group attributes are not descended into here: [WrapHandler] recurses
// through groups and calls this hook per leaf, and the slog runtime
// does the same when the hook is installed through
// [slog.HandlerOptions.ReplaceAttr].
func ReplaceAttr(_ []string, a slog.Attr) slog.Attr {
	if !IsSensitive(a.Key) {
		return a
	}
	return slog.String(a.Key, Sentinel)
}

// WrapHandler returns a [slog.Handler] that runs every record
// through the redactor before delegating to next. The wrapper is
// idempotent: wrapping an already-wrapped handler is safe and the
// inner copy short-circuits the second pass.
//
// A nil next collapses to [internallog.DiscardHandler] so the redactor
// cannot be the cause of a downstream nil-deref. Embedders that pass
// a nil handler get a silent logger; that is preferable to a panic
// from a library that should never be the failure mode of an HTTP
// path.
func WrapHandler(next slog.Handler) slog.Handler {
	if next == nil {
		next = internallog.DiscardHandler{}
	}
	if _, ok := next.(*handler); ok {
		return next
	}
	return &handler{next: next}
}

// handler is the slog.Handler shim. The struct is intentionally
// minimal — the heavy lifting is in redactRecord — so adding a new
// sensitive key is a one-line edit to [sensitiveKeys].
type handler struct {
	next slog.Handler
}

// Enabled mirrors the wrapped handler so the redactor never enables
// records the underlying handler would have dropped.
func (h *handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

// Handle redacts the record's attributes and delegates to the
// underlying handler. The record is cloned so callers that retain a
// pointer to the original see the unredacted form (slog hands us a
// value, not a pointer, so this is automatic).
func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	return h.next.Handle(ctx, redactRecord(r))
}

// WithAttrs propagates attribute attachment, redacting on the way
// in so attached attributes never leak through the underlying
// handler unmasked.
func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = redactAttr(a)
	}
	return &handler{next: h.next.WithAttrs(out)}
}

// WithGroup propagates group nesting unchanged. Group names are not
// secrets; per-leaf redaction inside the group still runs through
// Handle.
func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{next: h.next.WithGroup(name)}
}

// redactRecord rebuilds r with its message through [Mask] and each
// attribute through redactAttr. The clone preserves time, level and pc.
func redactRecord(r slog.Record) slog.Record {
	clone := slog.NewRecord(r.Time, r.Level, Mask(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clone.AddAttrs(redactAttr(a))
		return true
	})
	return clone
}

// isNilPointer reports whether err holds a nil pointer, whose Error method may
// panic. slog prints such a value itself.
func isNilPointer(err error) bool {
	v := reflect.ValueOf(err)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// redactAttr applies the redactor to a single attribute and recurses
// into group values whose own key is not sensitive. A [slog.LogValuer] is
// resolved first, as the standard handlers do, so what it expands to is
// redacted too. The recursion is bounded by the caller-supplied
// nesting; slog itself bounds the depth, so a malicious input cannot
// induce unbounded recursion here.
//
// A string and an error go through [Mask], and the error becomes its text. A
// value of another type is passed on as it is.
func redactAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if a.Value.Kind() == slog.KindGroup && !IsSensitive(a.Key) {
		group := a.Value.Group()
		out := make([]slog.Attr, len(group))
		for i, child := range group {
			out[i] = redactAttr(child)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	}
	if a = ReplaceAttr(nil, a); a.Value.Kind() == slog.KindString {
		return slog.String(a.Key, Mask(a.Value.String()))
	}
	if err, ok := a.Value.Any().(error); ok && !isNilPointer(err) {
		return slog.String(a.Key, Mask(err.Error()))
	}
	return a
}

// Mask rewrites the secrets it recognises in free-form text, such as a
// driver's error or a URL, with the sentinel and leaves the rest as it is:
//
//   - `key=value` where [IsSensitive] matches key, `"key":"value"` likewise,
//     and `key: value` or `key = value` where key names a password or a
//     secret. A quoted value is masked whole.
//   - the password of `scheme://user:password@host` and of the DSN forms
//     `user:password@net(address)/db` and `user:password@/db`.
//
// A secret in any other form is not recognised, and an unquoted password that
// holds white space may stay in part or in whole.
func Mask(s string) string {
	if s == "" {
		return s
	}
	s = maskUserinfo(s)
	if strings.ContainsAny(s, ":=") {
		s = maskQuotedJSON(s)
		s = namedSecret.ReplaceAllString(s, "${1}"+Sentinel)
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		j := nextPairEnd(s, i)
		writePair(&b, s[i:j])
		if j == len(s) {
			break
		}
		b.WriteByte(s[j])
		i = j + 1
	}
	return b.String()
}

var (
	// namedSecret is a password or secret behind its name in prose or a
	// keyword DSN. The catalogue's other names are left out: "code: 42" or
	// "id_token: expired" is a diagnosis and not a credential.
	namedSecret = regexp.MustCompile(`(?i)(\b[\w-]*(?:password|passwd|passcode|pwd|secret)\s*[:=]\s*)` +
		`(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|[^\s&,;"']+)`)
	// jsonMember is a string member of a JSON object.
	jsonMember = regexp.MustCompile(`"([\w-]+)"(\s*:\s*)"(?:[^"\\]|\\.)*"`)
)

func maskQuotedJSON(s string) string {
	if !strings.Contains(s, `"`) {
		return s
	}
	return jsonMember.ReplaceAllStringFunc(s, func(member string) string {
		m := jsonMember.FindStringSubmatch(member)
		if !IsSensitive(m[1]) {
			return member
		}
		return `"` + m[1] + `"` + m[2] + `"` + Sentinel + `"`
	})
}

// maskUserinfo masks the password in each word of s that holds one before an
// at sign. A password may hold any character, so it ends at the last at sign
// of the word. White space ends a word unless the word is quoted.
func maskUserinfo(s string) string {
	if !strings.Contains(s, "@") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		end := wordEnd(s)
		b.WriteString(maskWordUserinfo(s[:end]))
		s = s[end:]
	}
	return b.String()
}

// wordEnd is the index after the first word of s: a quoted text, or one up to
// the next white space or the quote that opens a quoted text.
func wordEnd(s string) int {
	if s[0] == '"' {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return end + 2
		}
	}
	end := strings.IndexAny(s, " \t\r\n")
	if end < 0 {
		end = len(s) - 1
	}
	if quote := strings.IndexByte(s[1:end+1], '"'); quote >= 0 && strings.IndexByte(s[quote+2:], '"') >= 0 {
		return quote + 1
	}
	return end + 1
}

func maskWordUserinfo(word string) string {
	at := strings.LastIndexByte(word, '@')
	if at < 0 {
		return word
	}
	start := 0
	if scheme := strings.Index(word, "://"); scheme >= 0 {
		start = scheme + len("://")
	} else if !strings.HasPrefix(word[at+1:], "/") && !strings.Contains(word[at:], "(") {
		return word
	}
	if start > at {
		return word
	}
	colon := strings.IndexByte(word[start:at], ':')
	// A slash first means the authority ended before any password.
	if colon < 0 || strings.ContainsAny(word[start:start+colon], "/?#") {
		return word
	}
	return word[:start+colon+1] + Sentinel + word[at:]
}

// nextPairEnd returns the index of the next pair-terminator starting
// at or after i. Pairs are terminated by '&', '?', '#', ',', ';', or
// whitespace — the separators that appear in URL query strings, URL
// fragments, Cookie headers, and free-form log strings respectively.
//
// Both introducers matter: '?' splits the path from the query so a
// logged ".../cb?code=v" reaches the pair scanner as a pair, and '#'
// does the same for the fragment response mode, where the credential
// arrives as ".../cb#code=v&state=w". Without the fragment
// terminator the first parameter after '#' stays glued to the path
// and its key never canonicalises to a sensitive name, so the leading
// (and most sensitive) value of every fragment redirect survives
// masking.
func nextPairEnd(s string, i int) int {
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '&', '?', '#', ',', ';', ' ', '\t', '\r', '\n':
			return j
		}
	}
	return len(s)
}

// writePair extracts the key=value split from pair, replaces the
// value with the sentinel when the key is sensitive, and writes the
// result to b. Pairs without an `=` are written verbatim — they are
// not key=value pairs and the masker has no opinion on them.
func writePair(b *strings.Builder, pair string) {
	eq := strings.IndexByte(pair, '=')
	if eq <= 0 {
		b.WriteString(pair)
		return
	}
	key := strings.TrimSpace(pair[:eq])
	if !IsSensitive(key) {
		b.WriteString(pair)
		return
	}
	b.WriteString(pair[:eq+1])
	b.WriteString(Sentinel)
}
