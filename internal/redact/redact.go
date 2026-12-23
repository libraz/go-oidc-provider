package redact

import (
	"context"
	"log/slog"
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

// redactRecord rebuilds r with each attribute passed through
// redactAttr. The clone preserves time / level / message / pc and
// only touches the attribute slice, matching the slog convention
// for transformations.
func redactRecord(r slog.Record) slog.Record {
	clone := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clone.AddAttrs(redactAttr(a))
		return true
	})
	return clone
}

// redactAttr applies the redactor to a single attribute and recurses
// into group values whose own key is not sensitive. A [slog.LogValuer] is
// resolved first, as the standard handlers do, so what it expands to is
// redacted too. The recursion is bounded by the caller-supplied
// nesting; slog itself bounds the depth, so a malicious input cannot
// induce unbounded recursion here.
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
	return ReplaceAttr(nil, a)
}

// Mask rewrites recognised `key=value` pairs in s with the sentinel.
// It is intended for free-form strings (typically URLs or HTTP
// header values) that embed query parameters before they reach a
// log call. The function is conservative: it only touches pairs
// whose key matches the [sensitiveKeys] catalogue, leaves the
// surrounding text intact, and never decodes percent-escapes (so a
// URL with `%26` inside a value is treated as a single value).
//
// It also masks the password of a `user:password@host` in a URL or a
// database DSN, which drivers repeat in their connection errors. A secret
// that stands alone, with no name before it, is not recognised.
//
// The implementation is a hand-written parser rather than
// net/url.ParseQuery so the exact byte layout of the input is
// preserved: callers logging "code=abc&state=xyz" see
// "code=[REDACTED]&state=[REDACTED]" rather than a re-encoded form.
func Mask(s string) string {
	if s == "" {
		return s
	}
	s = maskUserinfo(s)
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

// maskUserinfo masks the password in each word of s that holds a
// `scheme://user:password@host` or a `user:password@net(address)`. A password
// may hold any character but white space, so it ends at the last at sign.
func maskUserinfo(s string) string {
	if !strings.Contains(s, "@") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		end := strings.IndexAny(s, " \t\r\n")
		if end < 0 {
			end = len(s)
		} else {
			end++
		}
		b.WriteString(maskWordUserinfo(s[:end]))
		s = s[end:]
	}
	return b.String()
}

func maskWordUserinfo(word string) string {
	at := strings.LastIndexByte(word, '@')
	if at < 0 {
		return word
	}
	start := 0
	if scheme := strings.Index(word, "://"); scheme >= 0 {
		start = scheme + len("://")
	} else if !strings.Contains(word[at:], "(") {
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
