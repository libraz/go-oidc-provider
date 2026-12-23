package httpx

import (
	"encoding/json"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/internal/jsontext"
)

// WellFormedParameter reports whether value holds only characters the request
// parameter name may carry: valid UTF-8 without a control character (U+0000 to
// U+001F and U+007F), which no such parameter needs and not every store keeps.
//
//   - claims and authorization_details are JSON. White space may separate their
//     tokens; no string in them may hold NUL.
//   - A parameter read as a JWT may hold line breaks, as in pasted file
//     content: the decoder drops them, and refuses any other control character.
//     A token that may as well be opaque is held to the same here.
//   - token passes: an unknown one has a regular answer (RFC 7662 §2.2,
//     RFC 7009 §2.2), and a resource server sends on what it was given.
//   - client_secret is only compared with a hash, and binding_message has its
//     own rule and error code, so both pass.
func WellFormedParameter(name, value string) bool {
	switch name {
	case "client_secret", "binding_message",
		"request", "client_assertion", "assertion", "id_token_hint", "token":
		return true
	case "subject_token", "actor_token":
		return utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool {
			return isASCIIControl(r) && !isLineBreak(r)
		})
	case "claims", "authorization_details":
		return jsontext.IsUnicode([]byte(value)) && !jsonHoldsControl(value)
	default:
		return utf8.ValidString(value) && !strings.ContainsFunc(value, isASCIIControl)
	}
}

// FirstMalformedParameter returns the first of names with a value that is not
// a [WellFormedParameter]. The second return is false when there is one.
func FirstMalformedParameter(values url.Values, names []string) (string, bool) {
	for _, name := range names {
		for _, value := range values[name] {
			if !WellFormedParameter(name, value) {
				return name, false
			}
		}
	}
	return "", true
}

func isASCIIControl(r rune) bool { return r < 0x20 || r == 0x7f }

func isLineBreak(r rune) bool { return r == '\r' || r == '\n' }

// jsonHoldsControl reports whether raw holds a control character that is no
// white space of JSON, or a string or member name that decodes to one with
// NUL. Other JSON that does not parse is left to the parameter's parser.
func jsonHoldsControl(raw string) bool {
	if strings.ContainsFunc(raw, func(r rune) bool { return r < 0x20 && r != '\t' && !isLineBreak(r) }) {
		return true
	}
	if !strings.Contains(raw, `\u0000`) {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if s, ok := tok.(string); ok && strings.Contains(s, "\x00") {
			return true
		}
	}
}
