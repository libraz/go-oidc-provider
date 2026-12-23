package authorize

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
)

// PARRequestURIPrefix is the URN scheme + namespace RFC 9126 §2.2
// reserves for pushed-authorization-request identifiers. The library
// admits exactly this shape directly on the authorization endpoint.
// Generic JAR-by-URI is supported through the preregistration and
// network-security-gated request-object pipeline; unregistered
// request_uri values still fail this structural parser gate.
//
// It is exported so the PAR endpoint mints identifiers from the same
// constant the authorization endpoint classifies them with; a second
// copy of the literal is what let the two drift apart. Always pair it
// with [HasPARRequestURIPrefix] for comparisons — a bare
// [strings.HasPrefix] applies a case rule RFC 8141 does not.
const PARRequestURIPrefix = "urn:ietf:params:oauth:request_uri:"

// ParseRequest extracts the canonical [Request] from r. For GET it reads
// the query string; for POST it parses the form body via [http.Request.ParseForm]
// and reads r.PostForm. Other methods produce no parameters and the parser
// will surface the request-level errors that follow.
//
// ParseRequest does NOT validate against any client. Its sole job is to
// turn the wire form into a normalised value, plus the structural checks
// that have no client dependency (duplicate single-valued parameters,
// repeated multi-valued parameters, malformed max_age).
func ParseRequest(r *http.Request) (*Request, error) {
	values, err := ExtractValues(r)
	if err != nil {
		return nil, err
	}
	return ParseValues(values)
}

// ParseValues parses the same [Request] shape from a pre-extracted
// [url.Values]. It is the kernel that [ParseRequest] delegates to and is
// exported so tests and adjacent packages (PAR, JAR) can reuse the parser
// without constructing a real *http.Request.
func ParseValues(v url.Values) (*Request, error) {
	singles, err := parseSingleValues(v)
	if err != nil {
		return nil, err
	}
	multis, err := parseMultiValues(v)
	if err != nil {
		return nil, err
	}
	maxAge, err := parseMaxAge(v)
	if err != nil {
		return nil, err
	}
	claims, err := parseClaims(singles["claims"])
	if err != nil {
		return nil, err
	}
	if err := checkRequestURI(singles["request_uri"]); err != nil {
		return nil, err
	}
	state, malformed := singles["state"], !claims.wellFormedNames()
	for _, names := range [][]string{singleParseFields, multiParseFields, {"max_age"}} {
		if _, ok := httpx.FirstMalformedParameter(v, names); !ok {
			malformed = true
		}
	}
	if !httpx.WellFormedParameter("state", state) {
		state = ""
	}
	return &Request{
		ClientID:                singles["client_id"],
		ResponseType:            singles["response_type"],
		RedirectURI:             singles["redirect_uri"],
		Scope:                   DedupePreserve(oidcscope.Parse(multis["scope"])),
		Resource:                singles["resource"],
		State:                   state,
		Nonce:                   singles["nonce"],
		CodeChallenge:           singles["code_challenge"],
		CodeChallengeMethod:     singles["code_challenge_method"],
		Prompt:                  oidcscope.Parse(multis["prompt"]),
		MaxAge:                  maxAge,
		LoginHint:               singles["login_hint"],
		IDTokenHint:             singles["id_token_hint"],
		UILocales:               strings.Fields(multis["ui_locales"]),
		ACRValues:               strings.Fields(multis["acr_values"]),
		ResponseMode:            singles["response_mode"],
		RequestObject:           singles["request"],
		RequestURI:              singles["request_uri"],
		DPoPJKT:                 singles["dpop_jkt"],
		Claims:                  claims,
		AuthorizationDetailsRaw: singles["authorization_details"],
		GrantManagementAction:   singles["grant_management_action"],
		GrantID:                 singles["grant_id"],
		InternalAddAccount:      singles["_oidc_add_account"] == "1",
		InternalChooserGroupID:  singles["_oidc_chooser_group"],
		Malformed:               malformed,
	}, nil
}

// checkRequestURI refuses a request_uri that is not a PAR identifier.
//
// RFC 9126 §2.2 reserves the urn:ietf:params:oauth:request_uri: namespace
// for those. Registered JAR-by-URI is resolved before this parser constructs
// a [Request], so a raw authorization-endpoint request_uri must be a PAR URN.
// The prefix check is case-insensitive (RFC 8141 §1.2 makes the URN scheme
// case-insensitive); the body, which the PAR store keys on, is not folded.
func checkRequestURI(raw string) error {
	switch {
	case raw == "":
		return nil
	case !httpx.WellFormedParameter("request_uri", raw):
		return ErrParameterMalformedEarly
	case !HasPARRequestURIPrefix(raw):
		return ErrInvalidRequestURI
	default:
		return nil
	}
}

// parseClaims leaves out a value whose text is malformed: [Request.Malformed]
// reports it, once the refusal can go to the client.
func parseClaims(raw string) (*ClaimsRequest, error) {
	if !httpx.WellFormedParameter("claims", raw) {
		return nil, nil //nolint:nilnil // documented "absent" sentinel
	}
	return ParseClaimsRequest(raw)
}

// singleParseFields is the closed list of single-valued parameters
// [parseSingleValues] reads. Centralising the list keeps the parser
// loop short enough to stay under the project complexity gate.
//
//nolint:gochecknoglobals // closed allow-list, intentional package state.
var singleParseFields = []string{
	"client_id",
	"response_type",
	"redirect_uri",
	"state",
	"nonce",
	"code_challenge",
	"code_challenge_method",
	"login_hint",
	"id_token_hint",
	"response_mode",
	"request",
	"request_uri",
	"dpop_jkt",
	"claims",
	"resource",
	"authorization_details",
	"grant_management_action",
	"grant_id",
	"_oidc_add_account",
	"_oidc_chooser_group",
}

// parseSingleValues extracts every single-valued parameter from v,
// surfacing [ErrDuplicateParameter] on the first conflict it finds.
func parseSingleValues(v url.Values) (map[string]string, error) {
	out := make(map[string]string, len(singleParseFields))
	for _, name := range singleParseFields {
		val, err := singleValue(v, name)
		if err != nil {
			if name == "resource" && errors.Is(err, ErrDuplicateParameter) {
				if _, ok := httpx.FirstMalformedParameter(v, []string{name}); !ok {
					return nil, ErrParameterMalformedEarly
				}
				return nil, ErrResourceDuplicated
			}
			return nil, err
		}
		out[name] = val
	}
	return out, nil
}

// multiParseFields lists the multi-valued parameters [parseMultiValues]
// reads. Each member is admitted at most once in the wire form
// (multi-valued semantics live inside the value, not the [url.Values]
// entry); the helpers below enforce that contract.
//
//nolint:gochecknoglobals // closed allow-list, intentional package state.
var multiParseFields = []string{"scope", "prompt", "ui_locales", "acr_values"}

// parseMultiValues extracts every multi-valued parameter from v.
// Each is read via [singleValue], so repetition is rejected rather than
// concatenated.
func parseMultiValues(v url.Values) (map[string]string, error) {
	out := make(map[string]string, len(multiParseFields))
	for _, name := range multiParseFields {
		val, err := singleValue(v, name)
		if err != nil {
			return nil, err
		}
		out[name] = val
	}
	return out, nil
}

// CheckDuplicates reports the first authorization parameter that appears
// more than once in v. A PAR or JAR request is resolved from the raw values
// before [ParseValues] sees them, so callers run this first (RFC 6749 §3.1).
func CheckDuplicates(v url.Values) error {
	if _, err := parseSingleValues(v); err != nil {
		return err
	}
	if _, err := parseMultiValues(v); err != nil {
		return err
	}
	_, err := singleValue(v, "max_age")
	return err
}

// ExtractValues returns the [url.Values] the parser should consume.
// GET requests use the decoded query string; POST requests use the parsed
// form. A list with a malformed pair is refused on both: serving the
// request without the pair would silently drop a code_challenge or nonce.
func ExtractValues(r *http.Request) (url.Values, error) {
	if r == nil {
		return nil, ErrClientIDRequired
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		return r.PostForm, nil
	}
	return url.ParseQuery(r.URL.RawQuery)
}

// singleValue returns the value of a parameter that may appear at most
// once, including multi-valued ones whose list lives inside the value.
// Multiple occurrences are rejected even when the bytes are identical:
// accepting a repeated field creates parser asymmetry with the token
// endpoint and makes request-object merge behaviour harder to reason
// about.
func singleValue(v url.Values, key string) (string, error) {
	values, ok := v[key]
	if !ok || len(values) == 0 {
		return "", nil
	}
	if len(values) > 1 {
		return "", ErrDuplicateParameter
	}
	return values[0], nil
}

// HasPARRequestURIPrefix reports whether raw begins with
// [PARRequestURIPrefix] under a case-insensitive comparison on the
// prefix bytes only. The body of the URN — what comes after the
// prefix — is not folded so the byte-equality lookup that
// [op/store.PushedAuthRequestStore] performs at consumption time
// keeps every concrete identifier distinct (a 128-bit base64url
// suffix is case-sensitive and collapsing it here would create
// collisions on the persistence side).
//
// The predicate is the single classification rule for "is this
// request_uri a PAR reference or a JAR reference?", and every site
// that asks the question MUST route through it. RFC 8141 §3 makes at
// least the "urn" scheme and the "ietf" namespace identifier
// case-insensitive, so a byte-exact comparison misclassifies a
// spec-legal "URN:ietf:params:oauth:request_uri:...". Folding the
// whole prefix rather than only the two components RFC 8141 names is
// deliberate: the job here is classification, not identity, and the
// conservative direction is to hand a near-miss URN to the PAR branch
// — where it is answered with invalid_request_uri because no record
// carries that key — instead of to the JAR branch, which would report
// a failure about a mechanism the client never invoked.
func HasPARRequestURIPrefix(raw string) bool {
	if len(raw) < len(PARRequestURIPrefix) {
		return false
	}
	for i := range len(PARRequestURIPrefix) {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != PARRequestURIPrefix[i] {
			return false
		}
	}
	return true
}
