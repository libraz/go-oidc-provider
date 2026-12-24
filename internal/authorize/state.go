package authorize

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/httpx"
)

// RequestSnapshot is a JSON-serialisable view of a validated [Request]. It is
// the shape the HTTP layer persists in [op/store.Interaction.RawState] across
// the redirects between /authorize and /interaction/{uid}: the cookie carries
// the UID, the store carries the snapshot, and the snapshot is enough to
// recover a [Request] without re-parsing the original wire form.
//
// Only fields that materially affect the authorize-endpoint decision are
// captured. Fields that only matter pre-validation (e.g. duplicate-parameter
// detection) are not round-tripped because the snapshot is taken after a
// successful Validate.
type RequestSnapshot struct {
	// ClientID mirrors [Request.ClientID].
	ClientID string `json:"client_id"`

	// ResponseType mirrors [Request.ResponseType].
	ResponseType string `json:"response_type"`

	// RedirectURI mirrors [Request.RedirectURI].
	RedirectURI string `json:"redirect_uri"`

	// State mirrors [Request.State].
	State string `json:"state"`

	// Nonce mirrors [Request.Nonce].
	Nonce string `json:"nonce"`

	// CodeChallenge mirrors [Request.CodeChallenge].
	CodeChallenge string `json:"code_challenge"`

	// CodeChallengeMethod mirrors [Request.CodeChallengeMethod].
	CodeChallengeMethod string `json:"code_challenge_method"`

	// Scope mirrors [Request.Scope].
	Scope []string `json:"scope,omitempty"`

	// Resource mirrors [Request.Resource].
	Resource string `json:"resource,omitempty"`

	// Prompt mirrors [Request.Prompt].
	Prompt []string `json:"prompt,omitempty"`

	// ACRValues mirrors [Request.ACRValues].
	ACRValues []string `json:"acr_values,omitempty"`

	// UILocales mirrors [Request.UILocales].
	UILocales []string `json:"ui_locales,omitempty"`

	// MaxAge mirrors [Request.MaxAge]. The pointer survives the round-trip
	// so callers can still distinguish "absent" from a literal "0".
	MaxAge *int64 `json:"max_age,omitempty"`

	// LoginHint mirrors [Request.LoginHint].
	LoginHint string `json:"login_hint,omitempty"`

	// IDTokenHintSubject mirrors [Request.IDTokenHintSubject]. The raw
	// hint is not captured: it is a signed token, and the verified subject
	// is all the later steps compare.
	IDTokenHintSubject string `json:"id_token_hint_sub,omitempty"`

	// ResponseMode mirrors [Request.ResponseMode]. The field round-trips
	// across the interaction redirect so the post-interaction success /
	// error emitter can dispatch JARM as the original request asked.
	ResponseMode string `json:"response_mode,omitempty"`

	// DPoPJKT mirrors [Request.DPoPJKT]. The snapshot carries it across
	// the interaction redirect so the eventual authorization_code can
	// be bound to the same DPoP key the client committed to at the
	// authorization endpoint.
	DPoPJKT string `json:"dpop_jkt,omitempty"`

	// PARRequestURI mirrors [Request.PARRequestURI]. The snapshot
	// carries it across the interaction redirect so the eventual code
	// emission can mark the PAR record one-time-used (RFC 9126 §2.2).
	// Empty when the request did not arrive via /par.
	PARRequestURI string `json:"par_request_uri,omitempty"`

	// Claims mirrors [Request.Claims]. The snapshot persists the
	// parsed OIDC Core 1.0 §5.5 "claims" parameter so the token
	// endpoint and userinfo endpoint can project the requested
	// claims without re-parsing the wire form.
	Claims *ClaimsRequest `json:"claims,omitempty"`

	// AuthorizationDetails mirrors [Request.AuthorizationDetails]. The
	// snapshot persists the validated RFC 9396 authorization_details
	// across the interaction redirect so the grant emission path can
	// store them and the token endpoint can echo them.
	AuthorizationDetails []map[string]any `json:"authorization_details,omitempty"`

	// GrantManagementAction / GrantID mirror the Grant Management draft
	// request parameters across the interaction redirect so the grant
	// emission path can apply create / replace / merge to the right
	// target after authentication completes.
	GrantManagementAction string `json:"grant_management_action,omitempty"`
	GrantID               string `json:"grant_id,omitempty"`

	// CreatedUnix is the unix-seconds timestamp at which the snapshot was
	// taken. The HTTP layer uses it for diagnostic logging; the field is
	// not consumed by [RequestSnapshot.ToRequest].
	CreatedUnix int64 `json:"created_unix"`
}

// SnapshotFrom captures the validated [Request] into a serialisable shape.
// The supplied now is recorded verbatim into [RequestSnapshot.CreatedUnix]
// so the caller controls the wall-clock reading (no implicit time.Now()).
//
// SnapshotFrom does not validate req — the caller is expected to have run
// [Request.Validate] first. A nil req returns the zero snapshot, which the
// caller can detect by [RequestSnapshot.ClientID] being empty.
func SnapshotFrom(req *Request, now time.Time) RequestSnapshot {
	if req == nil {
		return RequestSnapshot{CreatedUnix: now.UTC().Unix()}
	}
	var maxAge *int64
	if req.MaxAge != nil {
		v := *req.MaxAge
		maxAge = &v
	}
	return RequestSnapshot{
		ClientID:              req.ClientID,
		ResponseType:          req.ResponseType,
		RedirectURI:           req.RedirectURI,
		State:                 req.State,
		Nonce:                 req.Nonce,
		CodeChallenge:         req.CodeChallenge,
		CodeChallengeMethod:   req.CodeChallengeMethod,
		Scope:                 slices.Clone(req.Scope),
		Resource:              req.Resource,
		Prompt:                slices.Clone(req.Prompt),
		ACRValues:             slices.Clone(req.ACRValues),
		UILocales:             slices.Clone(req.UILocales),
		MaxAge:                maxAge,
		LoginHint:             req.LoginHint,
		IDTokenHintSubject:    req.IDTokenHintSubject,
		ResponseMode:          req.ResponseMode,
		DPoPJKT:               req.DPoPJKT,
		PARRequestURI:         req.PARRequestURI,
		Claims:                CloneClaimsRequest(req.Claims),
		AuthorizationDetails:  CloneAuthorizationDetails(req.AuthorizationDetails),
		GrantManagementAction: req.GrantManagementAction,
		GrantID:               req.GrantID,
		CreatedUnix:           now.UTC().Unix(),
	}
}

// ToRequest reverses [SnapshotFrom]. The returned [*Request] is a fresh
// allocation suitable for handing to downstream code that consumes the
// validated request shape (token issuance, audit logging).
func (s RequestSnapshot) ToRequest() *Request {
	var maxAge *int64
	if s.MaxAge != nil {
		v := *s.MaxAge
		maxAge = &v
	}
	return &Request{
		ClientID:              s.ClientID,
		ResponseType:          s.ResponseType,
		RedirectURI:           s.RedirectURI,
		State:                 s.State,
		Nonce:                 s.Nonce,
		CodeChallenge:         s.CodeChallenge,
		CodeChallengeMethod:   s.CodeChallengeMethod,
		Scope:                 slices.Clone(s.Scope),
		Resource:              s.Resource,
		Prompt:                slices.Clone(s.Prompt),
		ACRValues:             slices.Clone(s.ACRValues),
		UILocales:             slices.Clone(s.UILocales),
		MaxAge:                maxAge,
		LoginHint:             s.LoginHint,
		IDTokenHintSubject:    s.IDTokenHintSubject,
		ResponseMode:          s.ResponseMode,
		DPoPJKT:               s.DPoPJKT,
		PARRequestURI:         s.PARRequestURI,
		Claims:                CloneClaimsRequest(s.Claims),
		AuthorizationDetails:  CloneAuthorizationDetails(s.AuthorizationDetails),
		GrantManagementAction: s.GrantManagementAction,
		GrantID:               s.GrantID,
	}
}

// Values is the inverse of [ParseValues] for the captured fields: it
// re-encodes the snapshot as authorization request parameters, omitting
// empty ones. The request object, request_uri, PAR reference and verified
// id_token_hint subject are not carried, so the result is a self-contained
// by-value request.
func (s RequestSnapshot) Values() (url.Values, error) {
	values := url.Values{}
	set := func(name, value string) {
		if value != "" {
			values.Set(name, value)
		}
	}
	set("client_id", s.ClientID)
	set("response_type", s.ResponseType)
	set("redirect_uri", s.RedirectURI)
	set("state", s.State)
	set("nonce", s.Nonce)
	set("code_challenge", s.CodeChallenge)
	set("code_challenge_method", s.CodeChallengeMethod)
	set("scope", strings.Join(s.Scope, " "))
	set("resource", s.Resource)
	set("prompt", strings.Join(s.Prompt, " "))
	set("acr_values", strings.Join(s.ACRValues, " "))
	set("ui_locales", strings.Join(s.UILocales, " "))
	if s.MaxAge != nil {
		values.Set("max_age", strconv.FormatInt(*s.MaxAge, 10))
	}
	set("login_hint", s.LoginHint)
	set("response_mode", s.ResponseMode)
	set("dpop_jkt", s.DPoPJKT)
	if s.Claims != nil {
		raw, err := json.Marshal(s.Claims)
		if err != nil {
			return nil, fmt.Errorf("authorize: marshal claims: %w", err)
		}
		values.Set("claims", string(raw))
	}
	if len(s.AuthorizationDetails) > 0 {
		raw, err := json.Marshal(s.AuthorizationDetails)
		if err != nil {
			return nil, fmt.Errorf("authorize: marshal authorization_details: %w", err)
		}
		values.Set("authorization_details", string(raw))
	}
	set("grant_management_action", s.GrantManagementAction)
	set("grant_id", s.GrantID)
	return values, nil
}

// CloneAuthorizationDetails copies the authorization_details slice and each
// element map so the copy and the original do not alias the same slice or
// maps; map values are shared, not copied. A nil or empty slice yields nil
// so the json:omitempty tag drops it.
func CloneAuthorizationDetails(in []map[string]any) []map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make([]map[string]any, len(in))
	for i, el := range in {
		if el == nil {
			continue
		}
		cp := make(map[string]any, len(el))
		for k, v := range el {
			cp[k] = v
		}
		out[i] = cp
	}
	return out
}

// RequestState is the on-disk shape persisted in [op/store.Interaction.RawState].
// It composes the library snapshot with the orchestrator's chain state so
// the two halves can be loaded together on every /interaction request.
//
// The Authn field is intentionally a raw JSON blob from this package's
// perspective: the orchestrator owns its own [authn.State] schema and
// the authorizeendpoint encodes / decodes it through that package.
// Keeping the encoding hidden behind a [json.RawMessage] avoids an
// import cycle (authorize → authn → op → authorizeendpoint → authorize)
// while still letting the HTTP layer round-trip the structured state.
type RequestState struct {
	// Library is the validated authorization request the OP needs to mint
	// the eventual code. The HTTP layer never mutates this field after the
	// initial snapshot — it is the trusted view of the original request.
	Library RequestSnapshot `json:"library"`

	// Authn is the orchestrator chain state encoded as JSON. The library
	// round-trips it verbatim across Save / Find calls; only the
	// authorizeendpoint package decodes it through internal/authn.
	Authn json.RawMessage `json:"authn,omitempty"`

	// Completion is the durable retry intent created after the
	// authentication chain reaches a terminal success and before any
	// Session, Grant, PAR, or Authorization Code mutation. Older
	// Interaction records omit the member and continue to decode.
	Completion *CompletionIntent `json:"completion,omitempty"`
}

// CompletionIntent is the persisted idempotency record for authorization
// completion. IDs are deterministically derived from the Interaction ID
// under an OP-local key, so concurrent terminal submissions converge on
// one durable code, prospective grant, and session.
type CompletionIntent struct {
	Version    int                     `json:"version"`
	CodeID     string                  `json:"code_id"`
	NewGrantID string                  `json:"new_grant_id"`
	Subject    string                  `json:"subject"`
	AuthTime   time.Time               `json:"auth_time"`
	ACR        string                  `json:"acr,omitempty"`
	AMR        []string                `json:"amr,omitempty"`
	GrantScope []string                `json:"grant_scope,omitempty"`
	Session    CompletionSessionIntent `json:"session"`

	// DeclinedScope is the set the consent ceremony presented and the
	// user did not approve. The grant amendment removes these names,
	// which is what makes a withdrawal stick: a grant that keeps a
	// declined scope re-grants it silently on the next request, since
	// the coverage predicate would report the scope as already
	// consented. Empty for chains that ran no consent screen.
	DeclinedScope []string `json:"declined_scope,omitempty"`

	// ConsentAnswered reports that the user answered a consent page, so the
	// grant rests on an approval given in this interaction.
	ConsentAnswered bool `json:"consent_answered,omitempty"`

	// ConsentFromGrant reports that no consent page ran because the stored
	// grant covered the request. The completion must still find such a grant.
	ConsentFromGrant bool `json:"consent_from_grant,omitempty"`

	// ApprovedClaims is the claims the completed ceremony approves by name.
	ApprovedClaims []string `json:"approved_claims,omitempty"`
}

// CompletionSessionIntent describes the idempotent Session operation that
// follows the durable Grant/PAR/Authorization Code transaction.
type CompletionSessionIntent struct {
	Mode              string    `json:"mode"`
	SessionID         string    `json:"session_id,omitempty"`
	PreviousSessionID string    `json:"previous_session_id,omitempty"`
	ChooserGroupID    string    `json:"chooser_group_id,omitempty"`
	Subject           string    `json:"subject,omitempty"`
	AuthTime          time.Time `json:"auth_time,omitempty"`
	ACR               string    `json:"acr,omitempty"`
	AMR               []string  `json:"amr,omitempty"`
	ExpiresAt         time.Time `json:"expires_at,omitempty"`
	CreatedAt         time.Time `json:"created_at,omitempty"`
	UpdatedAt         time.Time `json:"updated_at,omitempty"`
}

// EncodeStored returns v as JSON for a store. The text never reaches a page, so
// "<", ">" and "&" stay single bytes: escaped, they take six each, and a
// request within the size limit would outgrow the record of a store.
func EncodeStored(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// MarshalState serialises s for storage with [EncodeStored].
func MarshalState(s RequestState) ([]byte, error) {
	out, err := EncodeStored(s)
	if err != nil {
		return nil, fmt.Errorf("authorize: marshal state: %w", err)
	}
	return out, nil
}

// UnmarshalState parses a previously-marshalled [RequestState]. A malformed
// blob produces a wrapped JSON error so the caller can distinguish "library
// bug" from "store corruption".
func UnmarshalState(b []byte) (RequestState, error) {
	var out RequestState
	if err := decodePersisted(b, &out); err != nil {
		return RequestState{}, fmt.Errorf("authorize: unmarshal state: %w", err)
	}
	return out, nil
}

// UnmarshalSnapshot parses the [RequestSnapshot] a pushed request persisted.
func UnmarshalSnapshot(b []byte) (RequestSnapshot, error) {
	var out RequestSnapshot
	if err := decodePersisted(b, &out); err != nil {
		return RequestSnapshot{}, fmt.Errorf("authorize: unmarshal snapshot: %w", err)
	}
	return out, nil
}

// decodePersisted decodes one JSON document into out, keeping numbers as
// [json.Number] the way the request parser and the grant stores do. A
// float64 would round a large integer in authorization_details or claims
// and never compare equal to the same value on a stored grant.
func decodePersisted(b []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if !httpx.AtEOF(dec) {
		return errors.New("trailing data after the document")
	}
	return nil
}
