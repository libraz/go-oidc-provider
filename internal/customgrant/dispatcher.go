package customgrant

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/jsontext"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/resourceindicator"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Audit event names. Values come from the same registry as the public
// op/audit.CustomGrant* constants.
const (
	AuditEventRequested = string(auditevent.AuditCustomGrantRequested)
	AuditEventFailed    = string(auditevent.AuditCustomGrantFailed)
	// AuditEventRefreshDropped fires when a response asked the OP to
	// mint a refresh token but an issuance gate withheld it — the
	// Provider does not serve the refresh_token grant, the client is
	// not registered for it, or the response carries no material the OP
	// can persist as a chain root. The rest of the response is still
	// issued; the refresh token is omitted (RFC 6749 §6 gate) and the
	// event's extras name the gate under "reason".
	AuditEventRefreshDropped = string(auditevent.AuditCustomGrantRefreshDropped)
)

// Sentinel errors. Each value names a single dispatch failure mode
// the handler in tokenendpoint translates into the matching RFC 6749
// §5.2 wire code. Wrapping is intentional: a handler whose Handle
// method returns one of these (rather than a synthesised *op.Error)
// hits the same wire code as the dispatcher's own gate fired for the
// same reason.
var (
	// ErrUnknownGrant signals that no registered handler answered to
	// the request's grant_type. Maps to unsupported_grant_type.
	ErrUnknownGrant = errors.New("custom_grant: no handler registered for grant_type")

	// ErrUnknownParameter signals the request carried a parameter
	// the handler's [ParamPolicy.Allowed] list did not name. Maps
	// to invalid_request.
	ErrUnknownParameter = errors.New("custom_grant: parameter not allowed by handler policy")

	// ErrDuplicateParameter signals the request repeated a name
	// that was not in [ParamPolicy.DupesAllowed]. Maps to
	// invalid_request.
	ErrDuplicateParameter = errors.New("custom_grant: duplicate parameter not permitted by handler policy")

	// ErrDuplicateCapExceeded signals the request repeated a
	// dup-allowed name more than [DupCap] times. Maps to
	// invalid_request.
	ErrDuplicateCapExceeded = errors.New("custom_grant: duplicate parameter exceeds the per-name cap")

	// ErrClientGrantNotPermitted signals the authenticated client's
	// metadata does not list the request's grant_type in its
	// allowed-grants set. Maps to unauthorized_client.
	ErrClientGrantNotPermitted = errors.New("custom_grant: client is not authorized for this grant_type")

	// ErrEmptyAccessToken signals the handler returned neither an
	// AccessToken nor a BoundAccessToken. Maps to server_error; the
	// wire response carries no detail so a misbehaving handler cannot
	// probe for issuance internals.
	ErrEmptyAccessToken = errors.New("custom_grant: handler returned empty access_token")

	// ErrConflictingAccessTokenForms signals the handler set both
	// AccessToken and BoundAccessToken on the response. The two
	// fields are mutually exclusive: AccessToken delegates issuance
	// to the handler, BoundAccessToken delegates it to the OP.
	// Maps to server_error.
	ErrConflictingAccessTokenForms = errors.New("custom_grant: AccessToken and BoundAccessToken are mutually exclusive")

	// ErrEmptyBoundSubject signals the handler returned a
	// BoundAccessToken with no Subject, the response carried no
	// Subject either, AND the dispatch input carried no SubjectID.
	// The OP cannot synthesise a "sub" claim without a value from the
	// handler so the wire layer rejects the response. Maps to
	// server_error.
	ErrEmptyBoundSubject = errors.New("custom_grant: BoundAccessToken has no subject and none can be derived from the response or request")

	// ErrSubjectUnusable signals the handler returned a subject that
	// [identifier.Acceptable] refuses. Maps to server_error.
	ErrSubjectUnusable = errors.New("custom_grant: response subject begins or ends with white space, is longer than 255 characters, or has a NUL byte or invalid UTF-8")

	// ErrUnusableTTL signals the handler returned a lifetime that is
	// negative, or positive but under the one second expires_in can
	// carry. Maps to server_error: the client would discard the token
	// on arrival, which is a bug of the handler.
	ErrUnusableTTL = errors.New("custom_grant: handler returned a token lifetime below one second")

	// ErrSourceExpired signals that [BoundAccessToken.NotAfter] passed, or
	// came within a second, before the token was signed. Maps to
	// invalid_grant: the credential the request presented ran out.
	ErrSourceExpired = errors.New("custom_grant: the presented credential expired during the request")

	// ErrScopeNotAllowed signals the handler's response contained
	// a scope outside the authenticated client's registered set.
	// Maps to invalid_scope.
	ErrScopeNotAllowed = errors.New("custom_grant: response scope exceeds the client's allowed set")

	// ErrScopeUnusable signals the handler returned a scope entry that is
	// empty or holds a space, which would read as two scopes. Maps to
	// server_error.
	ErrScopeUnusable = errors.New("custom_grant: response scope holds an entry that is empty or has a space")

	// ErrExtraClaimsUnusable signals the handler returned claims that
	// [jsontext.FixEncoded] refuses. Maps to server_error.
	ErrExtraClaimsUnusable = errors.New("custom_grant: extra claims cannot be signed as given")

	// ErrCredentialUnusable signals the handler returned an AccessToken or
	// IDToken with a character outside %x20-7E (RFC 6749 appendix A.12).
	// Maps to server_error: the client would receive another string.
	ErrCredentialUnusable = errors.New("custom_grant: access token or id_token has a character outside printable ASCII")

	// ErrAudienceNotAllowed signals the handler's response named
	// an audience the client did not register as a resource. Maps
	// to invalid_target.
	ErrAudienceNotAllowed = errors.New("custom_grant: response audience exceeds the client's registered resources")

	// ErrPanic signals the handler's Handle method panicked. Maps
	// to server_error; the stacktrace is routed to the audit log
	// only and never leaks into the wire response.
	ErrPanic = errors.New("custom_grant: handler panicked")
)

// Dispatcher is the per-Provider routing table from grant_type to
// handler. The zero value rejects every grant; embedders construct
// a dispatcher via [New]. The type is safe for concurrent use after
// construction.
type Dispatcher struct {
	handlers []Handler
	// forms holds each handler's compiled [ParamPolicy], keyed by Name.
	forms        map[string]formPolicy
	maxAccessTTL time.Duration
	now          func() time.Time
	auditEmit    audit.Emitter
}

// Option configures a [Dispatcher] at construction. Options are
// applied in order; later options override earlier ones.
type Option func(*Dispatcher)

// WithMaxAccessTTL sets the global cap the dispatcher applies to
// the handler-supplied [Response.AccessTokenTTL]. A zero or
// negative value disables the cap; the handler-supplied TTL flows
// through verbatim.
func WithMaxAccessTTL(d time.Duration) Option {
	return func(disp *Dispatcher) { disp.maxAccessTTL = d }
}

// WithClock sets the wall-clock function the dispatcher consults
// for audit timestamps. The dispatcher does not use the clock for
// cryptographic operations (those happen inside the handler); the
// hook exists so test fixtures see deterministic record times.
func WithClock(now func() time.Time) Option {
	return func(disp *Dispatcher) { disp.now = now }
}

// WithAudit installs the audit sink. A nil emitter falls back to
// [audit.Discard] so the dispatcher can call Emit unconditionally
// without a nil-check.
func WithAudit(em audit.Emitter) Option {
	return func(disp *Dispatcher) { disp.auditEmit = em }
}

// New constructs a [Dispatcher] from the supplied handler set. The
// handlers are stored in a defensive copy so a later mutation of
// the caller's slice cannot reshape the dispatch table at runtime.
// The order is preserved so duplicate-name diagnostics blame the
// later registrant; the option layer rejects duplicates before they
// reach the dispatcher, but the order discipline is documented for
// completeness.
func New(handlers []Handler, opts ...Option) *Dispatcher {
	stored := make([]Handler, len(handlers))
	copy(stored, handlers)
	forms := make(map[string]formPolicy, len(stored))
	for _, h := range stored {
		if _, dup := forms[h.Name()]; !dup {
			forms[h.Name()] = compileFormPolicy(h.ParamPolicy())
		}
	}
	disp := &Dispatcher{
		handlers:  stored,
		forms:     forms,
		auditEmit: audit.Discard(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(disp)
		}
	}
	disp.auditEmit = audit.OrDiscard(disp.auditEmit)
	return disp
}

// HasHandler reports whether the dispatcher has a registration for
// the supplied grant_type. The discovery builder consults this so
// the OP advertises only the grants it can actually serve.
func (d *Dispatcher) HasHandler(grantType string) bool {
	if d == nil {
		return false
	}
	return d.lookup(grantType) != nil
}

// Names returns the registered grant_type names in registration
// order. The discovery builder concatenates the slice with the
// built-in grant types when computing grant_types_supported.
func (d *Dispatcher) Names() []string {
	if d == nil || len(d.handlers) == 0 {
		return nil
	}
	out := make([]string, 0, len(d.handlers))
	for _, h := range d.handlers {
		out = append(out, h.Name())
	}
	return out
}

// DispatchInput is the per-request input the token endpoint passes
// to [Dispatcher.Dispatch]. The struct is the dispatcher's view of
// the request after client authentication, DPoP / mTLS verification,
// and form parsing have run; the dispatcher itself does not touch
// http.Request.
type DispatchInput struct {
	// GrantType is the value of the grant_type form parameter.
	// The dispatcher returns [ErrUnknownGrant] when no registered
	// handler answers to it.
	GrantType string

	// Client is the authenticated client. Non-nil; the caller
	// rejects unauthenticated requests before invoking Dispatch.
	Client *store.Client

	// SubjectID is forwarded verbatim to [Request.SubjectID];
	// see the field docs there.
	SubjectID string

	// AuthTime is forwarded verbatim to [Request.AuthTime].
	AuthTime time.Time

	// Form is the raw url.Values shape the token endpoint parsed
	// out of the request body. The dispatcher applies the policy
	// filter and copies the surviving subset into [Request.Form].
	Form url.Values

	// DPoPJKT / DPoPJTI / MTLSCert are forwarded verbatim into
	// [Request]; see those field docs.
	DPoPJKT  string
	DPoPJTI  string
	MTLSCert any
}

// Dispatch routes the request to the matching handler. The function
// returns either a validated [Response] (the caller writes the wire
// response from this) or one of the package sentinels (the caller
// translates the sentinel into the matching RFC 6749 §5.2 wire code).
// A non-sentinel error returned by the handler is propagated verbatim
// so a handler that returns its own *op.Error retains the wire shape
// it chose.
//
// Dispatch owns the audit emissions for the whole dispatch, and it is
// the only place either event is raised:
//
//   - [AuditEventRequested] fires once at entry, for every attempt that
//     reached a registered handler — successes and rejections alike. It
//     is the attempt count, so "failure rate = failed / requested" is a
//     ratio an operator can calibrate an alert on; emitting it only on
//     success would make the denominator the success count and let the
//     ratio exceed 1.
//   - [AuditEventFailed] fires at most once per request, whichever gate
//     produced the rejection: from the single exit below for a gate the
//     dispatcher runs, or through [Dispatcher.ReportFailure] for one the
//     token endpoint runs on a response Dispatch already accepted. A
//     second emission from inside a gate would double-count that gate's
//     failure class in oidc_custom_grant_events_total and break
//     de-duplication keyed on (request_id, event).
func (d *Dispatcher) Dispatch(ctx context.Context, in DispatchInput) (Response, error) {
	if d == nil || len(d.handlers) == 0 {
		return Response{}, ErrUnknownGrant
	}
	handler := d.lookup(in.GrantType)
	if handler == nil {
		return Response{}, ErrUnknownGrant
	}
	d.emitRequested(ctx, in)
	resp, fail, err := d.attempt(ctx, handler, in)
	if err != nil {
		return Response{}, d.emitFailed(ctx, in, fail, err)
	}
	return resp, nil
}

// attempt runs the gates between entry and a validated response. Every
// rejection names itself through the returned [failure] instead of
// emitting, so the audit stream has exactly one record per dispatch
// outcome regardless of which gate fired.
func (d *Dispatcher) attempt(ctx context.Context, handler Handler, in DispatchInput) (Response, failure, error) {
	if !ClientPermitsGrant(in.Client, in.GrantType) {
		return Response{}, failure{reason: "client_grant_not_permitted"}, ErrClientGrantNotPermitted
	}
	form, err := filterForm(in.Form, d.forms[handler.Name()])
	if err != nil {
		return Response{}, failure{reason: "form_policy_violation"}, err
	}
	// The handler gets its own copy of the client: the gates below and
	// the token endpoint after them read in.Client, which a handler that
	// edits its view must not be able to widen. A stored scope with a space
	// is left out, so a handler that grants what the client holds still
	// grants the others.
	view := cloneClient(in.Client)
	if view != nil {
		view.Scopes = oidcscope.Grantable(view.Scopes)
	}
	req := Request{
		Client:         view,
		SubjectID:      in.SubjectID,
		AuthTime:       in.AuthTime,
		Form:           form,
		DPoPJKT:        in.DPoPJKT,
		DPoPJTI:        in.DPoPJTI,
		RequestedScope: oidcscope.Parse(in.Form.Get("scope")),
	}
	if cert, ok := in.MTLSCert.(*x509.Certificate); ok {
		req.MTLSCert = cert
	}
	resp, fail, err := d.invokeHandler(ctx, handler, req)
	if err != nil {
		return Response{}, fail, err
	}
	if err := d.validateResponse(in.Client, &resp); err != nil {
		return Response{}, failure{reason: "response_invalid"}, err
	}
	return resp, failure{}, nil
}

// cloneClient returns a copy of c that shares no slice, map or pointer
// with it.
func cloneClient(c *store.Client) *store.Client {
	if c == nil {
		return nil
	}
	out := *c
	out.RedirectURIs = slices.Clone(c.RedirectURIs)
	out.PostLogoutRedirectURIs = slices.Clone(c.PostLogoutRedirectURIs)
	out.GrantTypes = slices.Clone(c.GrantTypes)
	out.ResponseTypes = slices.Clone(c.ResponseTypes)
	out.Scopes = slices.Clone(c.Scopes)
	out.Resources = slices.Clone(c.Resources)
	out.Contacts = slices.Clone(c.Contacts)
	out.DefaultACRValues = slices.Clone(c.DefaultACRValues)
	out.RequestURIs = slices.Clone(c.RequestURIs)
	out.JWKs = slices.Clone(c.JWKs)
	if c.DefaultMaxAge != nil {
		v := *c.DefaultMaxAge
		out.DefaultMaxAge = &v
	}
	return &out
}

// failure describes a rejected dispatch for the single audit emission
// [Dispatch] makes. reason is a stable enum the dispatcher selects from
// so SOC tooling can pre-aggregate without parsing free-form text;
// extras carries whatever the individual gate has to add, and cause the
// error behind it when no answer names it.
type failure struct {
	reason string
	extras map[string]any
	cause  error
	fault  bool // the client is answered with a server error
}

// lookup returns the handler registered for grantType, or nil when
// no match exists.
//
//nolint:ireturn,nolintlint // dispatcher intentionally returns the public Handler interface.
func (d *Dispatcher) lookup(grantType string) Handler {
	for _, h := range d.handlers {
		if h.Name() == grantType {
			return h
		}
	}
	return nil
}

// invokeHandler runs the handler with panic recovery. A recovered panic
// is converted into [ErrPanic] and described through the returned
// [failure], which carries the stack trace onto the caller's single audit
// emission and the type and place of the panic, as its cause, to the
// operational log. The
// recover block emits nothing itself, because the non-nil error it returns
// already earns a record from [Dispatch] and a panic would otherwise be
// counted twice.
//
// The stack rides on the audit record so SOC tooling can correlate the
// crash without it ever reaching the wire response.
func (d *Dispatcher) invokeHandler(ctx context.Context, h Handler, req Request) (resp Response, fail failure, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			fail = failure{
				reason: "panic",
				extras: map[string]any{"stack": string(debug.Stack())},
				cause:  fmt.Errorf("%w: %w", ErrPanic, panicsafe.Recovered(rec)),
				fault:  true,
			}
			err = ErrPanic
		}
	}()
	resp, err = h.Handle(ctx, req)
	if err != nil {
		return resp, failure{
			reason: "handler_error",
			cause:  unansweredCause(ctx, err),
			fault:  AnswersServerError(err) && !endpointsupport.CallerLeft(ctx, err),
		}, err
	}
	return resp, failure{}, nil
}

// AnswersServerError reports whether err writes its own answer and that is a
// server error, or a refusal that hides one.
func AnswersServerError(err error) bool {
	var answer interface{ WriteOAuthError(w http.ResponseWriter) }
	if !errors.As(err, &answer) {
		return false
	}
	staged := httpx.NewBufferedWriter(http.StatusOK)
	answer.WriteOAuthError(staged)
	var faulty interface{ InternalFault() error }
	return staged.Status() >= http.StatusInternalServerError || errors.As(err, &faulty) && faulty.InternalFault() != nil
}

// unansweredCause returns err unless the answer to the client says all of it:
// a handler's coded refusal without a cause. The end of a request its caller
// gave up on is no failure either.
func unansweredCause(ctx context.Context, err error) error {
	if endpointsupport.CallerLeft(ctx, err) {
		return nil
	}
	var coded interface {
		error
		OAuthCode() string
		Unwrap() error
	}
	if errors.As(err, &coded) && coded.Unwrap() == nil && coded.Error() == err.Error() {
		return nil
	}
	return err
}

// fixExtraClaims refuses claims that would not be signed as resp gives them,
// and holds the others to the JSON that was judged.
func fixExtraClaims(resp *Response) error {
	claims, err := jsontext.FixEncoded(resp.ExtraClaims)
	if err == nil && resp.BoundAccessToken != nil {
		bound := *resp.BoundAccessToken
		bound.ExtraClaims, err = jsontext.FixEncoded(bound.ExtraClaims)
		resp.BoundAccessToken = &bound
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrExtraClaimsUnusable, err)
	}
	resp.ExtraClaims = claims
	return nil
}

// sendableCredential reports whether a client receives s as the handler
// issued it.
func sendableCredential(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7E })
}

// validateResponse enforces the post-handler invariants the OP
// guarantees regardless of handler bugs: exactly one of AccessToken /
// BoundAccessToken is supplied, the lifetime is issuable
// (truncated to the dispatcher's global cap on the way through),
// Scope is a subset of the client's allowed set, Audience (on both
// the response and the bound mint) is a subset of the client's
// registered resources. The function mutates *resp in place when a
// value is truncated or an audience canonicalised, so the caller writes
// the validated shape. A
// response that issues no access token of this OP
// ([Response.IssuesAccessToken] false) skips the Scope / Audience
// checks: those name another authorization server's namespace.
func (d *Dispatcher) validateResponse(client *store.Client, resp *Response) error {
	if err := d.validateAccessTokenShape(resp); err != nil {
		return err
	}
	if err := d.validateBoundAccessToken(client, resp); err != nil {
		return err
	}
	if !identifier.Acceptable(resp.Subject) || !identifier.Acceptable(resp.GrantSubject) ||
		(resp.BoundAccessToken != nil && !identifier.Acceptable(resp.BoundAccessToken.Subject)) {
		return ErrSubjectUnusable
	}
	if !sendableCredential(resp.AccessToken) || !sendableCredential(resp.IDToken) {
		return ErrCredentialUnusable
	}
	if err := fixExtraClaims(resp); err != nil {
		return err
	}
	if !resp.IssuesAccessToken() {
		return nil
	}
	if !oidcscope.Subset(resp.Scope, client.Scopes) {
		return ErrScopeNotAllowed
	}
	if slices.ContainsFunc(resp.Scope, func(s string) bool { return !oidcscope.OneScope(s) }) {
		return ErrScopeUnusable
	}
	if !resourceindicator.SubsetLabel(resp.Audience, client.Resources) {
		return ErrAudienceNotAllowed
	}
	resp.Audience = canonicalAudience(resp.Audience)
	return nil
}

// validateAccessTokenShape rejects responses that set both forms of
// access token or neither, then applies the global TTL cap to the
// handler-supplied AccessTokenTTL. The function is the gate that runs
// before [validateBoundAccessToken] inspects the bound mint.
func (d *Dispatcher) validateAccessTokenShape(resp *Response) error {
	if resp.AccessToken != "" && resp.BoundAccessToken != nil {
		return ErrConflictingAccessTokenForms
	}
	if resp.AccessToken == "" && resp.BoundAccessToken == nil {
		return ErrEmptyAccessToken
	}
	if unusableTTL(resp.AccessTokenTTL) {
		return ErrUnusableTTL
	}
	// The cap bounds access tokens; an issued token of another type
	// (an ID-JAG) carries its own exp, which expires_in must match.
	if d.maxAccessTTL > 0 && resp.IssuesAccessToken() && resp.AccessTokenTTL > d.maxAccessTTL {
		resp.AccessTokenTTL = d.maxAccessTTL
	}
	return nil
}

// unusableTTL reports whether a stated lifetime cannot be issued. Zero is
// usable: it means the handler stated none.
func unusableTTL(ttl time.Duration) bool {
	return ttl < 0 || timex.TruncatesToZeroSeconds(ttl)
}

// validateBoundAccessToken applies the TTL cap and audience subset
// gate to a non-nil BoundAccessToken. Nil short-circuits to a no-op
// so the caller can invoke it unconditionally.
func (d *Dispatcher) validateBoundAccessToken(client *store.Client, resp *Response) error {
	if resp.BoundAccessToken == nil {
		return nil
	}
	if unusableTTL(resp.BoundAccessToken.TTL) {
		return ErrUnusableTTL
	}
	if d.maxAccessTTL > 0 && resp.BoundAccessToken.TTL > d.maxAccessTTL {
		resp.BoundAccessToken.TTL = d.maxAccessTTL
	}
	if !resourceindicator.SubsetLabel(resp.BoundAccessToken.Audience, client.Resources) {
		return ErrAudienceNotAllowed
	}
	resp.BoundAccessToken.Audience = canonicalAudience(resp.BoundAccessToken.Audience)
	return nil
}

// canonicalAudience returns audience in the form the built-in grants issue,
// each label once. The handler's slice is left untouched.
func canonicalAudience(audience []string) []string {
	var out []string
	for _, label := range audience {
		if label = resourceindicator.NormalizeLabel(label); !slices.Contains(out, label) {
			out = append(out, label)
		}
	}
	return out
}

// formPolicy is a [ParamPolicy] indexed for per-request lookups.
type formPolicy struct {
	allowed map[string]bool
	dupes   map[string]bool
}

// compileFormPolicy indexes p once, at registration.
func compileFormPolicy(p ParamPolicy) formPolicy {
	fp := formPolicy{
		allowed: make(map[string]bool, len(p.Allowed)),
		dupes:   make(map[string]bool, len(p.DupesAllowed)),
	}
	for _, name := range p.Allowed {
		fp.allowed[name] = true
	}
	for _, name := range p.DupesAllowed {
		fp.dupes[name] = true
	}
	return fp
}

// filterForm applies the [ParamPolicy] to the inbound form. Unknown
// parameters trigger [ErrUnknownParameter]; duplicates trigger
// [ErrDuplicateParameter] unless the name is in [DupesAllowed],
// in which case the dispatcher caps the value count at [DupCap]
// before passing the slice through. Shared parameters every grant
// uses (grant_type, client_id, client_secret, client_assertion,
// client_assertion_type) are implicit and excluded from the
// "unknown parameter" check — they are consumed by the layers that
// run before Dispatch.
func filterForm(in url.Values, policy formPolicy) (map[string][]string, error) {
	allowed, dupes := policy.allowed, policy.dupes
	out := make(map[string][]string, len(allowed))
	for name, values := range in {
		if isImplicitFormParameter(name) {
			continue
		}
		if !allowed[name] {
			return nil, fmt.Errorf("%w: %q", ErrUnknownParameter, name)
		}
		if len(values) > 1 && !dupes[name] {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateParameter, name)
		}
		if len(values) > DupCap {
			return nil, fmt.Errorf("%w: %q (%d values)", ErrDuplicateCapExceeded, name, len(values))
		}
		out[name] = slices.Clone(values)
	}
	return out, nil
}

// isImplicitFormParameter reports whether name is one of the
// shared-by-every-grant parameters the layers around Dispatch
// already consumed. The list is the union of the grant_type
// dispatch parameter, the client-authentication parameters
// (client_id / client_secret / client_assertion /
// client_assertion_type), and the OAuth scope parameter — the OP
// owns scope intersection so a handler that names "scope" in its
// Allowed list would receive an empty value.
func isImplicitFormParameter(name string) bool {
	switch name {
	case "grant_type",
		"client_id",
		"client_secret",
		"client_assertion",
		"client_assertion_type",
		"scope":
		return true
	default:
		return false
	}
}

// ClientPermitsGrant reports whether client.GrantTypes lists the
// requested grant_type. An empty client.GrantTypes is treated as
// "no grants permitted"; the OP's option layer guarantees at least
// authorization_code is registered for every interactive client, so
// the empty case is a hand-built fixture mistake worth surfacing.
func ClientPermitsGrant(client *store.Client, grantType string) bool {
	if client == nil {
		return false
	}
	return slices.Contains(client.GrantTypes, grantType)
}

// emitRequested records one dispatch attempt on the audit sink. The
// record carries the grant_type and client_id but never the raw form
// (which may include handler-private business data).
func (d *Dispatcher) emitRequested(ctx context.Context, in DispatchInput) {
	d.auditEmit.Emit(ctx, audit.Event{
		Name:     AuditEventRequested,
		Level:    audit.LevelInfo,
		Message:  "custom grant requested",
		ClientID: ClientIDOf(in.Client),
		ActorID:  in.SubjectID,
		Extras: map[string]any{
			"grant_type": in.GrantType,
		},
	})
}

// ReportFailure records the rejection of a response Dispatch returned
// without error, for the gates the token endpoint runs after it. reason
// joins the dispatcher's own stable enum.
func (d *Dispatcher) ReportFailure(ctx context.Context, in DispatchInput, reason string) {
	if d == nil {
		return
	}
	_ = d.emitFailed(ctx, in, failure{reason: reason}, nil)
}

// emitFailed records a dispatch rejection on the audit sink. A panic, or a
// handler's error that answers with a server error, is reported at Error
// level; every other rejection is an ordinary protocol outcome and stays at
// Info. It returns err for the answer, marked
// when the event carries its cause.
func (d *Dispatcher) emitFailed(ctx context.Context, in DispatchInput, fail failure, err error) error {
	extras := map[string]any{
		"grant_type": in.GrantType,
		"reason":     fail.reason,
	}
	for k, v := range fail.extras {
		extras[k] = v
	}
	level := audit.LevelInfo
	message := "custom grant rejected"
	if fail.fault {
		level = audit.LevelError
	}
	if fail.reason == "panic" {
		message = "custom grant handler panicked"
	}
	d.auditEmit.Emit(ctx, audit.Event{
		Name:     AuditEventFailed,
		Level:    level,
		Message:  message,
		ClientID: ClientIDOf(in.Client),
		ActorID:  in.SubjectID,
		Extras:   extras,
		Cause:    fail.cause,
	})
	if fail.cause == nil {
		return err
	}
	return audit.Logged(err, level)
}

// ClientIDOf returns the client_id string or the empty string when
// the input is nil. Centralised so the audit emitters do not
// duplicate the nil-check.
func ClientIDOf(c *store.Client) string {
	if c == nil {
		return ""
	}
	return c.ID
}
