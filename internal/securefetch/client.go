package securefetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/libraz/go-oidc-provider/internal/netsec"
)

// Default knobs the package applies when [Policy] leaves a field zero.
// The numbers mirror the in-tree posture of the consolidated fetchers
// so existing call sites that pass an unzero-valued field observe the
// same behaviour they had before the consolidation.
const (
	// DefaultTimeout is the per-request budget the envelope applies when
	// [Policy.Timeout] is zero. Five seconds is long enough for a healthy
	// peer and short enough that a slow one cannot stall the OP.
	DefaultTimeout = netsec.DefaultTimeout

	// DefaultMaxBody is the response-body cap the envelope applies
	// when [Policy.MaxBodyBytes] is zero. 64 KiB matches the most
	// conservative ceiling among the call sites (sector / encryption
	// JWKS); fetchers needing a larger ceiling (the JAR JWKS path
	// uses 256 KiB) raise [Policy.MaxBodyBytes] explicitly.
	DefaultMaxBody = int64(64 * 1024)

	// errorDrainBytes bounds how much of a rejected response body is read
	// before closing, so the connection can be reused without buffering
	// an arbitrary error page.
	errorDrainBytes = 4 * 1024
)

// Schemes returns the URL schemes a fetch admits: https only, plus http
// when allowHTTP is set (a development or loopback opt-in).
func Schemes(allowHTTP bool) []string {
	if allowHTTP {
		return []string{"http", "https"}
	}
	return []string{"https"}
}

// Sentinel errors returned by the response-side gates. Callers branch
// on these via [errors.Is] so they can map the failure onto a
// per-package taxonomy (e.g. ErrJWKSFetch, ErrSectorFetch) without
// depending on string matching.
var (
	// ErrEmptyURL signals the caller passed an empty URL string. The
	// gate fires before any network I/O so a bug in the call site
	// surfaces deterministically rather than as a transport error.
	ErrEmptyURL = errors.New("securefetch: empty url")

	// ErrUnexpectedStatus signals the upstream responded with a
	// non-2xx status. The wrapper carries the numeric status so
	// callers can log it without re-reading the response.
	ErrUnexpectedStatus = errors.New("securefetch: unexpected status")

	// ErrUnexpectedContentType signals the upstream's Content-Type
	// header does not match the [Policy.AcceptContentTypes] allow-list.
	// Empty allow-lists skip the check; a non-empty list with no
	// matches surfaces this error.
	ErrUnexpectedContentType = errors.New("securefetch: unexpected content-type")

	// ErrBodyTooLarge signals the response body would have exceeded
	// [Policy.MaxBodyBytes]. The caller sees this when the body
	// (read via [io.LimitReader]) returns more bytes than the cap.
	ErrBodyTooLarge = errors.New("securefetch: response body exceeds cap")

	// ErrReadBody signals the body read returned a transport error
	// before the cap was reached. The wrapper carries the underlying
	// error so callers can [errors.Unwrap] the cause.
	ErrReadBody = errors.New("securefetch: read body")
)

// Policy captures the per-endpoint security envelope. The zero value
// is a hardened production posture: GET/POST allowed, no redirects,
// SSRF deny-list engaged, http+https schemes, [DefaultMaxBody] cap,
// no content-type filter, default netsec timeouts.
//
// Each field reflects a security property the audit must verify per
// call site, not an arbitrary knob: a future review can grep the
// codebase for [Policy] literals and confirm every fetcher's posture
// in one pass.
type Policy struct {
	// AllowPrivateNetwork lifts the SSRF deny-list. Embedders fronting
	// their RPs through private DNS opt in via the corresponding
	// per-package option. Cloud-metadata addresses remain rejected
	// even with this flag set; see [netsec] for the rationale.
	AllowPrivateNetwork bool

	// AllowLoopbackNetwork is the narrow flavour of
	// [Policy.AllowPrivateNetwork]: it lifts the deny-list for loopback
	// destinations only and leaves link-local, RFC 1918, IPv6 ULA and
	// cloud-metadata addresses blocked. Call sites whose opt-in is
	// documented as "dev / CI stub on a loopback port" use this one so
	// the enforced destination set matches the documented one; see
	// [netsec.Options.AllowLoopback].
	AllowLoopbackNetwork bool

	// OptIn spells the public option that lifts the private-network
	// deny-list for this fetch; a refusal names it. See
	// [netsec.Options.OptIn].
	OptIn string

	// AllowedSchemes restricts the URL scheme allow-list. A nil /
	// empty value falls back to {"http", "https"}; pass {"https"}
	// to force TLS (the sector resolver uses this).
	AllowedSchemes []string

	// MaxBodyBytes caps the response body the envelope reads. Zero
	// falls back to [DefaultMaxBody], as does a negative value.
	MaxBodyBytes int64

	// AcceptContentTypes is the response Content-Type allow-list.
	// An empty list disables the check entirely (the back-channel
	// deliverer does not care about the response shape); a non-empty
	// list rejects any response whose declared media type is outside
	// the list.
	//
	// Matching is case-insensitive and ignores parameters (e.g.
	// "; charset=utf-8"). An entry of the form "type/*+suffix" (e.g.
	// "application/*+json") admits any subtype carrying that structured
	// syntax suffix; every other entry matches only verbatim.
	AcceptContentTypes []string

	// Timeout is the budget of one whole fetch, from the name lookup in
	// [Client.NewRequest] to the last body byte. Zero falls back to
	// [netsec.DefaultTimeout].
	Timeout time.Duration

	// MaxRedirects caps the number of redirects the underlying
	// [http.Client] will follow. Zero (the default) refuses every
	// redirect; the gate re-runs on each Location header before the
	// redirect is taken.
	MaxRedirects int

	// BaseTransport overrides the [http.RoundTripper] base. The
	// envelope forwards the value verbatim to [netsec.NewHTTPClient];
	// see that function's godoc for the semantics around the
	// dial-time gate.
	BaseTransport http.RoundTripper

	// Resolver overrides the DNS resolver consulted for the URL-time
	// gate. A nil value falls back to [net.DefaultResolver]; tests
	// inject a stub so the rebinding gate can be exercised
	// deterministically.
	Resolver *net.Resolver

	// LookupHook is a finer-grained injection point than [Policy.Resolver]:
	// it replaces the LookupIPAddr call directly so the test does not
	// have to construct a synthetic [*net.Resolver]. Production code
	// leaves this nil; the field is kept exported so tests outside the
	// package can wire it.
	LookupHook func(ctx context.Context, host string) ([]net.IPAddr, error)

	// DialControlHook lets a test observe the dial or add a denial.
	// It runs after the deny-list check installed by
	// [netsec.NewHTTPClient] has allowed the address, so it cannot
	// replace the gate. Production code leaves this nil; tests use it
	// to assert the hook fired or to simulate a specific kernel-level
	// failure shape.
	DialControlHook func(network, address string, c syscall.RawConn) error

	// DialTimeout caps the TCP / TLS dial phase. Zero falls back to
	// [netsec.DefaultDialTimeout].
	DialTimeout time.Duration

	// Proxy is forwarded to [netsec.Options.Proxy]; see that field's
	// godoc for the trade-offs around HTTP_PROXY / HTTPS_PROXY
	// inheritance.
	Proxy func(*http.Request) (*url.URL, error)

	// CheckRedirect is an extra redirect veto layered on the envelope's
	// own redirect gate; it never replaces it. The gate runs first and
	// refuses any redirect over [Policy.MaxRedirects] or to a
	// deny-listed target whatever the hook returns; a non-nil hook
	// return then refuses a redirect the gate would have allowed or
	// sharpens the gate's plain refusal (the sector_identifier_uri
	// resolver surfaces a sentinel instead of the 3xx this way). See
	// [netsec.Options.CheckRedirect].
	CheckRedirect func(req *http.Request, via []*http.Request) error

	// httpClientOverride lets tests inject a fully-formed [*http.Client]
	// so the envelope can be exercised without a real socket. The
	// field is unexported so the production surface stays narrow;
	// tests call [Policy.WithHTTPClientForTest].
	httpClientOverride *http.Client
}

// WithHTTPClientForTest returns a copy of p whose HTTP client is the
// supplied override. The helper exists so unit tests can exercise the
// response-side gates against an [httptest.Server] without bringing
// up the [netsec] dial-time hook; production callers leave the field
// nil and let [NewClient] build the hardened client.
func (p Policy) WithHTTPClientForTest(c *http.Client) Policy {
	p.httpClientOverride = c
	return p
}

// netsecOptions returns the [netsec.Options] snapshot the envelope
// uses for both the URL-time gate and the [*http.Client] construction.
// The function is the single source of truth so the dial-time and
// URL-time checks always agree on the AllowPrivate / AllowLoopback /
// scheme / timeout posture.
func (p Policy) netsecOptions() netsec.Options {
	return netsec.Options{
		AllowPrivate:    p.AllowPrivateNetwork,
		AllowLoopback:   p.AllowLoopbackNetwork,
		OptIn:           p.OptIn,
		AllowedSchemes:  p.AllowedSchemes,
		Timeout:         p.Timeout,
		MaxRedirects:    p.MaxRedirects,
		BaseTransport:   p.BaseTransport,
		Resolver:        p.Resolver,
		LookupHook:      p.LookupHook,
		DialControlHook: p.DialControlHook,
		DialTimeout:     p.DialTimeout,
		Proxy:           p.Proxy,
		CheckRedirect:   p.CheckRedirect,
	}
}

// resolvedMaxBody returns the body cap the envelope should apply,
// folding the zero-value default in one place.
func (p Policy) resolvedMaxBody() int64 {
	if p.MaxBodyBytes > 0 {
		return p.MaxBodyBytes
	}
	return DefaultMaxBody
}

// resolvedTimeout returns the whole-fetch budget, folding the zero-value
// default in one place.
func (p Policy) resolvedTimeout() time.Duration {
	if p.Timeout > 0 {
		return p.Timeout
	}
	return netsec.DefaultTimeout
}

// Client wraps a [*http.Client] hardened by [netsec.NewHTTPClient]
// and applies the response-side gates ([Policy.MaxBodyBytes],
// [Policy.AcceptContentTypes], status check) on every fetch. The
// type is safe for concurrent use; embedders construct a single
// instance per outbound surface and share it across goroutines.
type Client struct {
	policy Policy
	http   *http.Client
}

// NewClient returns a [*Client] with the supplied [Policy]. The
// constructor cannot fail: a non-positive body cap resolves to the
// default ceiling, and the SSRF posture, redirect policy, and
// timeouts fall back to the hardened defaults documented on
// [Policy].
func NewClient(p Policy) *Client {
	c := &Client{policy: p}
	if p.httpClientOverride != nil {
		// A copy: the override may already serve requests elsewhere.
		override := *p.httpClientOverride
		override.CheckRedirect = netsec.CheckRedirect(p.netsecOptions())
		c.http = &override
	} else {
		c.http = netsec.NewHTTPClient(p.netsecOptions())
	}
	return c
}

// Policy returns the policy the client was constructed with. The
// returned value is a copy; callers may mutate it without affecting
// the client.
func (c *Client) Policy() Policy {
	return c.policy
}

// HTTPClient returns the underlying [*http.Client] for the rare call
// site that needs to issue a custom-shaped request (a conditional GET
// with If-None-Match, for example) while still going through the
// dial-time SSRF gate. The returned client carries the envelope's
// timeout and redirect policy; callers MUST NOT mutate it.
//
// Most call sites should prefer [Client.Get] / [Client.Post] /
// [Client.Do]; the raw client surface exists so the JAR JWKS fetcher
// can keep its ETag plumbing without re-implementing the envelope.
func (c *Client) HTTPClient() *http.Client {
	return c.http
}

// Get builds a GET request against rawURL, runs the URL-time SSRF
// gate, executes the request, and returns the response body bounded
// by [Policy.MaxBodyBytes]. Status, Content-Type, and body-cap checks
// fire in that order so the wire-level error a caller sees is the
// most informative one; a non-2xx response short-circuits before the
// body-cap check, for instance, so the caller does not learn the
// upstream's body shape from an error message.
//
// The function is the canonical single-shot fetch helper. Call sites
// that need to set additional request headers (Accept, If-None-Match)
// build the request via [http.NewRequestWithContext] and run it
// through [Client.Do].
func (c *Client) Get(ctx context.Context, rawURL string) ([]byte, *http.Response, error) {
	req, err := c.NewRequest(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	return c.Do(req)
}

// Post builds a POST request against rawURL with the supplied body
// and Content-Type, runs the URL-time SSRF gate, executes the request,
// and returns the response body bounded by [Policy.MaxBodyBytes]. The
// helper is shaped for the back-channel logout deliverer: a small
// form-urlencoded body with a status-only response, where the body is
// drained for connection re-use rather than parsed.
func (c *Client) Post(ctx context.Context, rawURL, contentType string, body io.Reader) ([]byte, *http.Response, error) {
	req, err := c.NewRequest(ctx, http.MethodPost, rawURL, body)
	if err != nil {
		return nil, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return c.Do(req)
}

// NewRequest constructs an [*http.Request] against rawURL with the
// supplied method and body, after running the URL-time SSRF gate. The
// helper exists so call sites that need to set additional headers
// (Accept, If-None-Match, custom user-agent) can do so before handing
// the request to [Client.Do].
//
// The URL-time gate fires here so a clearly-bad URL never reaches the
// HTTP layer; the dial-time gate baked into [Client.HTTPClient] runs
// independently so a TOCTOU window between the two cannot widen the
// surface.
//
// The fetch's deadline ([Policy.Timeout]) starts here: the time the gate
// spends on name resolution is not given back to [Client.Do].
func (c *Client) NewRequest(ctx context.Context, method, rawURL string, body io.Reader) (*http.Request, error) {
	if rawURL == "" {
		return nil, ErrEmptyURL
	}
	gateCtx, cancel := context.WithTimeout(ctx, c.policy.resolvedTimeout())
	defer cancel()
	if err := netsec.AssertSafeURL(gateCtx, rawURL, c.policy.netsecOptions()); err != nil {
		return nil, err
	}
	if body == nil {
		body = http.NoBody
	}
	// The deadline travels as a value: the request may never be sent, so
	// a live timer here would have nobody to release it.
	deadline, _ := gateCtx.Deadline()
	req, err := http.NewRequestWithContext(context.WithValue(ctx, deadlineKey{}, deadline), method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("securefetch: build request: %w", err)
	}
	return req, nil
}

// deadlineKey carries the fetch deadline from [Client.NewRequest] to
// [Client.send].
type deadlineKey struct{}

// send executes req under the deadline [Client.NewRequest] fixed. The
// deadline stays armed until the response body is closed.
func (c *Client) send(req *http.Request) (*http.Response, error) {
	deadline, ok := req.Context().Value(deadlineKey{}).(time.Time)
	if !ok {
		return c.http.Do(req) //nolint:gosec // G704: this package is the SSRF-hardened envelope; the dial-time gate still applies.
	}
	ctx, cancel := context.WithDeadline(req.Context(), deadline)
	resp, err := c.http.Do(req.WithContext(ctx)) //nolint:gosec // G704: this package is the SSRF-hardened envelope; AssertSafeURL ran in NewRequest.
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

// cancelOnClose releases the fetch deadline once the body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

// Close implements [io.Closer].
func (b *cancelOnClose) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}

// AssertSafeURL runs the URL-time SSRF gate against rawURL using the
// client's policy. The helper exists so call sites that need to gate
// a URL without (yet) constructing a request — the back-channel
// deliverer does so before its conditional URL-empty check — share
// the same gate the envelope applies on every fetch.
func (c *Client) AssertSafeURL(ctx context.Context, rawURL string) error {
	if rawURL == "" {
		return ErrEmptyURL
	}
	return netsec.AssertSafeURL(ctx, rawURL, c.policy.netsecOptions())
}

// AssertSafeURLParsed is the [*url.URL] flavour of [Client.AssertSafeURL].
func (c *Client) AssertSafeURLParsed(ctx context.Context, u *url.URL) error {
	if u == nil {
		return ErrEmptyURL
	}
	return netsec.AssertSafeURLParsed(ctx, u, c.policy.netsecOptions())
}

// Do executes req through the hardened [*http.Client], applies the
// status / content-type / body-cap gates, and returns the body bytes
// the caller will parse. The function closes the response body before
// returning; the [*http.Response] is returned for headers (ETag,
// Cache-Control) the caller may need.
//
// Drain semantics: when [Policy.MaxBodyBytes] is positive the function
// reads at most MaxBodyBytes+1 bytes via [io.LimitReader] so an
// upstream that exceeds the cap surfaces as [ErrBodyTooLarge] rather
// than a silent truncation. The body is fully drained before the
// function returns so the underlying connection can be re-used.
func (c *Client) Do(req *http.Request) ([]byte, *http.Response, error) {
	resp, err := c.send(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode/100 != 2 {
		DrainErrorBody(resp.Body)
		return nil, resp, fmt.Errorf("%w: %d", ErrUnexpectedStatus, resp.StatusCode)
	}

	if len(c.policy.AcceptContentTypes) > 0 {
		ct := resp.Header.Get("Content-Type")
		if !ContentTypeAllowed(ct, c.policy.AcceptContentTypes) {
			DrainErrorBody(resp.Body)
			return nil, resp, fmt.Errorf("%w: %q", ErrUnexpectedContentType, ct)
		}
	}

	limit := c.policy.resolvedMaxBody()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp, fmt.Errorf("%w: %w", ErrReadBody, err)
	}
	if int64(len(body)) > limit {
		return nil, resp, fmt.Errorf("%w: %d bytes", ErrBodyTooLarge, limit)
	}
	return body, resp, nil
}

// DrainErrorBody discards a small bounded prefix of a rejected response body
// so the connection stays reusable on the error path. The drained bytes are
// not surfaced; the status alone is enough for the caller's error envelope.
func DrainErrorBody(body io.Reader) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, errorDrainBytes))
}

// DoRaw executes req through the hardened [*http.Client] without
// applying any of the response-side gates. The caller takes ownership
// of the [*http.Response] (must close the body) and is expected to
// implement its own status / content-type / body-cap rules — the
// helper exists so the JAR JWKS fetcher can keep its 304 conditional-GET
// branch (which a status-2xx-only gate would reject) without bypassing
// the SSRF dial-time hook.
//
// Most call sites should prefer [Client.Do]; the raw surface is the
// exception, not the rule.
func (c *Client) DoRaw(req *http.Request) (*http.Response, error) {
	return c.send(req)
}

// DoAndDiscard executes req through the hardened [*http.Client] and
// drains the response body to a small bounded prefix. The function is
// the back-channel deliverer's entry point: the caller cares only
// about the status, and the response shape may legitimately be a
// problem document or empty.
//
// Status checking still applies (a non-2xx response surfaces as
// [ErrUnexpectedStatus]); the content-type and body-cap gates do not
// because the response body is intentionally discarded.
func (c *Client) DoAndDiscard(req *http.Request) (*http.Response, error) {
	resp, err := c.send(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	limit := c.policy.resolvedMaxBody()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, limit))
	if resp.StatusCode/100 != 2 {
		return resp, fmt.Errorf("%w: %d", ErrUnexpectedStatus, resp.StatusCode)
	}
	return resp, nil
}

// ContentTypeAllowed reports whether ct (the raw header value) matches
// any entry in allowed. Matching is case-insensitive and ignores
// parameters (e.g. "; charset=utf-8"); a "type/*+suffix" entry matches
// any subtype ending in that suffix (see [suffixPatternMatch]).
func ContentTypeAllowed(ct string, allowed []string) bool {
	if ct == "" {
		return false
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.TrimSpace(strings.ToLower(ct))
	for _, a := range allowed {
		if strings.EqualFold(ct, a) || suffixPatternMatch(ct, strings.ToLower(a)) {
			return true
		}
	}
	return false
}

// suffixPatternMatch reports whether the lower-cased media type ct
// matches a lower-cased "type/*+suffix" pattern (RFC 6838 §4.2.8
// structured syntax suffix). The subtype must carry a non-empty name
// before the suffix, so "application/+json" does not match. A pattern
// without the "/*+" shape never matches here.
func suffixPatternMatch(ct, pattern string) bool {
	typ, rest, ok := strings.Cut(pattern, "/*+")
	if !ok || typ == "" || rest == "" || strings.ContainsAny(rest, "/*") {
		return false
	}
	subtype, ok := strings.CutPrefix(ct, typ+"/")
	if !ok {
		return false
	}
	name, ok := strings.CutSuffix(subtype, "+"+rest)
	return ok && name != "" && !strings.Contains(name, "/")
}
