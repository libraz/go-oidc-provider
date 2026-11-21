package op_test

// End-to-end coverage of op.StepRedirect. Two real Providers run over
// in-memory stores under distinct hostnames: an upstream OP
// (https://up.example.com) that plays the external IdP, and a downstream
// OP (https://down.example.com) whose login flow hands the browser to it.
//
// Both servers are httptest TLS servers whose certificate covers
// *.example.com. A single Transport.DialContext routes each hostname to its
// listener, so the browser's cookie jar keeps the two OPs' __Host- cookies
// apart. The Redirector under test is an ordinary embedder-side RP: PKCE
// verifier from CallbackInput, nonce in Scratch, ID Token verified against the
// upstream's signing key.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	authnpassword "github.com/libraz/go-oidc-provider/internal/authn/password"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const (
	rsHostUp     = "up.example.com"
	rsHostDown   = "down.example.com"
	rsRPRedirect = "https://rp.example.com/cb"
	rsRPClient   = "rs-rp"
	rsUpClient   = "rs-down-at-up"
	rsUpSubject  = "alice"
	rsKindA      = "test.up"
	rsKindB      = "test.up2"
	rsSecret     = "redirect-step-e2e-client-secret-0123456789"
)

// --- clock ---

// rsClock is a clock shared by both OPs and the Redirector; tests advance it
// instead of sleeping.
type rsClock struct{ ns *atomic.Int64 }

func newRSClock() rsClock {
	c := rsClock{ns: &atomic.Int64{}}
	c.ns.Store(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC).UnixNano())
	return c
}

func (c rsClock) Now() time.Time          { return time.Unix(0, c.ns.Load()).UTC() }
func (c rsClock) advance(d time.Duration) { c.ns.Add(int64(d)) }

// --- one OP behind a late-bound handler ---

type rsLateHandler struct{ h atomic.Pointer[http.Handler] }

func (l *rsLateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := l.h.Load(); h != nil {
		(*h).ServeHTTP(w, r)
		return
	}
	http.Error(w, "not ready", http.StatusServiceUnavailable)
}

// rsOP is one Provider under test. base is the issuer, path included.
type rsOP struct {
	host  string
	base  string
	srv   *httptest.Server
	late  *rsLateHandler
	st    *inmem.Store
	audit *ucAuditSink
	key   op.SigningKey
}

func newRSOP(t *testing.T, host, issuerPath string) *rsOP {
	t.Helper()
	late := &rsLateHandler{}
	srv := httptest.NewUnstartedServer(late)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &rsOP{
		host:  host,
		base:  "https://" + host + issuerPath,
		srv:   srv,
		late:  late,
		audit: &ucAuditSink{},
		key:   testkit.NewSigningKey(t, host),
	}
}

func (o *rsOP) serve(t *testing.T, clock rsClock, clientID string, redirects []string, flow op.LoginFlow) {
	t.Helper()
	provider, err := op.New(
		op.WithIssuer(o.base),
		op.WithStore(o.st),
		op.WithUserStore(o.st.Users()),
		op.WithKeyset(op.Keyset{o.key}),
		op.WithCookieKeys(testkit.NewCookieKey(t)),
		op.WithClock(clock),
		op.WithAuditLogger(slog.New(o.audit)),
		op.WithLoginFlow(flow),
		op.WithUI(op.DriverUI{Driver: testkit.AutoConsentDriver{}}),
		op.WithStaticClients(op.ConfidentialClient{
			ID:           clientID,
			Secret:       rsSecret,
			AuthMethod:   op.AuthClientSecretBasic,
			RedirectURIs: redirects,
			Scopes:       []string{"openid"},
		}),
		op.WithFirstPartyClients(clientID),
	)
	if err != nil {
		t.Fatalf("op.New(%s): %v", o.host, err)
	}
	var h http.Handler = provider
	o.late.h.Store(&h)
}

// --- the environment ---

type rsOptions struct {
	downPath     string   // issuer path of the downstream OP
	allowedHosts []string // nil means the upstream host
	kinds        []string // nil means one redirector, rsKindA
	tune         func(*rsRedirector)
}

type rsEnv struct {
	t     *testing.T
	clock rsClock
	hc    *http.Client // jar-less client used by the Redirector and the RP
	up    *rsOP
	down  *rsOP
	reds  []*rsRedirector
}

// callbackURL is the redirect_uri the downstream publishes for kind.
func (e *rsEnv) callbackURL(kind string) string {
	return e.down.base + "/oidc/callback/" + kind
}

func newRSEnv(t *testing.T, o rsOptions) *rsEnv {
	t.Helper()
	e := &rsEnv{t: t, clock: newRSClock()}
	e.up = newRSOP(t, rsHostUp, "")
	e.down = newRSOP(t, rsHostDown, o.downPath)

	routes := map[string]string{
		rsHostUp:   e.up.srv.Listener.Addr().String(),
		rsHostDown: e.down.srv.Listener.Addr().String(),
	}
	tr := e.up.srv.Client().Transport.(*http.Transport).Clone() //nolint:forcetypeassert // httptest always installs an *http.Transport.
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		target, ok := routes[host]
		if !ok {
			return nil, fmt.Errorf("rs test: no route for %q", host)
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	t.Cleanup(tr.CloseIdleConnections)
	e.hc = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	kinds := o.kinds
	if kinds == nil {
		kinds = []string{rsKindA}
	}
	hosts := o.allowedHosts
	if hosts == nil {
		hosts = []string{rsHostUp}
	}

	// Upstream: a password OP with the downstream's callbacks registered.
	e.up.st = inmem.New(inmem.WithClock(e.clock))
	hash, err := op.HashPassword(ucPassword)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	e.up.st.PutUserWithPassword(context.Background(), &store.User{Subject: rsUpSubject}, ucUsername, hash)
	callbacks := make([]string, 0, len(kinds))
	for _, k := range kinds {
		callbacks = append(callbacks, e.callbackURL(k))
	}
	e.up.serve(t, e.clock, rsUpClient, callbacks, op.LoginFlow{Primary: op.PrimaryPassword{Store: e.up.st.UserPasswords()}})

	// Downstream: the redirect step, with the upstream identity pre-seeded as
	// the embedder's own user ("up:" + sub).
	e.down.st = inmem.New(inmem.WithClock(e.clock))
	e.down.st.PutUser(context.Background(), &store.User{Subject: "up:" + rsUpSubject})
	steps := make([]op.Step, 0, len(kinds))
	for _, k := range kinds {
		r := &rsRedirector{env: e, kind: k}
		if o.tune != nil {
			o.tune(r)
		}
		e.reds = append(e.reds, r)
		steps = append(steps, op.StepRedirect{Redirector: r, KindLabel: op.StepKind(k), AllowedHosts: hosts})
	}
	primary := steps[0]
	if len(steps) > 1 {
		primary = op.StepOneOf{Steps: steps}
	}
	e.down.serve(t, e.clock, rsRPClient, []string{rsRPRedirect}, op.LoginFlow{Primary: primary})
	return e
}

// --- the embedder-side RP: a Redirector for the upstream OP ---

const (
	rsAuthTimePass = iota
	rsAuthTimeZero
	rsAuthTimeFuture
)

type rsRedirector struct {
	env  *rsEnv
	kind string

	callbacks      atomic.Int32
	authorizeCalls atomic.Int32
	ignoreReauth   atomic.Bool // behave like an RP that never forwards prompt=login
	dropChallenge  atomic.Bool // behave like an RP that forgets code_challenge
	authTimeMode   atomic.Int32

	mu          sync.Mutex
	callbackURL string // CallbackURL handed to AuthorizeURL
}

type rsScratch struct {
	Nonce       string `json:"nonce"`
	RedirectURI string `json:"redirect_uri"`
}

func (r *rsRedirector) Type() op.FactorType { return op.FactorType(r.kind) }
func (r *rsRedirector) AAL() op.AAL         { return op.AAL1 }
func (r *rsRedirector) AMR() string         { return "" }

func (r *rsRedirector) lastCallbackURL() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.callbackURL
}

func (r *rsRedirector) AuthorizeURL(_ context.Context, in op.RedirectInput) (op.RedirectTarget, error) {
	r.authorizeCalls.Add(1)
	r.mu.Lock()
	r.callbackURL = in.CallbackURL
	r.mu.Unlock()

	nonce := "n-" + in.State[:16]
	q := url.Values{
		"client_id":     {rsUpClient},
		"response_type": {"code"},
		"scope":         {"openid"},
		"redirect_uri":  {in.CallbackURL},
		"state":         {in.State},
		"nonce":         {nonce},
		"max_age":       {"3600"}, // makes the upstream return auth_time
	}
	if !r.dropChallenge.Load() {
		q.Set("code_challenge", in.CodeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	if in.ReauthRequired && !r.ignoreReauth.Load() {
		q.Set("prompt", "login")
	}
	scratch, err := json.Marshal(rsScratch{Nonce: nonce, RedirectURI: in.CallbackURL})
	if err != nil {
		return op.RedirectTarget{}, err
	}
	return op.RedirectTarget{URL: r.env.up.base + "/oidc/auth?" + q.Encode(), Scratch: scratch}, nil
}

func (r *rsRedirector) Callback(ctx context.Context, in op.CallbackInput) (interaction.Result, error) {
	r.callbacks.Add(1)
	q := in.Query
	if e := q.Get("error"); e != "" {
		if e == "access_denied" {
			return interaction.Result{}, op.ErrFactorDenied
		}
		return interaction.Result{}, fmt.Errorf("upstream error %q: %w", e, op.ErrFactorAbort)
	}
	if iss := q.Get("iss"); iss != "" && iss != r.env.up.base {
		return interaction.Result{}, fmt.Errorf("mix-up: iss %q: %w", iss, op.ErrFactorAbort)
	}
	var sc rsScratch
	if err := json.Unmarshal(in.Scratch, &sc); err != nil {
		return interaction.Result{}, fmt.Errorf("scratch: %w", op.ErrFactorAbort)
	}
	idToken, err := r.exchange(ctx, q.Get("code"), in.CodeVerifier, sc.RedirectURI)
	if err != nil {
		return interaction.Result{}, err
	}
	sub, authTime, err := r.verify(idToken, sc.Nonce)
	if err != nil {
		return interaction.Result{}, err
	}
	switch r.authTimeMode.Load() {
	case rsAuthTimeZero:
		authTime = time.Time{}
	case rsAuthTimeFuture:
		authTime = r.env.clock.Now().Add(61 * time.Second)
	}
	return interaction.Result{Subject: "up:" + sub, AuthTime: authTime}, nil
}

func (r *rsRedirector) exchange(ctx context.Context, code, verifier, redirectURI string) (string, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.env.up.base+"/oidc/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(rsUpClient, rsSecret)
	resp, err := r.env.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("upstream token request: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("upstream token endpoint status %d: %w", resp.StatusCode, op.ErrFactorAbort)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.IDToken == "" {
		return "", fmt.Errorf("upstream token response: %w", op.ErrFactorAbort)
	}
	return tok.IDToken, nil
}

// verify checks signature, iss, aud, nonce and exp of the upstream ID Token.
func (r *rsRedirector) verify(raw, nonce string) (string, time.Time, error) {
	jws, err := josev4.ParseSignedCompact(raw, []josev4.SignatureAlgorithm{josev4.ES256})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("id_token parse: %w", op.ErrFactorAbort)
	}
	pub := r.env.up.key.Signer.Public()
	payload, err := jws.Verify(pub)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("id_token signature: %w", op.ErrFactorAbort)
	}
	var c struct {
		Iss      string          `json:"iss"`
		Aud      json.RawMessage `json:"aud"`
		Sub      string          `json:"sub"`
		Nonce    string          `json:"nonce"`
		Exp      int64           `json:"exp"`
		AuthTime int64           `json:"auth_time"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return "", time.Time{}, fmt.Errorf("id_token claims: %w", op.ErrFactorAbort)
	}
	var auds []string
	if json.Unmarshal(c.Aud, &auds) != nil {
		var one string
		_ = json.Unmarshal(c.Aud, &one)
		auds = []string{one}
	}
	audOK := false
	for _, a := range auds {
		audOK = audOK || a == rsUpClient
	}
	switch {
	case c.Iss != r.env.up.base, !audOK, c.Nonce != nonce, c.Sub == "":
		return "", time.Time{}, fmt.Errorf("id_token claims mismatch: %w", op.ErrFactorAbort)
	case !time.Unix(c.Exp, 0).After(r.env.clock.Now()):
		return "", time.Time{}, fmt.Errorf("id_token expired: %w", op.ErrFactorAbort)
	}
	var authTime time.Time
	if c.AuthTime != 0 {
		authTime = time.Unix(c.AuthTime, 0).UTC()
	}
	return c.Sub, authTime, nil
}

// --- a browser ---

type rsResp struct {
	status  int
	header  http.Header
	body    []byte
	reqURL  *url.URL
	cookies []*http.Cookie
}

// loc is the resolved Location header, or nil.
func (r *rsResp) loc() *url.URL {
	v := r.header.Get("Location")
	if v == "" {
		return nil
	}
	u, err := r.reqURL.Parse(v)
	if err != nil {
		return nil
	}
	return u
}

type rsBrowser struct {
	t      *testing.T
	env    *rsEnv
	cl     *http.Client
	choice string // factor chosen at a factor-choice prompt
}

func (e *rsEnv) newBrowser() *rsBrowser {
	e.t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		e.t.Fatalf("cookiejar.New: %v", err)
	}
	return &rsBrowser{t: e.t, env: e, cl: &http.Client{
		Transport:     e.hc.Transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// do sends one request with the browser's cookies. A non-nil body is sent
// as the JSON prompt submission the JSON driver expects.
func (b *rsBrowser) do(method, target string, body any) *rsResp {
	b.t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		b.t.Fatalf("parse %q: %v", target, err)
	}
	var rd io.Reader = http.NoBody
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			b.t.Fatalf("marshal: %v", err)
		}
		rd = strings.NewReader(string(raw))
	}
	req, err := http.NewRequestWithContext(context.Background(), method, target, rd)
	if err != nil {
		b.t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Origin", u.Scheme+"://"+u.Host)
		for _, c := range b.cl.Jar.Cookies(u) {
			if c.Name == "__Host-oidc_csrf" {
				req.Header.Set("X-CSRF-Token", c.Value)
			}
		}
	}
	resp, err := b.cl.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return &rsResp{status: resp.StatusCode, header: resp.Header, body: raw, reqURL: u, cookies: resp.Cookies()}
}

func (b *rsBrowser) get(target string) *rsResp { return b.do(http.MethodGet, target, nil) }

// answerPrompt answers the JSON prompt in r and returns the next response.
func (b *rsBrowser) answerPrompt(r *rsResp) *rsResp {
	b.t.Helper()
	env := map[string]any{}
	if err := json.Unmarshal(r.body, &env); err != nil {
		b.t.Fatalf("decode prompt: %v (body=%s)", err, r.body)
	}
	var values map[string]string
	switch stringOf(env["type"]) {
	case authnpassword.PromptType:
		values = ucCredentials()
	case interaction.PromptTypeChooseFactor:
		if b.choice == "" {
			b.t.Fatalf("factor choice offered but the browser has no choice")
		}
		values = map[string]string{interaction.FactorChoiceField: b.choice}
	case interaction.PromptTypeConsentScope:
		values = map[string]string{interaction.ConsentApprovedScopesField: testkit.ApprovedScopesFrom(b.t, env)}
	default:
		b.t.Fatalf("unexpected prompt %q at %s", stringOf(env["type"]), r.reqURL)
	}
	return b.do(http.MethodPost, r.reqURL.String(), map[string]any{
		"state_ref": env["state_ref"],
		"values":    values,
	})
}

// follow walks redirects and answers prompts until a redirect satisfies
// stop (that response is returned, Location unfollowed) or the response is
// neither a redirect nor a prompt.
func (b *rsBrowser) follow(r *rsResp, stop func(*url.URL) bool) *rsResp {
	b.t.Helper()
	for range 20 {
		if loc := r.loc(); loc != nil {
			if stop(loc) {
				return r
			}
			r = b.get(loc.String())
			continue
		}
		if r.status == http.StatusOK && strings.Contains(string(r.body), `"state_ref"`) {
			r = b.answerPrompt(r)
			continue
		}
		return r
	}
	b.t.Fatalf("redirect chain did not settle")
	return nil
}

func rsToHost(host string) func(*url.URL) bool {
	return func(u *url.URL) bool { return u.Host == host }
}

func rsToRP(u *url.URL) bool { return strings.HasPrefix(u.String(), rsRPRedirect) }

// startDown runs the downstream /authorize and the first GET of the
// interaction, returning that response (the 303 to the upstream, or the
// factor-choice prompt).
func (b *rsBrowser) startDown(extra url.Values) *rsResp {
	b.t.Helper()
	q := url.Values{
		"client_id":             {rsRPClient},
		"response_type":         {"code"},
		"redirect_uri":          {rsRPRedirect},
		"scope":                 {"openid"},
		"state":                 {"rp-state"},
		"nonce":                 {"rp-nonce"},
		"code_challenge":        {ucChallenge},
		"code_challenge_method": {"S256"},
	}
	for k, vs := range extra {
		q[k] = vs
	}
	r := b.get(b.env.down.base + "/oidc/auth?" + q.Encode())
	if r.status != http.StatusFound || r.loc() == nil {
		b.t.Fatalf("downstream authorize status=%d body=%s", r.status, r.body)
	}
	return b.get(r.loc().String())
}

// toUpstream drives the downstream interaction to the redirect that leaves
// for the upstream and returns that response (Location unfollowed).
func (b *rsBrowser) toUpstream(r *rsResp) *rsResp {
	b.t.Helper()
	out := b.follow(r, rsToHost(rsHostUp))
	if out.loc() == nil || out.loc().Host != rsHostUp {
		b.t.Fatalf("expected a redirect to the upstream, got status=%d body=%s", out.status, out.body)
	}
	return out
}

func rsIsDownCallback(u *url.URL) bool {
	return u.Host == rsHostDown && strings.Contains(u.Path, "/callback/")
}

// upstreamLogin follows the outbound URL through the upstream OP and returns
// the callback URL it sends the browser back to, unvisited.
func (b *rsBrowser) upstreamLogin(out *rsResp) *url.URL {
	b.t.Helper()
	r := b.get(out.loc().String())
	r = b.follow(r, rsIsDownCallback)
	if r.loc() == nil || !rsIsDownCallback(r.loc()) {
		b.t.Fatalf("upstream did not return to the downstream callback: status=%d body=%s", r.status, r.body)
	}
	return r.loc()
}

// beginAndLogin runs the whole path up to, not including, the callback visit.
func (b *rsBrowser) beginAndLogin(extra url.Values) (outbound *rsResp, cb *url.URL) {
	b.t.Helper()
	out := b.toUpstream(b.startDown(extra))
	return out, b.upstreamLogin(out)
}

// finish visits cb and follows the downstream to the RP. It returns the
// callback response and the RP redirect.
func (b *rsBrowser) finish(cb *url.URL) (callback *rsResp, rp *url.URL) {
	b.t.Helper()
	cr := b.get(cb.String())
	if cr.status != http.StatusSeeOther {
		b.t.Fatalf("callback status=%d body=%s", cr.status, cr.body)
	}
	last := b.follow(cr, rsToRP)
	if last.loc() == nil || !rsToRP(last.loc()) {
		b.t.Fatalf("downstream did not end at the RP: status=%d body=%s", last.status, last.body)
	}
	return cr, last.loc()
}

func (b *rsBrowser) rpCode(rp *url.URL) string {
	b.t.Helper()
	code := rp.Query().Get("code")
	if code == "" {
		b.t.Fatalf("RP redirect %s carries no code", rp)
	}
	return code
}

// redeem exchanges code at the downstream token endpoint and returns the
// ID Token claims.
func (e *rsEnv) redeem(code string) map[string]any {
	e.t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {rsRPRedirect},
		"code_verifier": {ucVerifier},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, e.down.base+"/oidc/token", strings.NewReader(form.Encode()))
	if err != nil {
		e.t.Fatalf("token request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(rsRPClient, rsSecret)
	resp, err := e.hc.Do(req)
	if err != nil {
		e.t.Fatalf("POST /token: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("/token status=%d body=%s", resp.StatusCode, raw)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil {
		e.t.Fatalf("decode token response: %v", err)
	}
	parts := strings.Split(tok.IDToken, ".")
	if len(parts) != 3 {
		e.t.Fatalf("id_token is not a JWS: %q", tok.IDToken)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		e.t.Fatalf("decode id_token payload: %v", err)
	}
	claims := map[string]any{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		e.t.Fatalf("decode id_token claims: %v", err)
	}
	return claims
}

// withKind returns cb with its trailing kind segment replaced.
func rsWithKind(cb *url.URL, kind string) *url.URL {
	u := *cb
	i := strings.LastIndex(u.Path, "/")
	u.Path = u.Path[:i+1] + kind
	u.RawPath = ""
	return &u
}

func requireNoStoreNoReferrer(t *testing.T, label string, r *rsResp) {
	t.Helper()
	if cc := r.header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("%s: Cache-Control = %q, want no-store", label, cc)
	}
	if rp := r.header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Errorf("%s: Referrer-Policy = %q, want no-referrer", label, rp)
	}
}

func requireNoRedirectToRP(t *testing.T, r *rsResp) {
	t.Helper()
	if loc := r.loc(); loc != nil && rsToRP(loc) {
		t.Fatalf("response redirected to the RP (%s), want the login to fail", loc)
	}
}

// --- tests ---

func TestRedirectStep_HappyPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, path string }{
		{"issuer_without_path", ""},
		{"issuer_with_path", "/tenant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newRSEnv(t, rsOptions{downPath: tc.path})
			b := e.newBrowser()

			out, cb := b.beginAndLogin(nil)
			if out.status != http.StatusSeeOther {
				t.Errorf("outbound status = %d, want 303", out.status)
			}
			requireNoStoreNoReferrer(t, "outbound", out)

			// The CallbackURL handed to AuthorizeURL is the URL the upstream
			// returned the browser to, and it reaches the handler.
			red := e.reds[0]
			want := e.callbackURL(rsKindA)
			if got := red.lastCallbackURL(); got != want {
				t.Fatalf("CallbackURL = %q, want %q", got, want)
			}
			if cb.Scheme+"://"+cb.Host+cb.Path != want {
				t.Fatalf("upstream returned to %s, want %s", cb, want)
			}

			cr, rp := b.finish(cb)
			requireNoStoreNoReferrer(t, "callback", cr)
			claims := e.redeem(b.rpCode(rp))
			if claims["sub"] != "up:"+rsUpSubject {
				t.Errorf("sub = %v, want %q", claims["sub"], "up:"+rsUpSubject)
			}
			if claims["iss"] != e.down.base {
				t.Errorf("iss = %v, want %q", claims["iss"], e.down.base)
			}
			if rp.Query().Get("state") != "rp-state" {
				t.Errorf("RP state = %q, want rp-state", rp.Query().Get("state"))
			}
			if n := red.callbacks.Load(); n != 1 {
				t.Errorf("Callback calls = %d, want 1", n)
			}
			if n := red.authorizeCalls.Load(); n != 1 {
				t.Errorf("AuthorizeURL calls = %d, want 1", n)
			}
		})
	}
}

func TestRedirectStep_LoginCSRF(t *testing.T) {
	t.Parallel()

	t.Run("attacker_url_in_victim_browser_with_own_cookie", func(t *testing.T) {
		t.Parallel()
		e := newRSEnv(t, rsOptions{})
		attacker, victim := e.newBrowser(), e.newBrowser()
		_, cbAttacker := attacker.beginAndLogin(nil)

		outVictim := victim.toUpstream(victim.startDown(nil))
		if r := victim.get(cbAttacker.String()); r.status != http.StatusBadRequest {
			t.Fatalf("attacker callback in victim browser: status=%d, want 400", r.status)
		}
		if n := e.reds[0].callbacks.Load(); n != 0 {
			t.Fatalf("Callback ran %d times for a rejected arrival", n)
		}
		// The rejection did not burn the victim's own pending login.
		_, rp := victim.finish(victim.upstreamLogin(outVictim))
		victim.rpCode(rp)
	})

	t.Run("attacker_url_without_cookie", func(t *testing.T) {
		t.Parallel()
		e := newRSEnv(t, rsOptions{})
		attacker, victim := e.newBrowser(), e.newBrowser()
		_, cbAttacker := attacker.beginAndLogin(nil)

		if r := victim.get(cbAttacker.String()); r.status != http.StatusBadRequest {
			t.Fatalf("cookieless callback: status=%d, want 400", r.status)
		}
		if n := e.reds[0].callbacks.Load(); n != 0 {
			t.Fatalf("Callback ran %d times for a cookieless arrival", n)
		}
		// The owner's callback still completes.
		_, rp := attacker.finish(cbAttacker)
		attacker.rpCode(rp)
	})

	t.Run("victim_state_with_attacker_code", func(t *testing.T) {
		t.Parallel()
		e := newRSEnv(t, rsOptions{})
		attacker, victim := e.newBrowser(), e.newBrowser()
		_, cbAttacker := attacker.beginAndLogin(nil)
		outVictim := victim.toUpstream(victim.startDown(nil))

		// The attacker's code was issued against the attacker's PKCE
		// challenge; the victim's verifier cannot redeem it.
		forged := *cbAttacker
		q := cbAttacker.Query()
		q.Set("state", outVictim.loc().Query().Get("state"))
		forged.RawQuery = q.Encode()
		r := victim.get(forged.String())
		if r.status < 400 || r.status > 499 {
			t.Fatalf("injected code: status=%d body=%s, want 4xx", r.status, r.body)
		}
		requireNoRedirectToRP(t, r)
		if n := e.reds[0].callbacks.Load(); n != 1 {
			t.Fatalf("Callback calls = %d, want 1 (binding held, upstream refused the code)", n)
		}
	})
}

func TestRedirectStep_KindMixUp(t *testing.T) {
	t.Parallel()
	e := newRSEnv(t, rsOptions{kinds: []string{rsKindA, rsKindB}})
	b := e.newBrowser()
	b.choice = rsKindA

	_, cb := b.beginAndLogin(nil)
	if r := b.get(rsWithKind(cb, rsKindB).String()); r.status != http.StatusBadRequest {
		t.Fatalf("state of kind A at kind B's path: status=%d, want 400", r.status)
	}
	if n := e.reds[0].callbacks.Load() + e.reds[1].callbacks.Load(); n != 0 {
		t.Fatalf("Callback ran %d times for a cross-kind arrival", n)
	}
	// Kind A's own callback is still good.
	_, rp := b.finish(cb)
	b.rpCode(rp)
	if n := e.reds[0].callbacks.Load(); n != 1 {
		t.Fatalf("kind A Callback calls = %d, want 1", n)
	}
}

func TestRedirectStep_ReplayAndConcurrency(t *testing.T) {
	t.Parallel()

	t.Run("replay_of_a_successful_callback", func(t *testing.T) {
		t.Parallel()
		e := newRSEnv(t, rsOptions{})
		b := e.newBrowser()
		_, cb := b.beginAndLogin(nil)
		_, rp := b.finish(cb)
		b.rpCode(rp)

		if r := b.get(cb.String()); r.status != http.StatusBadRequest {
			t.Fatalf("replayed callback: status=%d, want 400", r.status)
		}
		if n := e.reds[0].callbacks.Load(); n != 1 {
			t.Fatalf("Callback calls = %d, want 1", n)
		}
	})

	t.Run("two_concurrent_identical_callbacks", func(t *testing.T) {
		t.Parallel()
		e := newRSEnv(t, rsOptions{})
		b := e.newBrowser()
		_, cb := b.beginAndLogin(nil)

		// Fetch from goroutines with a raw client; t.Fatalf must stay on the
		// test goroutine.
		statuses := make([]int, 2)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range statuses {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, cb.String(), http.NoBody)
				if err != nil {
					return
				}
				resp, err := b.cl.Do(req)
				if err != nil {
					return
				}
				resp.Body.Close()
				statuses[i] = resp.StatusCode
			}()
		}
		close(start)
		wg.Wait()

		redirects, rejected := 0, 0
		for _, s := range statuses {
			switch {
			case s == http.StatusSeeOther:
				redirects++
			case s >= 400 && s <= 499:
				rejected++
			}
		}
		if redirects != 1 || rejected != 1 {
			t.Fatalf("statuses = %v, want one 303 and one 4xx", statuses)
		}
		if n := e.reds[0].callbacks.Load(); n != 1 {
			t.Fatalf("Callback calls = %d, want exactly 1", n)
		}
	})
}

func TestRedirectStep_NonGETCallbackDoesNotConsume(t *testing.T) {
	t.Parallel()
	e := newRSEnv(t, rsOptions{})
	b := e.newBrowser()
	_, cb := b.beginAndLogin(nil)

	for _, method := range []string{http.MethodHead, http.MethodPost} {
		r := b.do(method, cb.String(), nil)
		if r.status != http.StatusMethodNotAllowed {
			t.Fatalf("%s callback: status=%d, want 405", method, r.status)
		}
		if allow := r.header.Get("Allow"); allow != http.MethodGet {
			t.Errorf("%s callback: Allow = %q, want GET", method, allow)
		}
	}
	if n := e.reds[0].callbacks.Load(); n != 0 {
		t.Fatalf("Callback ran %d times for HEAD/POST", n)
	}
	_, rp := b.finish(cb)
	b.rpCode(rp)
}

func TestRedirectStep_AuthTimeLaundering(t *testing.T) {
	t.Parallel()

	t.Run("silent_sso_with_old_auth_time", func(t *testing.T) {
		t.Parallel()
		e := newRSEnv(t, rsOptions{})
		b := e.newBrowser()
		_, cb := b.beginAndLogin(nil)
		_, rp := b.finish(cb)
		b.rpCode(rp)

		// Ten minutes later the RP asks for a fresh login, but the embedder's
		// Redirector does not forward prompt=login, so the upstream answers
		// from its session with the old auth_time.
		e.clock.advance(10 * time.Minute)
		e.reds[0].ignoreReauth.Store(true)
		out := b.toUpstream(b.startDown(url.Values{"prompt": {"login"}}))
		if q := out.loc().Query(); q.Get("prompt") != "" {
			t.Fatalf("outbound URL carries prompt=%q, want none for this scenario", q.Get("prompt"))
		}
		r := b.get(out.loc().String())
		if loc := r.loc(); r.status/100 != 3 || loc == nil || !rsIsDownCallback(loc) {
			t.Fatalf("upstream did not answer silently: status=%d body=%s", r.status, r.body)
		}
		cr := b.get(r.loc().String())
		if cr.status < 400 || cr.status > 499 {
			t.Fatalf("laundered callback: status=%d body=%s, want 4xx", cr.status, cr.body)
		}
		requireNoRedirectToRP(t, cr)
	})

	for _, tc := range []struct {
		name string
		mode int32
	}{
		{"zero_auth_time", rsAuthTimeZero},
		{"future_auth_time", rsAuthTimeFuture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newRSEnv(t, rsOptions{tune: func(r *rsRedirector) { r.authTimeMode.Store(tc.mode) }})
			b := e.newBrowser()
			_, cb := b.beginAndLogin(nil)
			cr := b.get(cb.String())
			if cr.status < 400 || cr.status > 499 {
				t.Fatalf("callback: status=%d body=%s, want 4xx", cr.status, cr.body)
			}
			requireNoRedirectToRP(t, cr)
		})
	}

	t.Run("honoured_reauth_succeeds", func(t *testing.T) {
		t.Parallel()
		e := newRSEnv(t, rsOptions{})
		b := e.newBrowser()
		_, cb := b.beginAndLogin(nil)
		_, rp := b.finish(cb)
		b.rpCode(rp)

		e.clock.advance(10 * time.Minute)
		out := b.toUpstream(b.startDown(url.Values{"prompt": {"login"}}))
		if got := out.loc().Query().Get("prompt"); got != "login" {
			t.Fatalf("outbound prompt = %q, want login (ReauthRequired must reach AuthorizeURL)", got)
		}
		_, rp = b.finish(b.upstreamLogin(out))
		b.rpCode(rp)
	})
}

func TestRedirectStep_UpstreamAccessDenied(t *testing.T) {
	t.Parallel()
	e := newRSEnv(t, rsOptions{})
	b := e.newBrowser()
	out := b.toUpstream(b.startDown(nil))

	// What an upstream sends when the user declines: error=access_denied
	// with the state it was given.
	redirectURI := out.loc().Query().Get("redirect_uri")
	denied := url.Values{
		"error": {"access_denied"},
		"state": {out.loc().Query().Get("state")},
		"iss":   {e.up.base},
	}
	cr := b.get(redirectURI + "?" + denied.Encode())
	last := b.follow(cr, rsToRP)
	loc := last.loc()
	if loc == nil || !rsToRP(loc) {
		t.Fatalf("denied login did not return to the RP: status=%d body=%s", last.status, last.body)
	}
	if got := loc.Query().Get("error"); got != "access_denied" {
		t.Fatalf("RP error = %q, want access_denied (%s)", got, loc)
	}
	if loc.Query().Get("code") != "" {
		t.Fatalf("RP received a code on denial: %s", loc)
	}
	if loc.Query().Get("state") != "rp-state" {
		t.Errorf("RP state = %q, want rp-state", loc.Query().Get("state"))
	}
	if n := e.reds[0].callbacks.Load(); n != 1 {
		t.Fatalf("Callback calls = %d, want 1", n)
	}
}

func TestRedirectStep_OutboundURLRejected(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		opts rsOptions
	}{
		{"host_not_allowed", rsOptions{allowedHosts: []string{"other.example.com"}}},
		{"code_challenge_missing", rsOptions{tune: func(r *rsRedirector) { r.dropChallenge.Store(true) }}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newRSEnv(t, tc.opts)
			b := e.newBrowser()
			r := b.startDown(nil)
			if r.status < 500 {
				t.Fatalf("status=%d, want 5xx", r.status)
			}
			if loc := r.header.Get("Location"); loc != "" {
				t.Fatalf("rejected outbound URL still produced Location %q", loc)
			}
		})
	}
}
