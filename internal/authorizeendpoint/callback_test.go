package authorizeendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authorizeendpoint"
	"github.com/libraz/go-oidc-provider/op"
	opaudit "github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

const (
	callbackKind     = "upstream.test"
	callbackBasePath = "/oidc/callback"
	upstreamHost     = "up.example.com"
	// browserAccept is the fixed Accept every callback request sends.
	browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
)

// fakeRedirector is the Redirector a callback test drives. It builds a
// conformant authorization URL and counts Callback invocations.
type fakeRedirector struct {
	now         func() time.Time
	callbackErr error
	callbacks   atomic.Int32
}

func (*fakeRedirector) Type() op.FactorType { return "testkit.upstream" }
func (*fakeRedirector) AAL() op.AAL         { return op.AAL1 }
func (*fakeRedirector) AMR() string         { return "" }

func (*fakeRedirector) AuthorizeURL(_ context.Context, in op.RedirectInput) (op.RedirectTarget, error) {
	q := url.Values{
		"state":                 {in.State},
		"code_challenge":        {in.CodeChallenge},
		"code_challenge_method": {"S256"},
		"redirect_uri":          {in.CallbackURL},
	}
	return op.RedirectTarget{URL: "https://" + upstreamHost + "/authorize?" + q.Encode()}, nil
}

func (f *fakeRedirector) Callback(_ context.Context, _ op.CallbackInput) (interaction.Result, error) {
	f.callbacks.Add(1)
	if f.callbackErr != nil {
		return interaction.Result{}, f.callbackErr
	}
	return interaction.Result{Subject: "alice", AuthTime: f.now()}, nil
}

var _ op.Redirector = (*fakeRedirector)(nil)

// errInjectedStoreFault is the backend failure faultInteractions reports.
var errInjectedStoreFault = errors.New("injected interaction store fault")

// faultInteractions wraps the in-memory interaction store with switchable
// faults: a failing Find, one CAS conflict, and a two-party rendezvous
// that holds the first two Finds until both have arrived.
type faultInteractions struct {
	store.InteractionStoreCAS

	failFind     atomic.Bool
	conflictOnce atomic.Bool
	rendezvous   atomic.Pointer[rendezvous]
}

func (f *faultInteractions) Find(ctx context.Context, id string) (*store.Interaction, error) {
	if f.failFind.Load() {
		return nil, errInjectedStoreFault
	}
	if rv := f.rendezvous.Load(); rv != nil {
		rv.arrive()
	}
	return f.InteractionStoreCAS.Find(ctx, id)
}

func (f *faultInteractions) CompareAndSwap(ctx context.Context, previous, next *store.Interaction) error {
	if f.conflictOnce.CompareAndSwap(true, false) {
		return store.ErrConflict
	}
	return f.InteractionStoreCAS.CompareAndSwap(ctx, previous, next)
}

// rendezvous releases its first two arrivals together; later ones pass.
type rendezvous struct {
	arrived atomic.Int32
	all     chan struct{}
}

func newRendezvous() *rendezvous { return &rendezvous{all: make(chan struct{})} }

func (r *rendezvous) arrive() {
	n := r.arrived.Add(1)
	if n > 2 {
		return
	}
	if n == 2 {
		close(r.all)
	}
	select {
	case <-r.all:
	case <-time.After(10 * time.Second):
	}
}

// callbackHarness is a testHarness whose login flow is a single
// redirect step at Primary.
type callbackHarness struct {
	*testHarness
	redirector   *fakeRedirector
	interactions *faultInteractions
	emitter      *recordingEmitter
	logs         *auditSink
}

// newCallbackHarness builds the handler with the callback route mounted.
func newCallbackHarness(t *testing.T, customise ...func(*authorizeendpoint.Deps)) *callbackHarness {
	t.Helper()
	ch := &callbackHarness{emitter: &recordingEmitter{}, logs: &auditSink{}}
	h := newHarness(t, func(d *authorizeendpoint.Deps) {
		clock := d.Clock
		ch.redirector = &fakeRedirector{now: func() time.Time { return clock.Now() }}
		d.Authn = buildRedirectOrchestrator(t, ch.redirector)
		ch.interactions = &faultInteractions{InteractionStoreCAS: d.Interactions.(store.InteractionStoreCAS)}
		d.Interactions = ch.interactions
		d.CallbackPath = callbackBasePath
		d.CallbackKinds = []string{callbackKind}
		d.Logger = slog.New(slog.NewJSONHandler(ch.logs, nil))
		d.Audit = audit.LogCause(d.Logger, ch.emitter)
		for _, c := range customise {
			c(d)
		}
	})
	ch.testHarness = h
	return ch
}

// buildRedirectOrchestrator wires an orchestrator whose Primary is a
// redirect step backed by r.
func buildRedirectOrchestrator(t *testing.T, r op.Redirector) *authn.Orchestrator {
	t.Helper()
	signer, err := authn.NewStateRefSigner(bytes.Repeat([]byte{0xDE}, 32))
	if err != nil {
		t.Fatalf("NewStateRefSigner: %v", err)
	}
	flow, err := authn.CompileLoginFlow(authn.LoginFlowSpec{
		Primary: authn.LoginFlowStep{
			Kind: callbackKind,
			Redirect: &authn.RedirectSpec{
				Redirector:   r,
				CallbackURL:  "https://op.example.com" + callbackBasePath + "/" + callbackKind,
				AllowedHosts: []string{upstreamHost},
			},
		},
	})
	if err != nil {
		t.Fatalf("authn.CompileLoginFlow: %v", err)
	}
	orch, err := authn.New(authn.Config{LoginFlow: flow, StateRefSigner: signer})
	if err != nil {
		t.Fatalf("authn.New: %v", err)
	}
	return orch
}

// beginRedirect runs the interaction GET that starts the redirect step
// and returns the upstream state the outbound URL carries.
func beginRedirect(t *testing.T, h *callbackHarness, start interactionStart) string {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, h.interactionPth+"/"+start.uid, nil)
	req.AddCookie(start.interactionCk)
	rr := httptest.NewRecorder()
	h.handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("interaction GET: status=%d want 303 body=%s", rr.Code, rr.Body.String())
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil || loc.Host != upstreamHost {
		t.Fatalf("outbound Location=%q", rr.Header().Get("Location"))
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatal("outbound URL carries no state")
	}
	return state
}

// doCallback sends one callback request with the fixed Accept header.
func doCallback(h *callbackHarness, method, kind, rawQuery string, ck *http.Cookie) *httptest.ResponseRecorder {
	target := callbackBasePath + "/" + kind
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	req := httptest.NewRequestWithContext(context.Background(), method, target, nil)
	req.Header.Set("Accept", browserAccept)
	if ck != nil {
		req.AddCookie(ck)
	}
	rr := httptest.NewRecorder()
	h.handler.ServeHTTP(rr, req)
	return rr
}

func goodCallbackQuery(state string) string {
	return "state=" + url.QueryEscape(state) + "&code=upstream-code"
}

// expectCallbackSuccess sends the correct callback and asserts the 303
// back to the interaction.
func expectCallbackSuccess(t *testing.T, h *callbackHarness, start interactionStart, state string) {
	t.Helper()
	rr := doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(state), start.interactionCk)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("correct callback: status=%d want 303 body=%s", rr.Code, rr.Body.String())
	}
	if got, want := rr.Header().Get("Location"), h.interactionPth+"/"+start.uid; got != want {
		t.Fatalf("correct callback: Location=%q want %q", got, want)
	}
	assertCallbackHeaders(t, rr)
}

// assertCallbackHeaders checks the header set every callback response
// carries, whatever its status.
func assertCallbackHeaders(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if got := rr.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Errorf("Cache-Control=%q want no-store", got)
	}
	if got := rr.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy=%q want no-referrer", got)
	}
	if got := rr.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options=%q want DENY", got)
	}
	if got := rr.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options=%q want nosniff", got)
	}
}

// rejectedReasons returns the reason of every callback_rejected event.
func (h *callbackHarness) rejectedReasons() []string {
	var out []string
	for _, ev := range h.emitter.snapshot() {
		if ev.Name == string(opaudit.InteractionCallbackRejected) {
			out = append(out, fmt.Sprint(ev.Extras["reason"]))
		}
	}
	return out
}

// callbackRow is one row of the coverwise model
//
//	method:      GET | HEAD* | POST*
//	cookie:      valid | absent* | tampered* | other_uid*
//	state_param: match | mismatch* | absent* | duplicated*
//	path_kind:   pending_kind | other_kind*
//	pending:     fresh | expired* | consumed*
//	query_size:  normal | oversize*
//
// generated pairwise with invalid values single-fault (seed 20261121).
// Every factor has one valid value, so the generator yields exactly the
// positive row and one row per invalid value.
type callbackRow struct {
	name       string
	method     string
	cookie     string
	stateParam string
	pathKind   string
	pending    string
	querySize  string
	wantReason string
}

func callbackRows() []callbackRow {
	row := func(name string, mutate func(*callbackRow)) callbackRow {
		r := callbackRow{
			name: name, method: http.MethodGet, cookie: "valid", stateParam: "match",
			pathKind: "pending_kind", pending: "fresh", querySize: "normal",
		}
		mutate(&r)
		return r
	}
	return []callbackRow{
		row("positive", func(*callbackRow) {}),
		row("method_head", func(r *callbackRow) { r.method = http.MethodHead }),
		row("method_post", func(r *callbackRow) { r.method = http.MethodPost }),
		row("cookie_absent", func(r *callbackRow) { r.cookie, r.wantReason = "absent", "missing_binding" }),
		row("cookie_tampered", func(r *callbackRow) { r.cookie, r.wantReason = "tampered", "missing_binding" }),
		row("cookie_other_uid", func(r *callbackRow) { r.cookie, r.wantReason = "other_uid", "state_mismatch" }),
		row("state_mismatch", func(r *callbackRow) { r.stateParam, r.wantReason = "mismatch", "state_mismatch" }),
		row("state_absent", func(r *callbackRow) { r.stateParam, r.wantReason = "absent", "malformed" }),
		row("state_duplicated", func(r *callbackRow) { r.stateParam, r.wantReason = "duplicated", "malformed" }),
		row("path_other_kind", func(r *callbackRow) { r.pathKind, r.wantReason = "other_kind", "kind_mismatch" }),
		row("pending_expired", func(r *callbackRow) { r.pending, r.wantReason = "expired", "expired" }),
		row("pending_consumed", func(r *callbackRow) { r.pending, r.wantReason = "consumed", "no_pending" }),
		row("query_oversize", func(r *callbackRow) { r.querySize, r.wantReason = "oversize", "malformed" }),
	}
}

// rejectionShape is what success criterion 2 compares across rows.
type rejectionShape struct {
	status  int
	body    string
	headers [5]string
}

func shapeOf(rr *httptest.ResponseRecorder) rejectionShape {
	s := rejectionShape{status: rr.Code, body: rr.Body.String()}
	for i, name := range []string{"Content-Type", "Cache-Control", "Referrer-Policy", "X-Frame-Options", "X-Content-Type-Options"} {
		s.headers[i] = rr.Header().Get(name)
	}
	return s
}

// TestCallback_CoverwiseModel drives the 13 generated rows. The ten
// pre-binding rejections answer one identical 400, HEAD and POST one
// identical 405, and every row but consumed leaves the pending callback
// for the correct request that follows.
func TestCallback_CoverwiseModel(t *testing.T) {
	t.Parallel()

	var (
		mu         sync.Mutex
		rejections = map[string]rejectionShape{}
		notAllowed = map[string]rejectionShape{}
	)
	// Cleanup runs after every parallel row has finished.
	t.Cleanup(func() {
		if len(rejections) != 10 || len(notAllowed) != 2 {
			t.Errorf("collected %d rejections and %d 405s, want 10 and 2", len(rejections), len(notAllowed))
			return
		}
		assertIdentical(t, rejections)
		assertIdentical(t, notAllowed)
	})
	for _, row := range callbackRows() {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			rr := runCallbackRow(t, row)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case row.name == "positive":
			case row.method != http.MethodGet:
				notAllowed[row.name] = shapeOf(rr)
			default:
				rejections[row.name] = shapeOf(rr)
			}
		})
	}
}

func assertIdentical(t *testing.T, shapes map[string]rejectionShape) {
	t.Helper()
	var refName string
	var ref rejectionShape
	for name, s := range shapes {
		if refName == "" {
			refName, ref = name, s
			continue
		}
		if s != ref {
			t.Errorf("%s answered %+v, %s answered %+v: want identical", name, s, refName, ref)
		}
	}
}

// runCallbackRow executes one coverwise row and its follow-up.
func runCallbackRow(t *testing.T, row callbackRow) *httptest.ResponseRecorder {
	t.Helper()
	h := newCallbackHarness(t)
	start := startInteractionFlow(t, h.testHarness)
	state := beginRedirect(t, h, start)

	ck := start.interactionCk
	switch row.cookie {
	case "absent":
		ck = nil
	case "tampered":
		// Flip a middle character: a trailing one may sit in padding bits.
		tampered := *ck
		raw := []byte(tampered.Value)
		mid := len(raw) / 2
		if raw[mid] == 'A' {
			raw[mid] = 'B'
		} else {
			raw[mid] = 'A'
		}
		tampered.Value = string(raw)
		ck = &tampered
	case "other_uid":
		other := startInteractionFlow(t, h.testHarness)
		_ = beginRedirect(t, h, other)
		ck = other.interactionCk
	}

	var parts []string
	switch row.stateParam {
	case "match":
		parts = append(parts, "state="+state)
	case "mismatch":
		parts = append(parts, "state="+strings.Repeat("A", 43))
	case "duplicated":
		parts = append(parts, "state="+state, "state="+state)
	}
	parts = append(parts, "code=upstream-code")
	if row.querySize == "oversize" {
		parts = append(parts, "pad="+strings.Repeat("a", 8192))
	}
	kind := callbackKind
	if row.pathKind == "other_kind" {
		kind = "other.test"
	}

	switch row.pending {
	case "expired":
		h.clock.now = h.clock.now.Add(10*time.Minute + time.Second)
	case "consumed":
		expectCallbackSuccess(t, h, start, state)
	}
	callsBefore := h.redirector.callbacks.Load()
	rr := doCallback(h, row.method, kind, strings.Join(parts, "&"), ck)
	assertCallbackHeaders(t, rr)

	switch {
	case row.name == "positive":
		if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != h.interactionPth+"/"+start.uid {
			t.Fatalf("status=%d Location=%q, want 303 to the interaction", rr.Code, rr.Header().Get("Location"))
		}
		if got := h.redirector.callbacks.Load(); got != 1 {
			t.Fatalf("Callback calls=%d want 1", got)
		}
		return rr
	case row.method != http.MethodGet:
		if rr.Code != http.StatusMethodNotAllowed || rr.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("status=%d Allow=%q, want 405 with Allow: GET", rr.Code, rr.Header().Get("Allow"))
		}
		if got := h.rejectedReasons(); len(got) != 0 {
			t.Errorf("audit reasons=%v, want none for a method refusal", got)
		}
	default:
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want 400 body=%s", rr.Code, rr.Body.String())
		}
		if got := h.rejectedReasons(); len(got) != 1 || got[0] != row.wantReason {
			t.Errorf("audit reasons=%v, want [%s]", got, row.wantReason)
		}
	}
	for _, name := range []string{"Location", "Set-Cookie"} {
		if v := rr.Header().Values(name); len(v) != 0 {
			t.Errorf("%s=%v on a rejection", name, v)
		}
	}
	if got := h.redirector.callbacks.Load(); got != callsBefore {
		t.Errorf("a rejected callback reached the Redirector (%d -> %d calls)", callsBefore, got)
	}

	if row.pending == "consumed" {
		return rr
	}
	if row.pending == "expired" {
		h.clock.now = h.clock.now.Add(-(10*time.Minute + time.Second))
	}
	expectCallbackSuccess(t, h, start, state)
	return rr
}

// TestCallback_MalformedQueryRows covers the query shapes outside the
// coverwise model: an invalid percent-escape, a repeated session_state
// and a state with no code, error or response. Each is malformed and
// leaves the pending callback in place.
func TestCallback_MalformedQueryRows(t *testing.T) {
	t.Parallel()

	rows := map[string]func(state string) string{
		"bad_percent_escape":     func(s string) string { return "state=" + s + "&code=x%zz" },
		"duplicated_session":     func(s string) string { return "state=" + s + "&code=x&session_state=a&session_state=b" },
		"no_code_error_response": func(s string) string { return "state=" + s },
	}
	for name, query := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newCallbackHarness(t)
			start := startInteractionFlow(t, h.testHarness)
			state := beginRedirect(t, h, start)

			ref := doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(state), nil)
			rr := doCallback(h, http.MethodGet, callbackKind, query(state), start.interactionCk)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400", rr.Code)
			}
			if shapeOf(rr) != shapeOf(ref) {
				t.Errorf("answered %+v, a missing-cookie rejection answered %+v: want identical", shapeOf(rr), shapeOf(ref))
			}
			if got := h.rejectedReasons(); len(got) != 2 || got[1] != "malformed" {
				t.Errorf("audit reasons=%v, want [missing_binding malformed]", got)
			}
			if got := h.redirector.callbacks.Load(); got != 0 {
				t.Errorf("Callback calls=%d want 0", got)
			}
			expectCallbackSuccess(t, h, start, state)
		})
	}
}

// TestCallback_StoreFault_Is5xxWithoutAudit pins that a backend failure
// on the interaction read is reported as a server fault, never as the
// security event "no pending callback".
func TestCallback_StoreFault_Is5xxWithoutAudit(t *testing.T) {
	t.Parallel()

	h := newCallbackHarness(t)
	start := startInteractionFlow(t, h.testHarness)
	state := beginRedirect(t, h, start)

	h.interactions.failFind.Store(true)
	rr := doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(state), start.interactionCk)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want 500", rr.Code)
	}
	assertCallbackHeaders(t, rr)
	if got := h.rejectedReasons(); len(got) != 0 {
		t.Errorf("audit reasons=%v, want no callback_rejected on a store fault", got)
	}
	h.interactions.failFind.Store(false)
	expectCallbackSuccess(t, h, start, state)
}

// TestCallback_ClaimConflict_Is400 pins that losing the claim CAS is a
// rejection that leaves the pending callback in place.
func TestCallback_ClaimConflict_Is400(t *testing.T) {
	t.Parallel()

	h := newCallbackHarness(t)
	start := startInteractionFlow(t, h.testHarness)
	state := beginRedirect(t, h, start)

	h.interactions.conflictOnce.Store(true)
	rr := doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(state), start.interactionCk)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want 400", rr.Code)
	}
	if got := h.rejectedReasons(); len(got) != 1 || got[0] != "no_pending" {
		t.Errorf("audit reasons=%v, want [no_pending]", got)
	}
	if got := h.redirector.callbacks.Load(); got != 0 {
		t.Errorf("Callback calls=%d want 0", got)
	}
	expectCallbackSuccess(t, h, start, state)
}

// TestCallback_Concurrent_CallsRedirectorOnce sends two identical
// callbacks that both read the record before either claims it. The claim
// CAS lets one through; the Redirector runs once.
func TestCallback_Concurrent_CallsRedirectorOnce(t *testing.T) {
	t.Parallel()

	h := newCallbackHarness(t)
	start := startInteractionFlow(t, h.testHarness)
	state := beginRedirect(t, h, start)

	h.interactions.rendezvous.Store(newRendezvous())
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(state), start.interactionCk).Code
		}()
	}
	wg.Wait()

	if got := h.redirector.callbacks.Load(); got != 1 {
		t.Fatalf("Callback calls=%d want 1", got)
	}
	ok, rejected := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusSeeOther:
			ok++
		case http.StatusBadRequest:
			rejected++
		}
	}
	if ok != 1 || rejected != 1 {
		t.Fatalf("statuses=%v, want one 303 and one 400", codes)
	}
}

// TestCallback_QueryValuesStayOutOfLogsAndAudit sends recognisable query
// values through a rejection, a server fault and a denial, and checks
// none reaches the response body, the log or the audit stream.
func TestCallback_QueryValuesStayOutOfLogsAndAudit(t *testing.T) {
	t.Parallel()

	const (
		secretState = "SECRETSTATEVALUESECRETSTATEVALUESECRETSTAT"
		secretCode  = "SECRET-CODE-VALUE"
		secretDesc  = "SECRET-DESCRIPTION-VALUE"
	)
	h := newCallbackHarness(t)
	h.redirector.callbackErr = op.ErrFactorDenied
	start := startInteractionFlow(t, h.testHarness)
	state := beginRedirect(t, h, start)

	var bodies []string
	send := func(query string) {
		rr := doCallback(h, http.MethodGet, callbackKind, query, start.interactionCk)
		bodies = append(bodies, rr.Body.String(), rr.Header().Get("Location"))
	}
	send("state=" + secretState + "&code=" + secretCode + "&error_description=" + secretDesc)
	h.interactions.failFind.Store(true)
	send("state=" + state + "&code=" + secretCode)
	h.interactions.failFind.Store(false)
	send("state=" + state + "&error=access_denied&error_description=" + secretDesc)

	recorded := fmt.Sprintf("%+v", h.emitter.snapshot()) + h.logs.String() + strings.Join(bodies, "\n")
	for _, secret := range []string{secretState, secretCode, secretDesc, state} {
		if strings.Contains(recorded, secret) {
			t.Errorf("query value %q reached the response, log or audit stream", secret)
		}
	}
}

// TestCallback_KindRecordedOnlyWhenConfigured pins that the audit record
// carries the path kind only when it names a configured kind.
func TestCallback_KindRecordedOnlyWhenConfigured(t *testing.T) {
	t.Parallel()

	h := newCallbackHarness(t)
	start := startInteractionFlow(t, h.testHarness)
	_ = beginRedirect(t, h, start)

	_ = doCallback(h, http.MethodGet, callbackKind, "state=x&code=y", start.interactionCk)
	_ = doCallback(h, http.MethodGet, "attacker.text", "state=x&code=y", start.interactionCk)
	var kinds []any
	for _, ev := range h.emitter.snapshot() {
		if ev.Name != string(opaudit.InteractionCallbackRejected) {
			continue
		}
		kinds = append(kinds, ev.Extras["kind"])
		if ev.Level != audit.LevelWarn {
			t.Errorf("level=%v, want warn", ev.Level)
		}
	}
	if len(kinds) != 2 || kinds[0] != callbackKind || kinds[1] != nil {
		t.Fatalf("recorded kinds=%v, want [%s <nil>]", kinds, callbackKind)
	}
}

// TestCallback_FactorDenied_RedirectsAccessDenied pins that a Redirector
// returning ErrFactorDenied ends the authorization at the client with
// access_denied, without reflecting the upstream description.
func TestCallback_FactorDenied_RedirectsAccessDenied(t *testing.T) {
	t.Parallel()

	h := newCallbackHarness(t)
	h.redirector.callbackErr = op.ErrFactorDenied
	start := startInteractionFlow(t, h.testHarness)
	state := beginRedirect(t, h, start)

	rr := doCallback(h, http.MethodGet, callbackKind,
		"state="+state+"&error=access_denied&error_description=upstream-said-no", start.interactionCk)
	if rr.Code < 300 || rr.Code >= 400 {
		t.Fatalf("status=%d want an RP redirect body=%s", rr.Code, rr.Body.String())
	}
	assertCallbackHeaders(t, rr)
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != start.requestRedirect {
		t.Errorf("redirect target=%q want %q", got, start.requestRedirect)
	}
	q := loc.Query()
	if q.Get("error") != "access_denied" || q.Get("state") != start.requestState {
		t.Errorf("RP query=%v, want error=access_denied and state=%s", q, start.requestState)
	}
	if strings.Contains(rr.Header().Get("Location"), "upstream-said-no") {
		t.Error("the upstream error_description was reflected to the client")
	}
	if got := h.redirector.callbacks.Load(); got != 1 {
		t.Errorf("Callback calls=%d want 1", got)
	}
}

// TestCallback_FactorAbort_IsFixedFailurePage pins that a post-binding
// abort answers on the callback response with the callback header set.
func TestCallback_FactorAbort_IsFixedFailurePage(t *testing.T) {
	t.Parallel()

	h := newCallbackHarness(t)
	h.redirector.callbackErr = op.ErrFactorAbort
	start := startInteractionFlow(t, h.testHarness)
	state := beginRedirect(t, h, start)

	rr := doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(state), start.interactionCk)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want 400 body=%s", rr.Code, rr.Body.String())
	}
	assertCallbackHeaders(t, rr)
	if v := rr.Header().Get("Location"); v != "" {
		t.Errorf("Location=%q on a failure page", v)
	}
	if got := h.rejectedReasons(); len(got) != 0 {
		t.Errorf("audit reasons=%v, want none after binding", got)
	}
	replay := doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(state), start.interactionCk)
	if replay.Code != http.StatusBadRequest || h.redirector.callbacks.Load() != 1 {
		t.Errorf("replay status=%d calls=%d, want 400 and no second Callback", replay.Code, h.redirector.callbacks.Load())
	}
}
