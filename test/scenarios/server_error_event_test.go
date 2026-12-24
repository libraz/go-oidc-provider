package scenarios_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// storeFaultText is what the failing store says. It must reach neither the
// client nor the audit stream.
const storeFaultText = "dial tcp 10.1.2.3:5432: password authentication failed"

// faultStore is an in-memory store whose named calls can be made to fail.
type faultStore struct {
	*inmem.Store
	faults *storeFaults
}

type storeFaults struct {
	mu   sync.Mutex
	call string
	skip int
	err  error
	// said is the text of the last fault a call answered with.
	said string
	// answered counts those faults.
	answered int
}

// arm makes call fail with err from now on; every other call works.
func (f *storeFaults) arm(call string, err error) { f.armAfter(0, call, err) }

// armAfter is arm for the calls that follow the next skip ones.
func (f *storeFaults) armAfter(skip int, call string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.call, f.skip, f.err = call, skip, err
}

func (f *storeFaults) check(call string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.call != call {
		return nil
	}
	if f.skip > 0 {
		f.skip--
		return nil
	}
	if f.err != nil {
		f.said = f.err.Error()
		f.answered++
	}
	return f.err
}

// told is the last fault a call answered with, empty when none did, and how
// many calls answered with one.
func (f *storeFaults) told() (string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.said, f.answered
}

// lockedBuffer is a log sink several goroutines may write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (s faultStore) Clients() store.ClientStore {
	return faultClients{s.Store.Clients(), s.faults}
}

func (s faultStore) PushedAuthRequests() store.PushedAuthRequestStore {
	return faultPARs{s.Store.PushedAuthRequests(), s.faults}
}

func (s faultStore) DeviceCodes() store.DeviceCodeStore {
	return faultDeviceCodes{s.Store.DeviceCodes(), s.faults}
}

func (s faultStore) CIBARequests() store.CIBARequestStore {
	return faultCIBARequests{s.Store.CIBARequests(), s.faults}
}

func (s faultStore) ConsumedJTIs() store.ConsumedJTIStore {
	return faultJTIs{s.Store.ConsumedJTIs(), s.faults}
}

func (s faultStore) Grants() store.GrantStore {
	return faultGrants{s.Store.Grants().(store.GrantClientLister), s.faults}
}

func (s faultStore) RefreshTokens() store.RefreshTokenStore {
	return faultRefreshTokens{s.Store.RefreshTokens().(refreshBackend), s.faults}
}

func (s faultStore) SSFStreams() store.SSFStreamStore {
	return faultStreams{s.Store.SSFStreams(), s.faults}
}

func (s faultStore) Interactions() store.InteractionStore {
	return faultInteractions{s.Store.Interactions().(store.InteractionStoreCAS), s.faults}
}

func (s faultStore) Sessions() store.SessionStore {
	return faultSessions{s.Store.Sessions(), s.faults}
}

func (s faultStore) AuthorizationCodes() store.AuthorizationCodeStore {
	return faultCodes{s.Store.AuthorizationCodes(), s.faults}
}

func (s faultStore) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return faultOpaqueTokens{s.Store.OpaqueAccessTokens(), s.faults}
}

func (s faultStore) GrantRevocations() store.GrantRevocationStore {
	return faultRevocations{s.Store.GrantRevocations().(revocationBackend), s.faults}
}

func (s faultStore) BeginTx(ctx context.Context) (store.Tx, error) {
	if err := s.faults.check("tx.begin"); err != nil {
		return nil, err
	}
	tx, err := s.Store.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return faultTx{tx, s.faults}, nil
}

type faultCodes struct {
	store.AuthorizationCodeStore
	faults *storeFaults
}

func (s faultCodes) Consume(ctx context.Context, id string) (*store.AuthorizationCode, error) {
	if err := s.faults.check("code.consume"); err != nil {
		return nil, err
	}
	return s.AuthorizationCodeStore.Consume(ctx, id)
}

type faultOpaqueTokens struct {
	store.OpaqueAccessTokenStore
	faults *storeFaults
}

func (s faultOpaqueTokens) Save(ctx context.Context, tok *store.OpaqueAccessToken) error {
	if err := s.faults.check("opaque.save"); err != nil {
		return err
	}
	return s.OpaqueAccessTokenStore.Save(ctx, tok)
}

func (s faultOpaqueTokens) RevokeByID(ctx context.Context, id string) error {
	if err := s.faults.check("opaque.revoke"); err != nil {
		return err
	}
	return s.OpaqueAccessTokenStore.RevokeByID(ctx, id)
}

func (s faultOpaqueTokens) RevokeByGrant(ctx context.Context, grantID string) (int, error) {
	if err := s.faults.check("opaque.cascade"); err != nil {
		return 0, err
	}
	return s.OpaqueAccessTokenStore.RevokeByGrant(ctx, grantID)
}

func (s faultOpaqueTokens) Find(ctx context.Context, id string) (*store.OpaqueAccessToken, error) {
	if err := s.faults.check("opaque.find"); err != nil {
		return nil, err
	}
	return s.OpaqueAccessTokenStore.Find(ctx, id)
}

type revocationBackend interface {
	store.GrantRevocationStore
	store.IssuanceRevocationChecker
}

type faultRevocations struct {
	revocationBackend
	faults *storeFaults
}

func (s faultRevocations) IsRevoked(ctx context.Context, grantID, jti string, iat time.Time) (bool, error) {
	if err := s.faults.check("closure.read"); err != nil {
		return false, err
	}
	return s.revocationBackend.IsRevoked(ctx, grantID, jti, iat)
}

func (s faultRevocations) RevokeJTI(ctx context.Context, r store.RevokedJTI) error {
	if err := s.faults.check("closure.write"); err != nil {
		return err
	}
	return s.revocationBackend.RevokeJTI(ctx, r)
}

func (s faultRevocations) IsIssuanceRevoked(ctx context.Context, grantID string, issuedAt time.Time) (bool, error) {
	if err := s.faults.check("closure.check"); err != nil {
		return false, err
	}
	return s.revocationBackend.IsIssuanceRevoked(ctx, grantID, issuedAt)
}

type faultInteractions struct {
	store.InteractionStoreCAS
	faults *storeFaults
}

func (s faultInteractions) Find(ctx context.Context, id string) (*store.Interaction, error) {
	if err := s.faults.check("interaction.find"); err != nil {
		return nil, err
	}
	return s.InteractionStoreCAS.Find(ctx, id)
}

func (s faultInteractions) Save(ctx context.Context, i *store.Interaction) error {
	if err := s.faults.check("interaction.save"); err != nil {
		return err
	}
	return s.InteractionStoreCAS.Save(ctx, i)
}

func (s faultInteractions) CompareAndSwap(ctx context.Context, previous, next *store.Interaction) error {
	if err := s.faults.check("interaction.swap"); err != nil {
		return err
	}
	return s.InteractionStoreCAS.CompareAndSwap(ctx, previous, next)
}

type faultSessions struct {
	store.SessionStore
	faults *storeFaults
}

func (s faultSessions) Find(ctx context.Context, id string) (*store.Session, error) {
	if err := s.faults.check("session.find"); err != nil {
		return nil, err
	}
	return s.SessionStore.Find(ctx, id)
}

func (s faultSessions) Save(ctx context.Context, session *store.Session) error {
	if err := s.faults.check("session.save"); err != nil {
		return err
	}
	return s.SessionStore.Save(ctx, session)
}

type faultTx struct {
	store.Tx
	faults *storeFaults
}

func (t faultTx) RefreshTokens() store.RefreshTokenStore {
	return faultRefreshTokens{t.Tx.RefreshTokens().(refreshBackend), t.faults}
}

func (t faultTx) Commit() error {
	if err := t.faults.check("tx.commit"); err != nil {
		return errors.Join(err, t.Rollback())
	}
	return t.Tx.Commit()
}

type faultUsers struct {
	store.UserStore
	faults *storeFaults
}

func (s faultUsers) FindBySubject(ctx context.Context, sub string) (*store.User, error) {
	if err := s.faults.check("user.find"); err != nil {
		return nil, err
	}
	return s.UserStore.FindBySubject(ctx, sub)
}

type faultGrants struct {
	store.GrantClientLister
	faults *storeFaults
}

func (s faultGrants) Find(ctx context.Context, id string) (*store.Grant, error) {
	if err := s.faults.check("grant.find"); err != nil {
		return nil, err
	}
	return s.GrantClientLister.Find(ctx, id)
}

type refreshBackend interface {
	store.RefreshTokenStore
	store.RefreshRetryResponseStore
}

type faultRefreshTokens struct {
	refreshBackend
	faults *storeFaults
}

func (s faultRefreshTokens) Find(ctx context.Context, id string) (*store.RefreshToken, error) {
	if err := s.faults.check("refresh.find"); err != nil {
		return nil, err
	}
	return s.refreshBackend.Find(ctx, id)
}

func (s faultRefreshTokens) SaveRotationWithRetry(ctx context.Context, successor *store.RefreshToken, sealed []byte) error {
	if err := s.faults.check("refresh.rotate"); err != nil {
		return err
	}
	return s.refreshBackend.SaveRotationWithRetry(ctx, successor, sealed)
}

type faultStreams struct {
	store.SSFStreamStore
	faults *storeFaults
}

func (s faultStreams) Create(ctx context.Context, stream *store.SSFStream) error {
	if err := s.faults.check("stream.create"); err != nil {
		return err
	}
	return s.SSFStreamStore.Create(ctx, stream)
}

type faultClients struct {
	store.ClientStore
	faults *storeFaults
}

func (s faultClients) GetClient(ctx context.Context, id string) (*store.Client, error) {
	if err := s.faults.check("client.get"); err != nil {
		return nil, err
	}
	return s.ClientStore.GetClient(ctx, id)
}

type faultPARs struct {
	store.PushedAuthRequestStore
	faults *storeFaults
}

func (s faultPARs) Save(ctx context.Context, r *store.PushedAuthRequest) error {
	if err := s.faults.check("par.save"); err != nil {
		return err
	}
	return s.PushedAuthRequestStore.Save(ctx, r)
}

type faultDeviceCodes struct {
	store.DeviceCodeStore
	faults *storeFaults
}

func (s faultDeviceCodes) FindByDeviceCode(ctx context.Context, id string) (*store.DeviceCode, error) {
	if err := s.faults.check("device.find"); err != nil {
		return nil, err
	}
	return s.DeviceCodeStore.FindByDeviceCode(ctx, id)
}

func (s faultDeviceCodes) Consume(ctx context.Context, id string) (*store.DeviceCode, error) {
	if err := s.faults.check("device.consume"); err != nil {
		return nil, err
	}
	return s.DeviceCodeStore.Consume(ctx, id)
}

func (s faultDeviceCodes) Save(ctx context.Context, r *store.DeviceCode) error {
	if err := s.faults.check("device.save"); err != nil {
		return err
	}
	return s.DeviceCodeStore.Save(ctx, r)
}

type faultCIBARequests struct {
	store.CIBARequestStore
	faults *storeFaults
}

func (s faultCIBARequests) Consume(ctx context.Context, id string) (*store.CIBARequest, error) {
	if err := s.faults.check("ciba.consume"); err != nil {
		return nil, err
	}
	return s.CIBARequestStore.Consume(ctx, id)
}

func (s faultCIBARequests) Save(ctx context.Context, r *store.CIBARequest) error {
	if err := s.faults.check("ciba.save"); err != nil {
		return err
	}
	return s.CIBARequestStore.Save(ctx, r)
}

type faultJTIs struct {
	store.ConsumedJTIStore
	faults *storeFaults
}

func (s faultJTIs) Mark(ctx context.Context, jti string, expiresAt time.Time) error {
	if err := s.faults.check("jti.mark"); err != nil {
		return err
	}
	return s.ConsumedJTIStore.Mark(ctx, jti, expiresAt)
}

// serverErrorFixture is a provider over a [faultStore] with one confidential
// client and a captured audit stream.
type serverErrorFixture struct {
	tk     *testkit.Provider
	faults *storeFaults
	events *scenariokit.AuditCapture
	client *store.Client
	// operational is what the provider wrote to its WithLogger logger.
	operational *lockedBuffer
}

const serverErrorSecret = "server-error-secret"

func newServerErrorFixture(t *testing.T, opts ...op.Option) *serverErrorFixture {
	t.Helper()
	backing, faults, events := inmem.New(), &storeFaults{}, scenariokit.NewAuditCapture()
	operational := &lockedBuffer{}
	// The cause of a fault the audit stream reports is in the operational
	// log, once for each fault however many events it raises.
	t.Cleanup(func() {
		said, answered := faults.told()
		if said == "" || len(events.EventsByName(string(audit.EndpointServerError))) == 0 {
			return
		}
		if lines := linesWith(operational.String(), said); lines < 1 || lines > answered {
			t.Errorf("%d log lines name the cause %q of %d faults: %s", lines, said, answered, operational.String())
		}
	})
	opts = append([]op.Option{
		op.WithStore(faultStore{backing, faults}),
		op.WithUserStore(faultUsers{backing.Users(), faults}),
		op.WithAuditLogger(events.Logger()),
		op.WithLogger(slog.New(slog.NewTextHandler(operational, nil))),
	}, opts...)
	tk := testkit.NewProvider(t, testkit.WithOptions(opts...))
	tk.Store = backing
	backing.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject})
	hash, err := op.HashClientSecret(serverErrorSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	client := tk.RegisterClient(t, testkit.ClientFixture{
		ID:                      "server-error-rp",
		SecretHash:              hash,
		RedirectURIs:            []string{"https://rp.example/cb"},
		Scopes:                  []string{"openid", "offline_access", "ssf.manage"},
		Resources:               []string{txTargetAud},
		TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{
			"authorization_code", "refresh_token", "client_credentials",
			"urn:ietf:params:oauth:grant-type:device_code", cibaURNGrant,
			txGrantType, faultGrantType,
		},
	})
	return &serverErrorFixture{tk: tk, faults: faults, events: events, operational: operational, client: client}
}

func linesWith(log, text string) int {
	lines := 0
	for line := range strings.Lines(log) {
		if strings.Contains(line, text) {
			lines++
		}
	}
	return lines
}

// post sends form to path under the client's credentials.
func (f *serverErrorFixture) post(t *testing.T, path string, form url.Values, header http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.tk.Server.URL+"/oidc"+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(f.client.ID, serverErrorSecret)
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

// requireAnswer posts form to path and compares the whole answer.
func (f *serverErrorFixture) requireAnswer(t *testing.T, path string, form url.Values, wantStatus int, wantBody string) {
	t.Helper()
	resp := f.post(t, path, form, nil)
	defer resp.Body.Close()
	requireWire(t, resp, wantStatus, wantBody)
}

// requireWire compares the whole answer; the audit event must not change it.
func requireWire(t *testing.T, resp *http.Response, wantStatus int, wantBody string) {
	t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != wantStatus || string(raw) != wantBody {
		t.Errorf("answer = %d %q\nwant     %d %q", resp.StatusCode, raw, wantStatus, wantBody)
	}
}

// requireServerErrorEvent asserts that exactly one endpoint.server_error
// event was raised, that it names the failure and that it carries nothing
// else.
func requireServerErrorEvent(t *testing.T, events *scenariokit.AuditCapture, endpoint, stage, clientID string, retryable bool) {
	t.Helper()
	requireServerErrorFields(t, events, endpoint, stage, clientID, retryable)
	requireNoFaultText(t, events)
}

// requireServerErrorFields is [requireServerErrorEvent] beside an event that
// carries the store's error text itself.
func requireServerErrorFields(t *testing.T, events *scenariokit.AuditCapture, endpoint, stage, clientID string, retryable bool) {
	t.Helper()
	got := events.EventsByName(string(audit.EndpointServerError))
	if len(got) != 1 {
		t.Fatalf("%d %s events, want 1: %+v", len(got), audit.EndpointServerError, got)
	}
	if got[0].Level != slog.LevelError {
		t.Errorf("level=%v want error", got[0].Level)
	}
	extras, client := map[string]string{}, ""
	for _, a := range got[0].Attrs {
		switch a.Key {
		case "client_id":
			client = a.Value.String()
		case "extras":
			for _, extra := range a.Value.Group() {
				extras[extra.Key] = extra.Value.String()
			}
		}
	}
	if client != clientID {
		t.Errorf("client_id=%q want %q", client, clientID)
	}
	want := map[string]string{"endpoint": endpoint, "failure_stage": stage, "retryable": strconv.FormatBool(retryable)}
	if !maps.Equal(extras, want) {
		t.Errorf("extras=%v want %v", extras, want)
	}
}

// requireNoFaultText asserts that no event repeats what the store said.
func requireNoFaultText(t *testing.T, events *scenariokit.AuditCapture) {
	t.Helper()
	for _, ev := range events.Events() {
		if text := fmt.Sprintf("%v", ev); strings.Contains(text, storeFaultText) {
			t.Errorf("an event repeats the store's error: %s", text)
		}
	}
}

// requireOwnEvent asserts that the event that names the failure in its own
// terms was raised once beside endpoint.server_error, with reason when it
// carries one.
func requireOwnEvent(t *testing.T, events *scenariokit.AuditCapture, own audit.Event, reason string) {
	t.Helper()
	got := events.EventsByName(string(own))
	if len(got) != 1 {
		t.Fatalf("%d %s events, want 1", len(got), own)
	}
	if text := fmt.Sprintf("%v", got[0]); !strings.Contains(text, reason) {
		t.Errorf("%s = %s, want reason %q", own, text, reason)
	}
}

// TestServerErrorEvent_InitiationEndpoints fails the write each request-
// initiating endpoint ends in.
func TestServerErrorEvent_InitiationEndpoints(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, call, path, endpoint, stage, body string
		opts                                    []op.Option
		form                                    url.Values
	}{
		{
			name: "par", call: "par.save", path: "/par", endpoint: "par", stage: "pushed_request_save",
			body: `{"error":"server_error","error_description":"could not persist pushed authorization request"}`,
			opts: []op.Option{op.WithFeature(feature.PAR)},
			form: url.Values{
				"response_type": {"code"}, "redirect_uri": {"https://rp.example/cb"}, "scope": {"openid"},
				"state": {"s"}, "nonce": {"n"}, "code_challenge_method": {"S256"},
				"code_challenge": {scenariokit.NewPKCEPair(strings.Repeat("v", 43)).Challenge},
			},
		},
		{
			name: "device authorization", call: "device.save", path: "/device_authorization",
			endpoint: "device_authorization", stage: "device_code_save",
			body: `{"error":"server_error","error_description":"could not persist device-code record"}`,
			opts: []op.Option{op.WithDeviceCodeGrant(op.DeviceCodeGrant{})},
			form: url.Values{"scope": {"openid"}},
		},
		{
			name: "backchannel authentication", call: "ciba.save", path: "/bc-authorize",
			endpoint: "backchannel_authentication", stage: "ciba_request_save",
			body: `{"error":"server_error","error_description":"could not persist ciba request"}`,
			opts: []op.Option{op.WithCIBAGrant(op.CIBAGrant{HintResolver: cibaHintResolver{}})},
			form: url.Values{"scope": {"openid"}, "login_hint": {cibaKnownLoginHint}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, tc.opts...)
			f.faults.arm(tc.call, errors.New(storeFaultText))
			f.requireAnswer(t, tc.path, tc.form, http.StatusInternalServerError, tc.body)
			requireServerErrorEvent(t, f.events, tc.endpoint, tc.stage, f.client.ID, true)
		})
	}
}

// TestServerErrorEvent_DPoPReplayStore fails the replay mark of a valid
// proof at every form endpoint that takes one.
func TestServerErrorEvent_DPoPReplayStore(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ path, endpoint, grant string }{
		{"/par", "par", ""},
		{"/device_authorization", "device_authorization", ""},
		{"/bc-authorize", "backchannel_authentication", ""},
		{"/token", "token", "client_credentials"},
	} {
		t.Run(tc.endpoint, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t,
				op.WithFeature(feature.PAR), op.WithFeature(feature.DPoP),
				op.WithDeviceCodeGrant(op.DeviceCodeGrant{}),
				op.WithCIBAGrant(op.CIBAGrant{HintResolver: cibaHintResolver{}}),
				scenariokit.WithClientCredentials(),
			)
			f.faults.arm("jti.mark", errors.New(storeFaultText))
			proof := makeDPoPProof(t, newDPoPKey(t), dpopProofOpts{
				htu: f.tk.Issuer + "/oidc" + tc.path, iat: time.Now(),
			})
			form := url.Values{"scope": {"openid"}}
			if tc.grant != "" {
				form.Set("grant_type", tc.grant)
			}
			resp := f.post(t, tc.path, form, http.Header{"Dpop": {proof}})
			defer resp.Body.Close()
			requireWire(t, resp, http.StatusInternalServerError, `{"error":"server_error"}`)
			requireServerErrorEvent(t, f.events, tc.endpoint, "dpop_proof_check", f.client.ID, true)
		})
	}
}

// TestServerErrorEvent_ClientAuthentication fails the client lookup. Nothing
// proved which client is behind the request, so the event names none.
func TestServerErrorEvent_ClientAuthentication(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		path, endpoint string
		own            audit.Event
	}{
		{path: "/par", endpoint: "par", own: audit.ClientAuthnFailure},
		{path: "/token", endpoint: "token", own: audit.ClientAuthnFailure},
		{path: "/introspect", endpoint: "introspection"},
		{path: "/revoke", endpoint: "revocation"},
		{path: "/device_authorization", endpoint: "device_authorization", own: audit.ClientAuthnFailure},
		{path: "/bc-authorize", endpoint: "backchannel_authentication", own: audit.ClientAuthnFailure},
	} {
		t.Run(tc.endpoint, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t,
				op.WithFeature(feature.PAR), op.WithFeature(feature.Introspect), op.WithFeature(feature.Revoke),
				op.WithDeviceCodeGrant(op.DeviceCodeGrant{}),
				op.WithCIBAGrant(op.CIBAGrant{HintResolver: cibaHintResolver{}}),
				scenariokit.WithClientCredentials(),
			)
			f.faults.arm("client.get", errors.New(storeFaultText))
			form := url.Values{"grant_type": {"client_credentials"}, "token": {"any"}}
			f.requireAnswer(t, tc.path, form, http.StatusInternalServerError, `{"error":"server_error"}`)
			requireServerErrorEvent(t, f.events, tc.endpoint, "client_authentication", "", true)
			if tc.own != "" {
				requireOwnEvent(t, f.events, tc.own, "")
			}
		})
	}
}

// codeFlow signs the default user in and returns the authorization code.
func (f *serverErrorFixture) codeFlow(t *testing.T, scope string) string {
	t.Helper()
	flow := scenariokit.RunCodeFlow(t, f.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: f.client.ID, RedirectURI: f.client.RedirectURIs[0], Scope: scope, PKCE: scenariokit.NewPKCEPair(""),
	})
	if flow.Code == "" {
		t.Fatalf("authorize callback missing code: %+v", flow)
	}
	return flow.Code
}

// codeForm is the /token request that redeems code.
func (f *serverErrorFixture) codeForm(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.client.RedirectURIs[0]},
		"code_verifier": {scenariokit.DefaultPKCEVerifier},
	}
}

// token sends form to /token and returns the tokens of the answer.
func (f *serverErrorFixture) token(t *testing.T, form url.Values) scenariokit.TokenResponse {
	t.Helper()
	resp := f.post(t, "/token", form, nil)
	defer resp.Body.Close()
	body := scenariokit.DecodeJSON(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/token = %d %v, want 200", resp.StatusCode, body)
	}
	out := scenariokit.TokenResponse{Raw: body}
	out.AccessToken, _ = body["access_token"].(string)
	out.RefreshToken, _ = body["refresh_token"].(string)
	return out
}

// get sends a GET to path with the given Authorization header.
func (f *serverErrorFixture) get(t *testing.T, path, authorization string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.tk.Server.URL+"/oidc"+path, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

// TestServerErrorEvent_TokenEndpoint fails one store call per grant type.
// Whether the client may present its credential again depends on how far the
// redemption got.
func TestServerErrorEvent_TokenEndpoint(t *testing.T) {
	t.Parallel()

	refreshForm := func(t *testing.T, f *serverErrorFixture) url.Values {
		t.Helper()
		first := f.token(t, f.codeForm(f.codeFlow(t, "openid offline_access")))
		if first.RefreshToken == "" {
			t.Fatalf("no refresh token: %v", first.Raw)
		}
		return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}}
	}
	for _, tc := range []struct {
		name, call, stage string
		err               error
		retryable         bool
		form              func(*testing.T, *serverErrorFixture) url.Values
	}{
		{
			name: "authorization code, after the code is spent", call: "user.find", stage: "user_lookup",
			form: func(t *testing.T, f *serverErrorFixture) url.Values {
				t.Helper()
				return f.codeForm(f.codeFlow(t, "openid"))
			},
		},
		{
			name: "device code lookup", call: "device.find", stage: "device_code_lookup", retryable: true,
			form: func(*testing.T, *serverErrorFixture) url.Values {
				return url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {"any"}}
			},
		},
		{name: "refresh token lookup", call: "refresh.find", stage: "refresh_token_lookup", retryable: true, form: refreshForm},
		{name: "refresh transaction does not open", call: "tx.begin", stage: "refresh_transaction", retryable: true, form: refreshForm},
		{name: "refresh transaction does not commit", call: "tx.commit", stage: "refresh_transaction", form: refreshForm},
		{
			name: "refresh transaction loses every commit race", call: "tx.commit", stage: "refresh_transaction",
			err: store.ErrConflict, retryable: true, form: refreshForm,
		},
		{name: "refresh rolls back", call: "refresh.rotate", stage: "refresh_token_issue", retryable: true, form: refreshForm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, op.WithDeviceCodeGrant(op.DeviceCodeGrant{}))
			form := tc.form(t, f)
			cause, status := errors.New(storeFaultText), http.StatusInternalServerError
			if tc.err != nil {
				cause, status = tc.err, http.StatusServiceUnavailable
			}
			f.faults.arm(tc.call, cause)
			f.requireAnswer(t, "/token", form, status, `{"error":"server_error"}`)
			requireServerErrorEvent(t, f.events, "token", tc.stage, f.client.ID, tc.retryable)

			f.faults.arm("", nil)
			resp := f.post(t, "/token", form, nil)
			defer resp.Body.Close()
			if served := resp.StatusCode == http.StatusOK; tc.call != "device.find" && tc.retryable && !served {
				t.Errorf("the repeated request = %d, but the event called it retryable", resp.StatusCode)
			}
		})
	}
}

// TestServerErrorEvent_TokenEndpointSigner makes the signer of a redeemed
// code refuse.
func TestServerErrorEvent_TokenEndpointSigner(t *testing.T) {
	t.Parallel()

	signer := newExternalSigner(t, op.AlgES256)
	f := newServerErrorFixture(t, op.WithKeyset(op.Keyset{{KeyID: "external", Signer: signer}}))
	form := f.codeForm(f.codeFlow(t, "openid"))
	signer.deny(errors.New(storeFaultText))
	f.requireAnswer(t, "/token", form, http.StatusInternalServerError, `{"error":"server_error"}`)
	requireServerErrorEvent(t, f.events, "token", "access_token_issue", f.client.ID, false)
}

// failingLogoutUI returns templates that pass the checks of op.New, where the
// title is sample data, and fail on a request.
func failingLogoutUI() op.LogoutUI {
	return op.LogoutUI{
		ConfirmTemplate: template.Must(template.New("confirm").Parse(
			`{{if ne .Title "Title"}}{{slice .Title 9999}}{{end}}` +
				`{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}`,
		)),
		SignedOutTemplate: template.Must(template.New("signed-out").Parse(`signed out`)),
	}
}

// TestServerErrorEvent_BearerAndLogoutEndpoints fails one step of each
// endpoint an access token or a browser reaches.
func TestServerErrorEvent_BearerAndLogoutEndpoints(t *testing.T) {
	t.Parallel()

	const plain = "internal server error\n"
	accessToken := func(t *testing.T, f *serverErrorFixture) string {
		t.Helper()
		return f.token(t, f.codeForm(f.codeFlow(t, "openid"))).AccessToken
	}

	t.Run("userinfo", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t)
		bearer := "Bearer " + accessToken(t, f)
		f.faults.arm("user.find", errors.New(storeFaultText))
		resp := f.get(t, "/userinfo", bearer)
		defer resp.Body.Close()
		requireWire(t, resp, http.StatusInternalServerError, plain)
		requireServerErrorEvent(t, f.events, "userinfo", "user_lookup", f.client.ID, true)
	})

	t.Run("introspection", func(t *testing.T) {
		t.Parallel()

		signer := newExternalSigner(t, op.AlgES256)
		f := newServerErrorFixture(t, op.WithFeature(feature.Introspect),
			op.WithKeyset(op.Keyset{{KeyID: "external", Signer: signer}}))
		token := accessToken(t, f)
		signer.deny(errors.New(storeFaultText))
		resp := f.post(t, "/introspect", url.Values{"token": {token}}, http.Header{"Accept": {jintJWTAccept}})
		defer resp.Body.Close()
		requireWire(t, resp, http.StatusInternalServerError, `{"error":"server_error"}`)
		requireServerErrorEvent(t, f.events, "introspection", "response_sign", f.client.ID, true)
	})

	t.Run("grant management", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t, op.WithGrantManagement(op.GrantManagement{
			Actions: []op.GrantManagementAction{op.GrantActionQuery},
		}))
		f.faults.arm("grant.find", errors.New(storeFaultText))
		req := &http.Request{Header: http.Header{}}
		req.SetBasicAuth(f.client.ID, serverErrorSecret)
		resp := f.get(t, "/grant_management/some-grant", req.Header.Get("Authorization"))
		defer resp.Body.Close()
		requireWire(t, resp,
			http.StatusInternalServerError, `{"error":"server_error","error_description":"could not resolve grant"}`)
		requireServerErrorEvent(t, f.events, "grant_management", "grant_lookup", f.client.ID, true)
	})

	t.Run("shared signals", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t, scenariokit.WithClientCredentials(), op.WithSharedSignals())
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := f.tk.OP.Shutdown(ctx); err != nil {
				t.Errorf("Shutdown: %v", err)
			}
		})
		token := f.token(t, url.Values{"grant_type": {"client_credentials"}, "scope": {"ssf.manage"}}).AccessToken
		f.faults.arm("stream.create", errors.New(storeFaultText))
		status, _, raw := ssfReq(t, f.tk, http.MethodPost, "/oidc/ssf/streams", &token, map[string]any{
			"delivery": map[string]any{"method": "urn:ietf:rfc:8936"},
		})
		if want := `{"error":"server_error"}`; status != http.StatusInternalServerError || string(raw) != want {
			t.Errorf("answer = %d %q, want 500 %q", status, raw, want)
		}
		requireServerErrorEvent(t, f.events, "shared_signals", "ssf_stream_save", f.client.ID, true)
	})

	t.Run("end session", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t, op.WithLogoutUI(failingLogoutUI()))
		resp := f.get(t, "/end_session", "")
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusInternalServerError || strings.Contains(string(raw), "slice") {
			t.Errorf("answer = %d %q, want 500 without the template's error", resp.StatusCode, raw)
		}
		requireServerErrorEvent(t, f.events, "end_session", "page_render", "", true)
	})
}
