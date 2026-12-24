package scenarios_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

const (
	keyFetchFaultText = "connection refused by the key host"
	// A literal public address passes the deny-list; the transport under
	// test answers before anything is dialled.
	keyFetchURL = "https://93.184.215.14/jwks"
)

// failingTransport reaches no host: every request fails or panics.
type failingTransport struct{ panics bool }

func (t failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	if t.panics {
		panic(keyFetchFaultText)
	}
	return nil, errors.New(keyFetchFaultText)
}

// signUnderUnknownKey signs claims with a key no client registered.
func signUnderUnknownKey(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: key},
		(&josev4.SignerOptions{}).WithType(josev4.ContentType(typ)).WithHeader("kid", "rp-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// keyFetchPath is a request that needs the keys behind a client's jwks_uri.
type keyFetchPath struct {
	endpoint, stage string
	// refused is the status when the client's host fails, faulted the one
	// when the embedder's transport panics.
	refused, faulted int
	// unnamed reports that endpoint.server_error names no client here: the
	// request failed before it proved which one sent it.
	unnamed bool
	send    func(t *testing.T, f *serverErrorFixture) *http.Response
}

func keyFetchClaims(f *serverErrorFixture, jti string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": f.client.ID, "sub": f.client.ID, "client_id": f.client.ID, "aud": f.tk.Issuer,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": jti,
	}
}

func keyFetchPaths() map[string]keyFetchPath {
	requestObject := func(t *testing.T, f *serverErrorFixture) string {
		return signUnderUnknownKey(t, "oauth-authz-req+jwt", keyFetchClaims(f, rand.Text()))
	}
	return map[string]keyFetchPath{
		"private_key_jwt": {
			"token", "client_keys_fetch", http.StatusUnauthorized, http.StatusServiceUnavailable, true,
			func(t *testing.T, f *serverErrorFixture) *http.Response {
				form := url.Values{
					"grant_type":            {"authorization_code"},
					"code":                  {"unknown"},
					"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
					"client_assertion":      {signUnderUnknownKey(t, "JWT", keyFetchClaims(f, rand.Text()))},
				}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
					f.tk.Server.URL+"/oidc/token", strings.NewReader(form.Encode()))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return doKeyFetchRequest(t, f, req)
			},
		},
		"request object at the authorization endpoint": {
			"authorize", "client_keys_fetch", http.StatusBadRequest, http.StatusServiceUnavailable, false,
			func(t *testing.T, f *serverErrorFixture) *http.Response {
				query := url.Values{"client_id": {f.client.ID}, "response_type": {"code"}, "scope": {"openid"}, "request": {requestObject(t, f)}}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.tk.Server.URL+"/oidc/auth?"+query.Encode(), http.NoBody)
				if err != nil {
					t.Fatal(err)
				}
				return doKeyFetchRequest(t, f, req)
			},
		},
		"request object at the pushed authorization endpoint": {
			"par", "client_keys_fetch", http.StatusBadRequest, http.StatusServiceUnavailable, false,
			func(t *testing.T, f *serverErrorFixture) *http.Response {
				return f.post(t, "/par", url.Values{"request": {requestObject(t, f)}}, nil)
			},
		},
		"encrypted id_token": {
			"token", "id_token_encrypt", http.StatusInternalServerError, http.StatusInternalServerError, false,
			func(t *testing.T, f *serverErrorFixture) *http.Response {
				return f.post(t, "/token", f.codeForm(f.codeFlow(t, "openid")), nil)
			},
		},
	}
}

func doKeyFetchRequest(t *testing.T, f *serverErrorFixture, req *http.Request) *http.Response {
	t.Helper()
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// TestKeyFetchFailure_NamesTheCauseInTheLog fails the fetch of a client's
// jwks_uri on every path that needs the keys. The client is refused when its
// own host fails and told to retry when the embedder's transport panics. Each
// request, the one served from the cache included, leaves one line that names
// the endpoint, the step and the cause, and no event quotes the error. Only the
// request whose fetch panicked has the line of the panic instead. The
// outage of the host is a warning unless the answer is a server error.
func TestKeyFetchFailure_NamesTheCauseInTheLog(t *testing.T) {
	t.Parallel()

	for name, path := range keyFetchPaths() {
		for _, panics := range []bool{false, true} {
			mode, status, cause, level := "error", path.refused, keyFetchFaultText, "WARN"
			if status == http.StatusInternalServerError {
				level = "ERROR"
			}
			if panics {
				mode, status, cause, level = "panic", path.faulted, "panicked with a value of type string", "ERROR"
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				t.Parallel()

				f := newServerErrorFixture(t,
					op.WithFeature(feature.JAR), op.WithFeature(feature.PAR),
					op.WithEncryptionKeyset(op.EncryptionKeyset{scenariokit.NewOPEncryptionKey(t, "enc-1")}),
					op.WithJWKSHTTPTransport(failingTransport{panics: panics}))
				client := f.client.Clone()
				client.JWKsURI = keyFetchURL
				if name == "private_key_jwt" {
					client.TokenEndpointAuthMethod, client.SecretHash = "private_key_jwt", ""
				}
				if name == "encrypted id_token" {
					client.IDTokenEncryptedResponseAlg, client.IDTokenEncryptedResponseEnc = "RSA-OAEP-256", "A256GCM"
				}
				if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
					t.Fatal(err)
				}
				const requests = 2
				for range requests {
					resp := path.send(t, f)
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode != status {
						t.Errorf("status = %d, want %d: %.200s", resp.StatusCode, status, body)
					}
					if strings.Contains(string(body), keyFetchFaultText) {
						t.Errorf("the answer quotes the transport: %s", body)
					}
				}
				panicked := strings.Count(f.operational.String(), `msg="recovered a panic"`)
				if panics != (panicked == 1) || panicked > 1 {
					t.Errorf("%d lines of a panic: %s", panicked, f.operational.String())
				}
				requireCauseLines(t, f, path, level, cause, requests-panicked)
			})
		}
	}
}

// TestKeyFetchFailure_OfAnEncryptedIDTokenIsAnError pins the known exception to
// the rule that the outage of a client's host is a warning. The ID token cannot
// be sent unencrypted, so /token answers 500, and a 500 has an error line. A
// dynamically registered client can cause that line at will; a warning here
// would need another answer at /token first.
func TestKeyFetchFailure_OfAnEncryptedIDTokenIsAnError(t *testing.T) {
	t.Parallel()

	f := newServerErrorFixture(t,
		op.WithEncryptionKeyset(op.EncryptionKeyset{scenariokit.NewOPEncryptionKey(t, "enc-1")}),
		op.WithJWKSHTTPTransport(failingTransport{}))
	client := f.client.Clone()
	client.JWKsURI = keyFetchURL
	client.IDTokenEncryptedResponseAlg, client.IDTokenEncryptedResponseEnc = "RSA-OAEP-256", "A256GCM"
	if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
		t.Fatal(err)
	}
	path := keyFetchPaths()["encrypted id_token"]
	resp := path.send(t, f)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", resp.StatusCode)
	}
	requireCauseLines(t, f, path, "ERROR", keyFetchFaultText, 1)
	if n := strings.Count(f.operational.String(), "level=ERROR"); n != 1 {
		t.Errorf("%d error lines, want 1: %s", n, f.operational.String())
	}
	requireServerErrorEvent(t, f.events, "token", "id_token_encrypt", client.ID, false)
}

// signedRequest is a request that names a key at the end of a URL.
type signedRequest struct {
	method, path, endpoint, stage string
	refused                       int
	// form is the request beside the client's secret; nil authenticates the
	// client by private_key_jwt instead. It travels in the query of a request
	// without a body.
	form func(t *testing.T, f *serverErrorFixture) url.Values
}

func signedRequests() map[string]signedRequest {
	return map[string]signedRequest{
		"token":         {http.MethodPost, "/token", "token", "client_keys_fetch", http.StatusUnauthorized, nil},
		"par":           {http.MethodPost, "/par", "par", "client_keys_fetch", http.StatusUnauthorized, nil},
		"introspection": {http.MethodPost, "/introspect", "introspection", "client_keys_fetch", http.StatusUnauthorized, nil},
		"revocation":    {http.MethodPost, "/revoke", "revocation", "client_keys_fetch", http.StatusUnauthorized, nil},
		"device":        {http.MethodPost, "/device_authorization", "device_authorization", "client_keys_fetch", http.StatusUnauthorized, nil},
		"backchannel":   {http.MethodPost, "/bc-authorize", "backchannel_authentication", "client_keys_fetch", http.StatusUnauthorized, nil},
		"grant management query": {
			http.MethodGet, "/grant_management/some-grant", "grant_management", "client_keys_fetch", http.StatusUnauthorized, nil,
		},
		"grant management revocation": {
			http.MethodDelete, "/grant_management/some-grant", "grant_management", "client_keys_fetch", http.StatusUnauthorized, nil,
		},
		"par request object": {
			http.MethodPost, "/par", "par", "client_keys_fetch", http.StatusBadRequest, signedRequestObject,
		},
		"backchannel request object": {
			http.MethodPost, "/bc-authorize", "backchannel_authentication", "client_keys_fetch", http.StatusBadRequest, signedRequestObject,
		},
		"assertion issuer": {
			http.MethodPost, "/token", "token", "issuer_keys_fetch", http.StatusBadRequest,
			func(t *testing.T, f *serverErrorFixture) url.Values {
				claims := keyFetchClaims(f, rand.Text())
				claims["iss"] = keyFetchIssuer
				return url.Values{"grant_type": {jbgGrantType}, "assertion": {signUnderUnknownKey(t, "JWT", claims)}}
			},
		},
	}
}

func signedRequestObject(t *testing.T, f *serverErrorFixture) url.Values {
	return url.Values{"request": {signUnderUnknownKey(t, "oauth-authz-req+jwt", keyFetchClaims(f, rand.Text()))}}
}

// serve answers the request in process under ctx, on a provider that reaches
// key hosts through transport.
func (s signedRequest) serve(ctx context.Context, t *testing.T, transport http.RoundTripper) (*serverErrorFixture, *httptest.ResponseRecorder) {
	t.Helper()
	f := newServerErrorFixture(t, append(keyFetchEverywhere(), op.WithJWKSHTTPTransport(transport))...)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.tk.OP.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})
	client := f.client.Clone()
	client.JWKsURI = keyFetchURL
	client.GrantTypes = append(client.GrantTypes, jbgGrantType)
	if s.form == nil {
		client.TokenEndpointAuthMethod, client.SecretHash = "private_key_jwt", ""
	}
	if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
		t.Fatal(err)
	}
	var form url.Values
	if s.form != nil {
		form = s.form(t, f)
	} else {
		form = url.Values{
			"grant_type":            {"authorization_code"},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {signUnderUnknownKey(t, "JWT", keyFetchClaims(f, rand.Text()))},
		}
	}
	target := f.tk.Server.URL + "/oidc" + s.path
	req := httptest.NewRequestWithContext(ctx, s.method, target+"?"+form.Encode(), http.NoBody)
	if s.method == http.MethodPost {
		req = httptest.NewRequestWithContext(ctx, s.method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if s.form != nil {
		req.SetBasicAuth(client.ID, serverErrorSecret)
	}
	rec := httptest.NewRecorder()
	f.tk.Server.Config.Handler.ServeHTTP(rec, req)
	return f, rec
}

// TestKeyFetchFailure_IsLoggedAtEveryEndpoint sends a request whose keys
// cannot be fetched to every endpoint that asks for them, on a provider where
// metrics and shared signals wrap the audit stream as well. An endpoint handed
// an emitter that cannot write a log-only line loses the line here.
func TestKeyFetchFailure_IsLoggedAtEveryEndpoint(t *testing.T) {
	t.Parallel()

	for name, request := range signedRequests() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, rec := request.serve(t.Context(), t, failingTransport{})
			if rec.Code != request.refused {
				t.Errorf("status = %d, want %d: %.200s", rec.Code, request.refused, rec.Body)
			}
			requireCauseLines(t, f, keyFetchPath{endpoint: request.endpoint, stage: request.stage}, "WARN", keyFetchFaultText, 1)
		})
	}
}

// departedTransport ends the caller's request once the fetch is under way and
// answers only after the test is over.
type departedTransport struct {
	leave context.CancelFunc
	over  <-chan struct{}
}

func (d departedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	d.leave()
	<-d.over
	return nil, errors.New(keyFetchFaultText)
}

// TestKeyFetchFailure_OfACallerThatLeftIsSilent ends each request while its
// keys are being fetched. Nothing failed that an operator could act on.
func TestKeyFetchFailure_OfACallerThatLeftIsSilent(t *testing.T) {
	t.Parallel()

	for name, request := range signedRequests() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, leave := context.WithCancel(t.Context())
			over := make(chan struct{})
			defer close(over)
			defer leave()
			f, _ := request.serve(ctx, t, departedTransport{leave, over})
			if ctx.Err() == nil {
				t.Fatal("no key was fetched")
			}
			if log := f.operational.String(); strings.Contains(log, "level=ERROR") || strings.Contains(log, "could not be fetched") {
				t.Errorf("a line is logged for a caller that left: %s", log)
			}
			if n := len(f.events.EventsByName("endpoint.server_error")); n != 0 {
				t.Errorf("%d endpoint.server_error events for a caller that left", n)
			}
		})
	}
}

const keyFetchIssuer = "https://assertions.example"

// keyFetchEverywhere mounts every endpoint that verifies a signature under
// fetched keys, with everything that wraps the audit stream configured.
func keyFetchEverywhere() []op.Option {
	return []op.Option{
		op.WithFeature(feature.JAR), op.WithFeature(feature.PAR),
		op.WithFeature(feature.Introspect), op.WithFeature(feature.Revoke),
		op.WithGrantManagement(op.GrantManagement{
			Actions: []op.GrantManagementAction{op.GrantActionQuery, op.GrantActionRevoke},
		}),
		op.WithDeviceCodeGrant(op.DeviceCodeGrant{}),
		op.WithCIBAGrant(op.CIBAGrant{HintResolver: cibaHintResolver{}}),
		op.WithJWTBearerGrant(op.JWTBearerGrant{
			Issuers: []op.AssertionIssuer{{Issuer: keyFetchIssuer, JWKSURI: keyFetchURL, AllowedClients: []string{"server-error-rp"}}},
			ResolveSubject: func(context.Context, op.AssertionSubject) (string, error) {
				return scenariokit.DefaultSubject, nil
			},
		}),
		op.WithPrometheus(prometheus.NewRegistry()), op.WithSharedSignals(),
	}
}

// refetchFailingTransport serves a key set without the key that signed, then
// fails: the client rotated its key and its host went down.
type refetchFailingTransport struct{ served *atomic.Bool }

func (t refetchFailingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.served.Swap(true) {
		return nil, errors.New(keyFetchFaultText)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{Key: key.Public(), KeyID: "retired"}}})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK, Request: req, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body)),
	}, nil
}

// TestKeyFetchFailure_OfARefetchIsLogged fails the second fetch only, the one
// a signature under an unknown key id asks for. The answer stays the one for a
// key that is not there.
func TestKeyFetchFailure_OfARefetchIsLogged(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]string{
		"private_key_jwt": "client authentication failed",
		"request object at the authorization endpoint":        "no matching client jwk",
		"request object at the pushed authorization endpoint": "no matching client jwk",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := keyFetchPaths()[name]
			f := newServerErrorFixture(t, op.WithFeature(feature.JAR), op.WithFeature(feature.PAR),
				op.WithJWKSHTTPTransport(refetchFailingTransport{&atomic.Bool{}}))
			client := f.client.Clone()
			client.JWKsURI = keyFetchURL
			if name == "private_key_jwt" {
				client.TokenEndpointAuthMethod, client.SecretHash = "private_key_jwt", ""
			}
			if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			resp := path.send(t, f)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != path.refused || !strings.Contains(string(body), want) {
				t.Errorf("answer = %d %.200s, want %d %q", resp.StatusCode, body, path.refused, want)
			}
			requireCauseLines(t, f, path, "WARN", keyFetchFaultText, 1)
		})
	}
}

// TestRequestURIFetchFailure_NamesTheCauseInTheLog points a request_uri at a
// host that answers 502, twice: the second refusal comes from the cache.
func TestRequestURIFetchFailure_NamesTheCauseInTheLog(t *testing.T) {
	t.Parallel()

	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(host.Close)
	f := newServerErrorFixture(t, op.WithFeature(feature.JAR), op.WithAllowPrivateNetwork(op.OutboundJAR))
	client := f.client.Clone()
	client.RequestURIs = []string{host.URL + "/request"}
	if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
		t.Fatal(err)
	}
	const requests = 2
	for range requests {
		query := url.Values{"client_id": {client.ID}, "response_type": {"code"}, "scope": {"openid"}, "request_uri": client.RequestURIs}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.tk.Server.URL+"/oidc/auth?"+query.Encode(), http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp := doKeyFetchRequest(t, f, req)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", resp.StatusCode)
		}
	}
	requireCauseLines(t, f, keyFetchPath{endpoint: "authorize", stage: "request_object_fetch"}, "WARN", "502", requests)
}

func requireCauseLines(t *testing.T, f *serverErrorFixture, path keyFetchPath, level, cause string, want int) {
	t.Helper()
	log, lines := f.operational.String(), 0
	for line := range strings.Lines(log) {
		if !strings.Contains(line, cause) {
			continue
		}
		lines++
		attrs := []string{"level=" + level, "endpoint=" + path.endpoint, "failure_stage=" + path.stage}
		if !path.unnamed || !strings.Contains(line, "event=endpoint.server_error") {
			attrs = append(attrs, "client_id="+f.client.ID)
		}
		for _, attr := range attrs {
			if !strings.Contains(line, attr) {
				t.Errorf("the line of the cause lacks %s: %s", attr, line)
			}
		}
	}
	if lines != want {
		t.Errorf("%d log lines name the cause, want %d: %s", lines, want, log)
	}
	for _, ev := range f.events.Events() {
		for _, attr := range ev.Attrs {
			if strings.Contains(attr.String(), keyFetchFaultText) {
				t.Errorf("%s quotes the transport: %s", ev.Name, attr)
			}
		}
	}
}
