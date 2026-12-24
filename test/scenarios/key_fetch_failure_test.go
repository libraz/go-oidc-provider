package scenarios_test

import (
	"bytes"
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
// the endpoint, the step and the cause, and no event quotes the error.
func TestKeyFetchFailure_NamesTheCauseInTheLog(t *testing.T) {
	t.Parallel()

	for name, path := range keyFetchPaths() {
		for _, panics := range []bool{false, true} {
			mode, status, cause := "error", path.refused, keyFetchFaultText
			if panics {
				mode, status, cause = "panic", path.faulted, "panicked with a value of type string"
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
				requireCauseLines(t, f, path, cause, requests)
			})
		}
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
			requireCauseLines(t, f, path, keyFetchFaultText, 1)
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
	requireCauseLines(t, f, keyFetchPath{endpoint: "authorize", stage: "request_object_fetch"}, "502", requests)
}

func requireCauseLines(t *testing.T, f *serverErrorFixture, path keyFetchPath, cause string, want int) {
	t.Helper()
	log, lines := f.operational.String(), 0
	for line := range strings.Lines(log) {
		if !strings.Contains(line, cause) {
			continue
		}
		lines++
		attrs := []string{"level=ERROR", "endpoint=" + path.endpoint, "failure_stage=" + path.stage}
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
