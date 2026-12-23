package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// cibaRig is op-demo running under -profile=fapi-ciba with both listeners.
type cibaRig struct {
	issuer  string
	key     *ecdsa.PrivateKey
	doc     map[string]any
	aliases map[string]string
	// bare presents no certificate; holder presents one.
	bare, holder *http.Client
}

// cibaConfig is a configuration with both listeners, and the key its
// clients sign with.
func cibaConfig(t *testing.T) (runConfig, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	coordinate := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("PublicKey.Bytes: %v", err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []any{map[string]string{
		"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "k",
		"x": coordinate(point[1:33]), "y": coordinate(point[33:]),
	}}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	jwksPath := filepath.Join(t.TempDir(), "client.jwks.json")
	if err := os.WriteFile(jwksPath, jwks, 0o600); err != nil {
		t.Fatalf("write jwks: %v", err)
	}

	certPath, keyPath := writeSelfSignedTLS(t)
	cfg := baseTestConfig(pickFreeAddr(t))
	cfg.issuer = "https://" + cfg.listen
	cfg.tlsCert, cfg.tlsKey = certPath, keyPath
	cfg.mtlsListen = pickFreeAddr(t)
	cfg.profile = profileNameFAPICIBA
	cfg.fapiClient1JWKS, cfg.fapiClient2JWKS = jwksPath, jwksPath
	cfg.cibaAutoApproveDelay = time.Millisecond
	return cfg, key
}

func startCIBARig(t *testing.T) *cibaRig {
	t.Helper()
	cfg, key := cibaConfig(t)

	ctx, cancel := context.WithCancel(context.Background())
	var (
		runErr error
		wg     sync.WaitGroup
	)
	wg.Go(func() { runErr = run(ctx, cfg, slog.New(slog.DiscardHandler)) })
	t.Cleanup(func() {
		cancel()
		waitRunDone(t, &wg)
		if runErr != nil {
			t.Errorf("run: %v", runErr)
		}
	})

	cert, err := tls.LoadX509KeyPair(cfg.tlsCert, cfg.tlsKey)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	client := func(certs ...tls.Certificate) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, Certificates: certs}, //nolint:gosec // G402: self-signed cert under test
		}}
	}
	r := &cibaRig{issuer: cfg.issuer, key: key, bare: client(), holder: client(cert), aliases: map[string]string{}}
	r.doc = fetchDiscovery(t, cfg.issuer+"/.well-known/openid-configuration", r.bare)
	published, _ := r.doc["mtls_endpoint_aliases"].(map[string]any)
	for name, v := range published {
		r.aliases[name], _ = v.(string)
	}
	if len(r.aliases) == 0 {
		t.Fatal("discovery publishes no mtls_endpoint_aliases")
	}
	return r
}

// jwt signs claims, plus the time claims and jti every JWT here needs.
func (r *cibaRig) jwt(t *testing.T, claims map[string]any) string {
	t.Helper()
	now := time.Now()
	all := map[string]any{"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": rand.Text()}
	maps.Copy(all, claims)
	payload, err := json.Marshal(all)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"k"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	x, y, err := ecdsa.Sign(rand.Reader, r.key, digest[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	sig := make([]byte, 64)
	x.FillBytes(sig[:32])
	y.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// postForm is [http.Client.PostForm] under the test's context.
func postForm(t *testing.T, client *http.Client, target string, form url.Values) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return client.Do(req)
}

// post sends form with a client assertion addressed to the aliased token
// endpoint, the audience the conformance suite uses once one is published.
func (r *cibaRig) post(t *testing.T, client *http.Client, target string, form url.Values) (int, map[string]any) {
	t.Helper()
	form.Set("client_id", "demo-fapi-ciba")
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", r.jwt(t, map[string]any{
		"iss": "demo-fapi-ciba", "sub": "demo-fapi-ciba", "aud": r.aliases["token_endpoint"],
	}))
	resp, err := postForm(t, client, target, form)
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("POST %s: status %d, body: %v", target, resp.StatusCode, err)
	}
	return resp.StatusCode, body
}

// authReqID starts one backchannel authentication at the alias.
func (r *cibaRig) authReqID(t *testing.T) string {
	t.Helper()
	status, body := r.post(t, r.holder, r.aliases["backchannel_authentication_endpoint"], url.Values{
		"request": {r.jwt(t, map[string]any{
			"iss": "demo-fapi-ciba", "aud": r.issuer, "scope": "openid", "login_hint": "demo", "binding_message": "1234",
		})},
	})
	id, _ := body["auth_req_id"].(string)
	if status != http.StatusOK || id == "" {
		t.Fatalf("backchannel authentication: status %d, body %v", status, body)
	}
	return id
}

// redeem polls target until the request is decided.
func (r *cibaRig) redeem(t *testing.T, client *http.Client, target, id string) (int, map[string]any) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(1100 * time.Millisecond) {
		status, body := r.post(t, client, target, url.Values{
			"grant_type": {"urn:openid:params:grant-type:ciba"}, "auth_req_id": {id},
		})
		if body["error"] != "authorization_pending" && body["error"] != "slow_down" {
			return status, body
		}
		if time.Now().After(deadline) {
			t.Fatalf("still %v after 20s", body["error"])
		}
	}
}

func TestMTLSListener_DiscoveryMatchesWhatIsServed(t *testing.T) {
	t.Parallel()
	r := startCIBARig(t)
	alias, err := url.Parse(r.aliases["token_endpoint"])
	if err != nil {
		t.Fatalf("token alias: %v", err)
	}
	origin := "https://" + alias.Host

	if got := fetchDiscovery(t, origin+"/.well-known/openid-configuration", r.holder); !reflect.DeepEqual(got, r.doc) {
		t.Errorf("discovery differs between the listeners:\n main  %v\n alias %v", r.doc, got)
	}
	for name, target := range r.aliases {
		canonical, _ := r.doc[name].(string)
		c, err := url.Parse(canonical)
		if err != nil || canonical == "" {
			t.Errorf("%s has an alias but no canonical URL (%q, %v)", name, canonical, err)
			continue
		}
		if want := origin + c.Path; target != want {
			t.Errorf("alias %s = %q, want %q", name, target, want)
		}
		resp, err := postForm(t, r.holder, target, nil)
		if err != nil {
			t.Errorf("alias %s: %v", name, err)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			t.Errorf("alias %s is advertised but not served", name)
		}
	}
	if resp, err := postForm(t, r.bare, r.aliases["token_endpoint"], nil); err == nil {
		_ = resp.Body.Close()
		t.Errorf("the alias listener answered a client without a certificate: %d", resp.StatusCode)
	}
}

// TestMTLSListener_MainTokenEndpointRequiresTheCertificate redeems an
// approved request at the canonical token endpoint without a certificate.
// The accepted codes are the ones the conformance suite accepts there.
func TestMTLSListener_MainTokenEndpointRequiresTheCertificate(t *testing.T) {
	t.Parallel()
	r := startCIBARig(t)
	canonical, _ := r.doc["token_endpoint"].(string)

	status, body := r.redeem(t, r.bare, canonical, r.authReqID(t))
	code, _ := body["error"].(string)
	if (status != http.StatusBadRequest && status != http.StatusUnauthorized) ||
		!slices.Contains([]string{"invalid_client", "invalid_grant", "invalid_request"}, code) {
		t.Errorf("without a certificate: status %d, body %v; want a refusal", status, body)
	}

	status, body = r.redeem(t, r.holder, r.aliases["token_endpoint"], r.authReqID(t))
	if status != http.StatusOK || body["access_token"] == nil {
		t.Errorf("with a certificate at the alias: status %d, body %v; want tokens", status, body)
	}
}

// TestRun_MTLSListenerFailureStopsTheMainListener holds the second address
// so that listener cannot start. run has to return that error with the main
// listener down, or discovery would go on naming an address nobody serves.
func TestRun_MTLSListenerFailureStopsTheMainListener(t *testing.T) {
	t.Parallel()
	taken, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // held for the whole test, nothing to cancel.
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = taken.Close() }()
	cfg, _ := cibaConfig(t)
	cfg.mtlsListen = taken.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var (
		runErr error
		wg     sync.WaitGroup
	)
	wg.Go(func() { runErr = run(ctx, cfg, slog.New(slog.DiscardHandler)) })
	waitRunDone(t, &wg)

	if !errors.Is(runErr, syscall.EADDRINUSE) {
		t.Errorf("run = %v, want the listen error of -mtls-listen", runErr)
	}
	if conn, err := net.DialTimeout("tcp", cfg.listen, time.Second); err == nil { //nolint:noctx // bounded by its own timeout.
		_ = conn.Close()
		t.Error("the main listener still accepts connections")
	}
}

func TestRun_RejectsMTLSListenOutsideCIBA(t *testing.T) {
	t.Parallel()
	certPath, keyPath := writeSelfSignedTLS(t)
	for name, cfg := range map[string]runConfig{
		"another profile": {profile: profileNameBasic, tlsCert: certPath, tlsKey: keyPath, issuer: "https://127.0.0.1:1"},
		"plain HTTP":      {profile: profileNameFAPICIBA, issuer: "http://127.0.0.1:1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg.redirectURIs = []string{"https://app.example/cb"}
			cfg.mtlsListen = "127.0.0.1:0"
			if err := validateRunConfig(cfg); err == nil {
				t.Error("validateRunConfig accepted -mtls-listen")
			}
		})
	}
}
