//go:build apiverify

package apiverify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

const (
	upstreamIssuer = "https://accounts.google.com"
	upstreamKind   = "example.google"
	upstreamClient = "apiverify-upstream-client"
	upstreamSecret = "apiverify-upstream-secret-0123456789"
)

// upstreamTransport is compiled into the example's build only. It sends the
// two hosts the example names at Google to the provider this test runs.
const upstreamTransport = `//go:build example

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
)

func init() {
	ca, err := os.ReadFile(os.Getenv("APIVERIFY_UPSTREAM_CA"))
	if err != nil {
		panic(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch addr {
		case "accounts.google.com:443", "oauth2.googleapis.com:443":
			addr = os.Getenv("APIVERIFY_UPSTREAM_ADDR")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	http.DefaultTransport = tr
}
`

// 39 signs users in through Google. The upstream here is this library's own
// provider answering under Google's issuer and endpoint paths, so discovery,
// the code exchange with PKCE and the ID Token checks all run for real. The
// subject the relying party receives must be the one derived from the
// upstream sub, and a refusal upstream must reach it as access_denied.
func TestExample39UpstreamOIDC(t *testing.T) {
	const base = "http://127.0.0.1:8080"
	upstream := startUpstream(t, base+"/oidc/callback/"+upstreamKind)

	dir := "../../39-upstream-oidc"
	overlayFile(t, dir, "apiverify_upstream.go", upstreamTransport)
	ca := filepath.Join(t.TempDir(), "upstream-ca.crt")
	writePEM(t, ca, "CERTIFICATE", upstream.Certificate().Raw)
	p := buildAndStartWithEnv(t, dir, []string{
		"GOOGLE_CLIENT_ID=" + upstreamClient,
		"GOOGLE_CLIENT_SECRET=" + upstreamSecret,
		"APIVERIFY_UPSTREAM_CA=" + ca,
		"APIVERIFY_UPSTREAM_ADDR=" + upstream.Listener.Addr().String(),
	})
	defer p.kill()
	doc := waitDiscovery(t, p, base)
	params := authorizeParams("demo-rp", "http://127.0.0.1:9090/callback", "openid profile")
	authorizeURL := base + discoveryEndpointPath(t, doc, "authorization_endpoint") + "?" + params.Encode()

	b := newBrowser(t, base)
	atUpstream := chooseUpstream(t, b, authorizeURL)

	google := newBrowser(t, upstreamIssuer)
	google.client.Transport = upstreamDialer(upstream)
	google.signIn(atUpstream, htmlSubmitter{}, exampleUser{username: "carol", password: "carol-password"})

	b.signIn(google.finalURL, htmlSubmitter{}, exampleUser{})
	landed, err := url.Parse(b.finalURL)
	if err != nil {
		t.Fatalf("parse the final redirect %q: %v", b.finalURL, err)
	}
	var tokens struct {
		IDToken string `json:"id_token"`
	}
	getJSON(t, newBrowser(t, base), http.MethodPost, discoveryEndpointPath(t, doc, "token_endpoint"), url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"demo-rp"},
		"code":          {landed.Query().Get("code")},
		"redirect_uri":  {params.Get("redirect_uri")},
		"code_verifier": {pkceVerifier},
	}.Encode(), "", &tokens)
	if got, want := unverifiedSubject(t, tokens.IDToken), "google:carol-upstream"; got != want {
		t.Errorf("sub = %q, want %q", got, want)
	}

	refused := newBrowser(t, base)
	sent, err := url.Parse(chooseUpstream(t, refused, authorizeURL))
	if err != nil {
		t.Fatalf("parse the upstream redirect: %v", err)
	}
	target := sent.Query().Get("redirect_uri") + "?" + url.Values{
		"error": {"access_denied"},
		"state": {sent.Query().Get("state")},
	}.Encode()
	for range 12 {
		if !refused.onOP(target) {
			break
		}
		status, header, body := refused.do(http.MethodGet, target, "", "", nil)
		if target = header.Get("Location"); target == "" {
			t.Fatalf("the refused sign-in stopped at status %d:\n%s", status, body)
		}
	}
	if got := oauthError(t, target); got != "access_denied" {
		t.Errorf("a refusal upstream reached the relying party as error=%q, want access_denied", got)
	}
}

// chooseUpstream answers the login prompt with the Google option and returns
// where the OP sends the browser.
func chooseUpstream(t *testing.T, b *browser, authorizeURL string) string {
	t.Helper()
	page, ok := b.interactionPageAt(authorizeURL)
	if !ok {
		t.Fatal("/authorize completed without offering a sign-in method")
	}
	form := url.Values{}
	for name, value := range htmlInputs(page) {
		form.Set(name, value)
	}
	if !strings.Contains(page, `value="`+upstreamKind+`"`) {
		t.Fatalf("the sign-in page does not offer %q:\n%s", upstreamKind, page)
	}
	form.Set(interaction.FactorChoiceField, upstreamKind)
	status, header, body := b.do(http.MethodPost, b.pageURL, "application/x-www-form-urlencoded", form.Encode(), nil)
	location := header.Get("Location")
	if !strings.HasPrefix(location, upstreamIssuer+"/") {
		t.Fatalf("choosing Google returned %d to %q, want a redirect to %s:\n%s", status, location, upstreamIssuer, body)
	}
	return location
}

// startUpstream serves a provider under Google's issuer and endpoint paths.
func startUpstream(t *testing.T, callbackURL string) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate the upstream key: %v", err)
	}
	cookieKey := make([]byte, 32)
	_, _ = rand.Read(cookieKey) // crypto/rand.Read never returns an error.

	st := inmem.New()
	hash, err := op.HashPassword("carol-password")
	if err != nil {
		t.Fatalf("hash the upstream password: %v", err)
	}
	st.PutUserWithPassword(context.Background(), &store.User{
		Subject: "carol-upstream", Claims: map[string]any{"sub": "carol-upstream"},
	}, "carol", hash)

	provider, err := op.New(
		op.WithIssuer(upstreamIssuer),
		op.WithMountPrefix("/"),
		op.WithEndpoints(op.Endpoints{Authorize: "/o/oauth2/auth", Token: "/token"}),
		op.WithStore(st),
		op.WithKeyset(op.Keyset{{KeyID: "upstream-1", Signer: key}}),
		op.WithCookieKeys(cookieKey),
		op.WithLoginFlow(op.LoginFlow{Primary: op.PrimaryPassword{Store: st.UserPasswords()}}),
		op.WithStaticClients(op.ConfidentialClient{
			ID:           upstreamClient,
			Secret:       upstreamSecret,
			AuthMethod:   op.AuthClientSecretPost,
			RedirectURIs: []string{callbackURL},
			Scopes:       []string{"openid", "email"},
		}),
	)
	if err != nil {
		t.Fatalf("build the upstream provider: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        true, BasicConstraintsValid: true,
		DNSNames: []string{"accounts.google.com", "oauth2.googleapis.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create the upstream certificate: %v", err)
	}
	srv := httptest.NewUnstartedServer(provider)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// upstreamDialer reaches srv whatever host the request names.
func upstreamDialer(srv *httptest.Server) *http.Transport {
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
}

// overlayFile adds one source file to the example's package for the builds
// this test starts, leaving the example's directory untouched.
func overlayFile(t *testing.T, dir, name, source string) {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("resolve %s: %v", dir, err)
	}
	tmp := t.TempDir()
	file, overlay := filepath.Join(tmp, name), filepath.Join(tmp, "overlay.json")
	raw, err := json.Marshal(map[string]map[string]string{"Replace": {abs: file}})
	if err != nil {
		t.Fatalf("marshal the overlay: %v", err)
	}
	for path, data := range map[string][]byte{file: []byte(source), overlay: raw} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	t.Setenv("GOFLAGS", strings.TrimSpace(os.Getenv("GOFLAGS")+" -overlay="+overlay))
}

// unverifiedSubject reads sub from an ID Token fetched straight from the
// token endpoint of the process under test.
func unverifiedSubject(t *testing.T, idToken string) string {
	t.Helper()
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		t.Fatalf("id_token is not a compact JWS: %q", idToken)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode the id_token payload: %v", err)
	}
	var claims struct {
		Subject string `json:"sub"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("parse the id_token payload: %v", err)
	}
	return claims.Subject
}
