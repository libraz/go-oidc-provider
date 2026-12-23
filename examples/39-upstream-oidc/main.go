//go:build example

// Example 39 signs users in through an upstream OpenID Connect provider
// (Google) with [op.StepRedirect]. The OP owns the browser binding, the
// single-use state, the PKCE verifier and the auth_time check; this file
// owns the upstream protocol: building the authorize URL, redeeming the
// code, verifying the ID Token and deciding which local subject the
// upstream identity maps to.
//
// Run with the example build tag:
//
//	export GOOGLE_CLIENT_ID=... GOOGLE_CLIENT_SECRET=...
//	(cd examples/39-upstream-oidc && GOWORK=off go run -tags example .)
//
// Register http://127.0.0.1:8080/oidc/callback/example.google as an authorized
// redirect URI of the Google OAuth client, then open http://127.0.0.1:9090/.
// The login screen offers a password (demo / demo) or "example.google".
//
// PRODUCTION CAVEATS:
//   - Keys and store: ephemeral and in-memory; use a vault and a real store.
//   - Listener: plain HTTP on localhost; front behind TLS in production.
//   - The callback request line carries the authorization code; keep it out
//     of access logs.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/libraz/go-oidc-provider/examples/internal/devkeys"
	"github.com/libraz/go-oidc-provider/examples/internal/rpkit"
	"github.com/libraz/go-oidc-provider/examples/internal/serve"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

const (
	opAddr      = ":8080"
	rpAddr      = ":9090"
	issuer      = "http://127.0.0.1" + opAddr
	rpBase      = "http://127.0.0.1" + rpAddr
	clientID    = "demo-rp"
	redirectURI = rpBase + "/callback"

	googleIssuer = "https://accounts.google.com"
	googleKind   = "example.google"
	// callbackURL is issuer + mount prefix + callback endpoint + kind, the
	// redirect_uri registered at Google.
	callbackURL = issuer + "/oidc/callback/" + googleKind
)

// googleRedirector is the protocol side of the upstream login.
type googleRedirector struct {
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	users    *inmem.Store
}

func (*googleRedirector) Type() op.FactorType { return "example.google" }
func (*googleRedirector) AAL() op.AAL         { return op.AAL1 }
func (*googleRedirector) AMR() string         { return "" }

func (r *googleRedirector) AuthorizeURL(_ context.Context, in op.RedirectInput) (op.RedirectTarget, error) {
	if in.CallbackURL != r.oauth.RedirectURL {
		return op.RedirectTarget{}, fmt.Errorf("callback URL %q is not the one registered at Google", in.CallbackURL)
	}
	nonce := rand.Text()
	opts := []oauth2.AuthCodeOption{
		// The OP supplies the challenge and refuses a URL that lacks it.
		oauth2.SetAuthURLParam("code_challenge", in.CodeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oidc.Nonce(nonce),
	}
	if in.ReauthRequired {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
	}
	// in.State is the only state: the OP checks it, single-use, on return.
	return op.RedirectTarget{
		URL:     r.oauth.AuthCodeURL(in.State, opts...),
		Scratch: []byte(nonce), // stays server-side, handed back to Callback
	}, nil
}

func (r *googleRedirector) Callback(ctx context.Context, in op.CallbackInput) (interaction.Result, error) {
	q := in.Query
	if e := q.Get("error"); e != "" {
		if e == "access_denied" {
			return interaction.Result{}, op.ErrFactorDenied // the RP receives access_denied
		}
		return interaction.Result{}, fmt.Errorf("google returned %q: %w", e, op.ErrFactorAbort)
	}
	// RFC 9207: when the response names an issuer it must be Google's. A
	// missing iss is tolerated only because there is one upstream. With
	// several, a missing or foreign iss must end the attempt, or one
	// upstream's code can be sent to another's token endpoint.
	if iss := q.Get("iss"); iss != "" && iss != googleIssuer {
		return interaction.Result{}, fmt.Errorf("unexpected iss: %w", op.ErrFactorAbort)
	}

	// The verifier pairs with the challenge the OP put in the authorize URL;
	// a code injected from another login fails here.
	tok, err := r.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(in.CodeVerifier))
	if err != nil {
		return interaction.Result{}, fmt.Errorf("code exchange: %w", op.ErrFactorAbort)
	}
	raw, _ := tok.Extra("id_token").(string)
	idToken, err := r.verifier.Verify(ctx, raw) // signature, iss, aud, exp
	if err != nil {
		return interaction.Result{}, fmt.Errorf("id_token: %w", op.ErrFactorAbort)
	}
	if idToken.Nonce != string(in.Scratch) {
		return interaction.Result{}, fmt.Errorf("nonce mismatch: %w", op.ErrFactorAbort)
	}

	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		AuthTime      int64  `json:"auth_time"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return interaction.Result{}, fmt.Errorf("id_token claims: %w", op.ErrFactorAbort)
	}

	// The local subject is keyed on the upstream (iss, sub) pair. It is never
	// looked up by e-mail: an upstream e-mail is a claim, not an identity, and
	// linking on it lets whoever controls that address take over the account.
	subject := "google:" + idToken.Subject
	userClaims := map[string]any{"sub": subject}
	if claims.EmailVerified { // keep the address only when Google vouches for it
		userClaims["email"] = claims.Email
	}
	r.users.PutUser(ctx, &store.User{Subject: subject, Claims: userClaims})

	// Google omits auth_time, so the ID Token's issue time stands in. That
	// shows the token is fresh, not that the user re-authenticated; an
	// upstream that reports auth_time lets the OP enforce prompt=login and
	// max_age exactly.
	authTime := idToken.IssuedAt
	if claims.AuthTime != 0 {
		authTime = time.Unix(claims.AuthTime, 0)
	}
	return interaction.Result{Subject: subject, AuthTime: authTime}, nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	id, secret := os.Getenv("GOOGLE_CLIENT_ID"), os.Getenv("GOOGLE_CLIENT_SECRET")
	if id == "" || secret == "" {
		return errors.New("set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET")
	}
	ctx := context.Background()
	upstream, err := oidc.NewProvider(ctx, googleIssuer)
	if err != nil {
		return fmt.Errorf("discover %s: %w", googleIssuer, err)
	}

	st := inmem.New()
	hash, err := op.HashPassword("demo")
	if err != nil {
		return err
	}
	st.PutUserWithPassword(ctx, &store.User{Subject: "demo-user", Claims: map[string]any{"sub": "demo-user"}}, "demo", hash)

	redirector := &googleRedirector{
		oauth: &oauth2.Config{
			ClientID:     id,
			ClientSecret: secret,
			Endpoint:     google.Endpoint,
			RedirectURL:  callbackURL,
			Scopes:       []string{oidc.ScopeOpenID, "email"},
		},
		verifier: upstream.Verifier(&oidc.Config{ClientID: id}),
		users:    st,
	}

	keys := devkeys.MustEphemeral("upstream-oidc-1")
	provider, err := op.New(
		op.WithIssuer(issuer),
		op.WithStore(st),
		op.WithUserStore(st.Users()),
		op.WithKeyset(keys.Keyset()),
		op.WithCookieKeys(keys.CookieKey),
		op.WithProfile(profile.OAuth21),
		op.WithLoginFlow(op.LoginFlow{Primary: op.StepOneOf{Steps: []op.Step{
			op.PrimaryPassword{Store: st.UserPasswords()},
			// AllowedHosts is the open-redirect guard: AuthorizeURL may only
			// send the browser to these hosts.
			op.StepRedirect{
				Redirector:   redirector,
				KindLabel:    googleKind,
				AllowedHosts: []string{"accounts.google.com"},
			},
		}}}),
		op.WithStaticClients(op.PublicClient{
			ID:           clientID,
			RedirectURIs: []string{redirectURI},
			Scopes:       []string{"openid", "profile", "email"},
		}),
	)
	if err != nil {
		return err
	}

	opMux := http.NewServeMux()
	opMux.Handle("/", provider)
	opErr := make(chan error, 1)
	go func() {
		log.Printf("OP listening on %s (issuer %s); callback %s", opAddr, issuer, callbackURL)
		opErr <- serve.Listen(opAddr, opMux, provider)
	}()

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := serve.WaitForIssuer(waitCtx, issuer); err != nil {
		return err
	}
	rp, err := rpkit.New(ctx, rpkit.Options{
		Issuer:      issuer,
		ClientID:    clientID,
		RedirectURL: redirectURI,
		Scopes:      []string{"openid", "profile", "email"},
	})
	if err != nil {
		return err
	}
	rpMux := http.NewServeMux()
	rpMux.Handle("/", rp.Handler())
	log.Printf("RP listening on %s — open %s/", rpAddr, rpBase)
	rpErr := make(chan error, 1)
	go func() { rpErr <- serve.Listen(rpAddr, rpMux) }()

	select {
	case err := <-opErr:
		return err
	case err := <-rpErr:
		return err
	}
}
