//go:build example

// Example 40 demonstrates the first-party-client auto-consent path.
// OIDC Core 1.0 §3.1.2.4 expects an explicit consent prompt for
// third-party clients so the end-user authorises the release of their
// claims; that prompt is typically disabled for the embedder's own
// apps (the "first-party" relationship). Listing client_ids in
// [op.WithFirstPartyClients] flags the embedder's intent: when a user
// reaches /authorize with one of the listed clients, the OP creates the
// grant on the user's behalf and mints the authorization code without
// rendering a consent screen. A user without a session signs in first
// and the grant goes to the subject that sign-in binds; a user already
// signed in gets the code straight away.
// [audit.ConsentGrantedFirstParty] fires on every skip so the
// audit trail captures the auto-grant.
//
// Run with the example build tag:
//
//	(cd examples/40-first-party-skip-consent && GOWORK=off go run -tags example .)
//
// The "first-party-app" client is registered as a public client and
// listed in [op.WithFirstPartyClients]; it round-trips through
// /authorize without a consent prompt. The "third-party-integration"
// client is registered the same way but is NOT on the skip list —
// it still drives the standard consent prompt.
//
// Validation contract: non-static clients (RFC 7591 dynamic
// registrations) cannot be added; FAPI 2.0 profiles refuse the
// combination outright. Both checks fire at op.New, not at first
// request, so misconfigurations surface during boot.
//
// RP override: a request that carries prompt=consent always renders
// the consent screen, even for first-party clients. The skip is the
// OP's posture, not the RP's; an RP that needs explicit re-confirmation
// (e.g. step-up consent) keeps full control through the standard prompt.
//
// Manual verification:
//
//  1. Open http://127.0.0.1:8080/.well-known/openid-configuration
//     to confirm the OP is serving.
//  2. Drive /authorize with client_id=first-party-app and watch
//     the audit log on stdout: no consent prompt is rendered, and
//     consent.granted.first_party fires alongside the code mint.
//  3. Drive /authorize with client_id=third-party-integration: the
//     consent screen renders as usual.
//
// PRODUCTION CAVEATS:
//   - Keys: ephemeral; load from a vault / KMS in production.
//   - Store: in-memory; use op/storeadapter/sql or composite.
//   - Listener: plain HTTP; front behind TLS-terminating ingress.
//   - User seed: the demo username / password are hard-coded; production embedders enrol users through their own management plane.
//   - First-party skip: a deliberate trust extension — production embedders MUST list only clients the embedder's organisation owns. The list accepts WithStaticClients ids alone, so it is fixed at deploy time.
package main

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"os"

	"github.com/libraz/go-oidc-provider/examples/internal/devkeys"
	"github.com/libraz/go-oidc-provider/examples/internal/serve"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

const (
	opAddr = ":8080"
	issuer = "http://127.0.0.1" + opAddr

	demoUsername = "demo"
	demoPassword = "demo"
	demoSubject  = "demo-user"
)

func main() {
	keys := devkeys.MustEphemeral("first-party-1")

	st := inmem.New()
	if err := seedUser(st); err != nil {
		log.Fatalf("seed demo user: %v", err)
	}

	provider, err := op.New(
		op.WithIssuer(issuer),
		op.WithStore(st),
		op.WithKeyset(keys.Keyset()),
		op.WithCookieKeys(keys.CookieKey),
		// The skip removes the consent screen, never the authentication
		// step: the OP still has to know who the user is before it can
		// create the grant on their behalf.
		op.WithProfile(profile.OAuth21),
		op.WithLoginFlow(op.LoginFlow{Primary: op.PrimaryPassword{Store: st.UserPasswords()}}),
		op.WithStaticClients(
			op.PublicClient{
				ID:           "first-party-app",
				RedirectURIs: []string{"https://app.example.com/callback"},
				Scopes:       []string{"openid", "profile", "email"},
			},
			op.PublicClient{
				ID:           "third-party-integration",
				RedirectURIs: []string{"https://partner.example.com/callback"},
				Scopes:       []string{"openid"},
			},
		),
		// Only the first-party app skips consent. Third-party
		// clients still see the prompt.
		op.WithFirstPartyClients("first-party-app"),
		// Every skip leaves a consent.granted.first_party record here.
		op.WithAuditLogger(slog.New(slog.NewJSONHandler(os.Stdout, nil))),
		// The audit record names the step that failed inside the OP; the
		// error behind it goes here.
		op.WithLogger(slog.Default()),
	)
	if err != nil {
		log.Fatalf("op.New: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/", provider)

	log.Printf("first-party example listening on %s (issuer %s)", opAddr, issuer)
	log.Printf("demo user: username=%q password=%q", demoUsername, demoPassword)
	if err := serve.Listen(opAddr, mux, provider); err != nil {
		log.Fatalf("listen: %v", err)
	}
}

// seedUser materialises the single demo account both clients
// authenticate as, so the consent skip can be observed on a real sign-in.
func seedUser(st *inmem.Store) error {
	hash, err := op.HashPassword(demoPassword)
	if err != nil {
		return err
	}
	st.PutUserWithPassword(context.Background(), &store.User{
		Subject: demoSubject,
		Claims: map[string]any{
			"name":  "Demo User",
			"email": "demo@example.com",
		},
	}, demoUsername, hash)
	return nil
}
