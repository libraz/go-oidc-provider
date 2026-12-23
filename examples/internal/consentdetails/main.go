//go:build example

// Command consentdetails is the OP the browser harness drives to check how
// the shared SPA bundle shows RFC 9396 authorization_details on the consent
// page. No tutorial example registers a detail type, so none of them reaches
// that part of the bundle.
//
// The page at the redirect_uri shows the elements the user's grant holds,
// read from the store rather than from a token, so the harness sees what the
// approval recorded.
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"

	"github.com/libraz/go-oidc-provider/examples/internal/devkeys"
	"github.com/libraz/go-oidc-provider/examples/internal/serve"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

const (
	opAddr   = ":8080"
	rpAddr   = ":9090"
	issuer   = "http://127.0.0.1" + opAddr
	clientID = "demo-rp"

	// documentClientID names a client whose page shows the redirect host.
	documentClientID = "https://rp.example/client"

	demoUsername = "demo"
	demoPassword = "demo"
	demoSubject  = "demo-user"

	// staticDir is the bundle relative to this directory, which sits one
	// level closer to it than the examples webui.StaticDir is written for.
	staticDir = "../webui/static"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	keys := devkeys.MustEphemeral("consent-details-1")
	st := inmem.New()
	hash, err := op.HashPassword(demoPassword)
	if err != nil {
		return err
	}
	st.PutUserWithPassword(context.Background(), &store.User{Subject: demoSubject}, demoUsername, hash)

	// The static client seeds take no display name, so the store holds this
	// one. The name carries a direction control the page must not obey.
	if err := st.RegisterClient(context.Background(), &store.Client{
		ID:                      clientID,
		ClientName:              "ACME\u202Eknab",
		RedirectURIs:            []string{"http://127.0.0.1" + rpAddr + "/me"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		Scopes:                  []string{"openid", "profile"},
		TokenEndpointAuthMethod: op.AuthNone.String(),
		PublicClient:            true,
		Source:                  store.ClientSourceStatic,
	}); err != nil {
		return err
	}

	// Only a client from a metadata document gets the line that names the
	// redirect host. The record is stored as it is, so the host can carry a
	// direction control, which registration refuses.
	if err := st.RegisterClient(context.Background(), &store.Client{
		ID:                      documentClientID,
		RedirectURIs:            []string{"https://ex%E2%80%AEample.invalid/cb"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		Scopes:                  []string{"openid", "profile"},
		TokenEndpointAuthMethod: op.AuthNone.String(),
		PublicClient:            true,
		Source:                  store.ClientSourceMetadataDocument,
	}); err != nil {
		return err
	}

	provider, err := op.New(
		op.WithIssuer(issuer),
		op.WithStore(st),
		op.WithKeyset(keys.Keyset()),
		op.WithCookieKeys(keys.CookieKey),
		op.WithProfile(profile.OAuth21),
		op.WithLoginFlow(op.LoginFlow{Primary: op.PrimaryPassword{Store: st.UserPasswords()}}),
		op.WithUI(op.SPAUI{LoginMount: "/login", StaticDir: staticDir}),
		op.WithAuthorizationDetailTypes(op.AuthorizationDetailType{
			Type:     "payment_initiation",
			Validate: func(context.Context, map[string]any, *store.Client) error { return nil },
		}),
	)
	if err != nil {
		return err
	}

	rpMux := http.NewServeMux()
	rpMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	rpMux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		grant, err := st.Grants().FindBySubjectClient(r.Context(), demoSubject, clientID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(grant.AuthorizationDetails); err != nil {
			log.Printf("write grant: %v", err)
		}
	})

	errCh := make(chan error, 2)
	go func() { errCh <- serve.Listen(opAddr, provider, provider) }()
	go func() { errCh <- serve.Listen(rpAddr, rpMux) }()
	return <-errCh
}
