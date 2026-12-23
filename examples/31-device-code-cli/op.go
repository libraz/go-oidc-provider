//go:build example

// op.go — OP-side wiring for example 31-device-code-cli.
//
// buildProvider seeds the demo end-user, enables
// [op.WithDeviceCodeGrant], and registers the public CLI client.
// buildServer puts the verification page beside it; both the self-verify
// probe and the CLI flow run against that same handler.

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/libraz/go-oidc-provider/examples/internal/devkeys"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// buildProvider constructs a fresh [op.Provider] + paired
// [inmem.Store] for one example run.
func buildProvider() (*op.Provider, *inmem.Store, error) {
	keys := devkeys.MustEphemeral("device-code-1")
	st := inmem.New()
	// The verification page approves for this subject, and redemption
	// refuses a subject the user store does not hold.
	st.PutUser(context.Background(), &store.User{
		Subject: demoSubject,
		Claims: map[string]any{
			"name":  "Alice",
			"email": "alice@example.com",
		},
	})
	provider, err := op.New(
		op.WithIssuer(issuer),
		op.WithStore(st),
		// The device grant redeems for an end user the store must know.
		op.WithUserStore(st.Users()),
		op.WithKeyset(keys.Keyset()),
		op.WithCookieKeys(keys.CookieKey),
		// The device-code grant is the only one this OP serves. The
		// input device has no browser, so nothing ever reaches
		// /authorize; naming grant.DeviceCode here is what drops the
		// default {authorization_code, refresh_token} pair, while
		// WithDeviceCodeGrant below is what mounts
		// /device_authorization and requires the DeviceCodes substore.
		op.WithGrants(grant.DeviceCode),
		op.WithDeviceCodeGrant(op.DeviceCodeGrant{}),
		op.WithStaticClients(op.PublicClient{
			ID: clientID,
			// Device-code clients never visit /authorize so
			// RedirectURIs may stay empty. The grant set is
			// overridden so the registration only carries the
			// device_code URN — embedders that also need
			// authorization_code add it back here.
			GrantTypes: []string{deviceCodeGrantURN},
			Scopes:     []string{"openid", "profile", "offline_access"},
		}),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("op.New: %w", err)
	}
	return provider, st, nil
}

// buildServer mounts the verification page beside the OP. The OP advertises
// <issuer>/device as verification_uri and leaves serving it to the embedder.
func buildServer(logger *slog.Logger) (http.Handler, *op.Provider, *inmem.Store, error) {
	provider, st, err := buildProvider()
	if err != nil {
		return nil, nil, nil, err
	}
	page := newVerificationPage(st.DeviceCodes(), logger)
	mux := http.NewServeMux()
	mux.Handle(verifyPath, page)
	mux.Handle(verifyPath+"/", page)
	mux.Handle("/", provider)
	return mux, provider, st, nil
}
