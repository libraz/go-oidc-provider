//nolint:testpackage // drives the dispatcher through the package's stub handler.
package customgrant

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"testing"
)

// TestDispatch_ScopeEntry pins that every scope entry a handler returns reaches
// the client as one scope, and that a client keeps the scopes its record holds.
func TestDispatch_ScopeEntry(t *testing.T) {
	t.Parallel()

	const grant = "urn:example:grant-type:scoped"
	client := newClient(grant)
	client.Scopes = []string{"read", "a b", "日本", ""}
	for name, tc := range map[string]struct {
		request string
		respond func(Request) []string
		want    error
		scope   []string
	}{
		"handler grants what the client holds": {
			respond: func(r Request) []string { return r.Client.Scopes }, scope: []string{"read", "日本"},
		},
		"handler grants an entry with a space": {
			respond: func(Request) []string { return []string{"read", "a b"} }, want: ErrScopeUnusable,
		},
		"handler grants an empty entry": {
			respond: func(Request) []string { return []string{""} }, want: ErrScopeUnusable,
		},
		"request names a held scope outside ASCII": {
			request: "日本", respond: func(r Request) []string { return r.RequestedScope }, scope: []string{"日本"},
		},
		"request names one the client does not hold": {
			request: "é", respond: func(r Request) []string { return r.RequestedScope }, want: ErrScopeNotAllowed,
		},
		"request names a token": {
			request: "read", respond: func(r Request) []string { return r.RequestedScope }, scope: []string{"read"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			disp, _ := newDispatcher(t, stubHandler{
				name: grant,
				handle: func(_ context.Context, r Request) (Response, error) {
					return Response{AccessToken: "at", Scope: tc.respond(r)}, nil
				},
			})
			resp, err := disp.Dispatch(context.Background(), DispatchInput{
				GrantType: grant, Client: client, Form: url.Values{"scope": {tc.request}},
			})
			if !errors.Is(err, tc.want) || !slices.Equal(resp.Scope, tc.scope) {
				t.Fatalf("scope = %q, err = %v; want %q, %v", resp.Scope, err, tc.scope, tc.want)
			}
		})
	}
}
