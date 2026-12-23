//nolint:testpackage // drives the dispatcher through the package's stub handler.
package customgrant

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"testing"
)

// TestDispatch_ScopeToken pins that a scope entry is one scope-token (RFC 6749
// §3.3) on both sides of the handler, and that a stored entry which is none
// leaves the client's other scopes usable.
func TestDispatch_ScopeToken(t *testing.T) {
	t.Parallel()

	const grant = "urn:example:grant-type:scoped"
	client := newClient(grant)
	client.Scopes = []string{"read", "a b", "日本"}
	for name, tc := range map[string]struct {
		request string
		respond func(Request) []string
		want    error
		scope   []string
	}{
		"handler grants what the client holds": {
			respond: func(r Request) []string { return r.Client.Scopes }, scope: []string{"read"},
		},
		"handler grants an entry with a space": {
			respond: func(Request) []string { return []string{"read", "a b"} }, want: ErrScopeUnusable,
		},
		"request names a scope outside ASCII": {
			request: "read 日本", respond: func(r Request) []string { return r.RequestedScope }, want: ErrRequestScopeMalformed,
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
