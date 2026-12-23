//nolint:testpackage // shares the in-package dispatcher fixtures
package customgrant

import (
	"context"
	"slices"
	"testing"
)

// TestDispatch_AudienceIsCanonicalised pins that a handler's audience
// leaves the dispatcher in the form every built-in grant issues, on both
// the response and the bound token, without editing the handler's slices.
func TestDispatch_AudienceIsCanonicalised(t *testing.T) {
	t.Parallel()

	const grant = "urn:example:grant-type:aud-canonical"
	stated := []string{"HTTPS://API.example.com:443/", "https://api.example.com", "orders-service"}
	want := []string{"https://api.example.com", "orders-service"}

	responseAud, boundAud := slices.Clone(stated), slices.Clone(stated)
	disp, _ := newDispatcher(t, stubHandler{
		name: grant,
		handle: func(_ context.Context, _ Request) (Response, error) {
			return Response{
				BoundAccessToken: &BoundAccessToken{Subject: "u-1", Audience: boundAud},
				Audience:         responseAud,
			}, nil
		},
	})
	client := newClient(grant)
	client.Resources = append(client.Resources, "orders-service")

	resp, err := disp.Dispatch(context.Background(), DispatchInput{GrantType: grant, Client: client})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if !slices.Equal(resp.Audience, want) {
		t.Errorf("Audience = %v, want %v", resp.Audience, want)
	}
	if !slices.Equal(resp.BoundAccessToken.Audience, want) {
		t.Errorf("BoundAccessToken.Audience = %v, want %v", resp.BoundAccessToken.Audience, want)
	}
	if !slices.Equal(responseAud, stated) || !slices.Equal(boundAud, stated) {
		t.Errorf("handler slices edited: %v, %v", responseAud, boundAud)
	}
}
