//nolint:testpackage // shares the in-package dispatcher fixtures
package customgrant

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestDispatch_TTLMustSurviveWholeSeconds pins that a stated lifetime the
// wire would report as expires_in 0 is refused like a negative one, on
// every shape a response states it in, while zero still means "not stated".
func TestDispatch_TTLMustSurviveWholeSeconds(t *testing.T) {
	t.Parallel()

	const grant = "urn:example:grant-type:subsecond"
	shapes := map[string]func(time.Duration) Response{
		"access token": func(ttl time.Duration) Response {
			return Response{AccessToken: "at", AccessTokenTTL: ttl}
		},
		"bound access token": func(ttl time.Duration) Response {
			return Response{BoundAccessToken: &BoundAccessToken{Subject: "u-1", TTL: ttl}}
		},
		"token of another type": func(ttl time.Duration) Response {
			return Response{AccessToken: "jag", AccessTokenTTL: ttl, IssuedTokenType: "urn:ietf:params:oauth:token-type:id-jag"} //nolint:gosec // G101: token type URN, not a credential.
		},
	}
	ttls := []struct {
		ttl     time.Duration
		refused bool
	}{
		{-time.Second, true},
		{0, false},
		{time.Nanosecond, true},
		{time.Second - 1, true},
		{time.Second, false},
	}
	for name, shape := range shapes {
		for _, tc := range ttls {
			t.Run(name+"/"+tc.ttl.String(), func(t *testing.T) {
				t.Parallel()
				disp, em := newDispatcher(t, stubHandler{
					name:   grant,
					handle: func(context.Context, Request) (Response, error) { return shape(tc.ttl), nil },
				})
				_, err := disp.Dispatch(context.Background(), DispatchInput{GrantType: grant, Client: newClient(grant)})
				if !tc.refused {
					if err != nil {
						t.Fatalf("Dispatch: %v", err)
					}
					return
				}
				if !errors.Is(err, ErrUnusableTTL) {
					t.Fatalf("err = %v, want ErrUnusableTTL", err)
				}
				events := em.snapshot()
				if last := events[len(events)-1]; last.Name != AuditEventFailed || last.Extras["reason"] != "response_invalid" {
					t.Errorf("last event = %s %v, want %s response_invalid", last.Name, last.Extras, AuditEventFailed)
				}
			})
		}
	}
}
