//nolint:testpackage // drives the dispatcher through the package's stub handler.
package customgrant

import (
	"context"
	"errors"
	"testing"
)

// TestDispatch_SubjectOuterSpace pins that no subject a handler returns may
// begin or end with white space: a store that pads on comparison would file
// the credential under another user.
func TestDispatch_SubjectOuterSpace(t *testing.T) {
	t.Parallel()

	const grant = "urn:example:grant-type:padded"
	fields := map[string]func(subject string) Response{
		"response subject": func(s string) Response { return Response{AccessToken: "at", Subject: s} },
		"bound token subject": func(s string) Response {
			return Response{BoundAccessToken: &BoundAccessToken{Subject: s}}
		},
		"grant subject": func(s string) Response {
			return Response{AccessToken: "at", GrantID: "grant-1", GrantSubject: s}
		},
		"subject of another token type": func(s string) Response {
			return Response{AccessToken: "jag", IssuedTokenType: "urn:ietf:params:oauth:token-type:id-jag", Subject: s} //nolint:gosec // G101: token type URN, not a credential.
		},
	}
	for name, response := range fields {
		for subject, refused := range map[string]bool{"user-1": false, "user 1": false, "user-1 ": true, "\tuser-1": true} {
			t.Run(name+"/"+subject, func(t *testing.T) {
				t.Parallel()
				disp, em := newDispatcher(t, stubHandler{
					name:   grant,
					handle: func(context.Context, Request) (Response, error) { return response(subject), nil },
				})
				_, err := disp.Dispatch(context.Background(), DispatchInput{GrantType: grant, Client: newClient(grant)})
				if !refused {
					if err != nil {
						t.Fatalf("Dispatch: %v", err)
					}
					return
				}
				if !errors.Is(err, ErrSubjectOuterSpace) {
					t.Fatalf("err = %v, want ErrSubjectOuterSpace", err)
				}
				events := em.snapshot()
				if last := events[len(events)-1]; last.Name != AuditEventFailed || last.Extras["reason"] != "response_invalid" {
					t.Errorf("last event = %s %v, want %s response_invalid", last.Name, last.Extras, AuditEventFailed)
				}
			})
		}
	}
}
