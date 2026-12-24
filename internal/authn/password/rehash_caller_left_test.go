package password_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/password"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// leavingUpdater ends the request of its caller, when it has one to end.
type leavingUpdater struct{ leave context.CancelFunc }

func (u leavingUpdater) UpdatePasswordHash(context.Context, string, []byte) error {
	if u.leave != nil {
		u.leave()
	}
	return context.Canceled
}

// TestRehash_CallerLeftIsNoFault signs in while the new hash is written. A
// write that ends with the request is not logged; the next sign-in retries it.
func TestRehash_CallerLeftIsNoFault(t *testing.T) {
	t.Parallel()

	for name, left := range map[string]bool{"caller left": true, "caller stays": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newLegacyFixture(t, "legacy:"+testPassword, nil, true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			updater := leavingUpdater{}
			if left {
				updater.leave = cancel
			}
			auth := f.auth.WithConfig(password.Config{
				LegacySchemes: []password.LegacyScheme{f.scheme}, HashUpdater: updater, Logger: slog.New(slog.NewTextHandler(f.logs, nil)),
			})
			step, err := auth.Continue(ctx, authn.ContinueInput{
				Submission: interaction.FormSubmission{Values: map[string]string{
					password.UsernameFieldName: testUsername, password.PasswordFieldName: testPassword,
				}},
			})
			if err != nil || step.Result == nil || step.Result.Subject != testSubject {
				t.Fatalf("Continue = (%+v, %v), want a sign-in", step, err)
			}
			if got := strings.Count(f.logs.String(), "level=ERROR"); (got == 0) != left {
				t.Errorf("%d ERROR lines with the caller left %v: %s", got, left, f.logs.String())
			}
		})
	}
}
