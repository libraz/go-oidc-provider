package chooser_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/chooser"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// failingUsers answers every lookup with err.
type failingUsers struct {
	store.UserStore
	err error
}

func (s failingUsers) FindBySubject(context.Context, string) (*store.User, error) {
	return nil, s.err
}

// TestInteractionBegin_LogsAUserStoreFault renders two accounts whose names
// cannot be read. Both are listed without a name, so the log is the only sign
// of the fault, and one line stands for the screen.
func TestInteractionBegin_LogsAUserStoreFault(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err   error
		lines int
	}{
		"store fault": {errors.New("connection refused"), 1},
		"no user":     {store.ErrNotFound, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
			ctx := context.Background()
			mgr := newChooserManager(t, t0)
			first, _ := issueTwoAccounts(t, ctx, mgr, t0)
			var log bytes.Buffer
			ix := chooser.New(mgr, failingUsers{err: tc.err}, slog.New(slog.NewTextHandler(&log, nil)))

			step, err := ix.Begin(ctx, authn.BeginInput{ChooserGroupID: first.ChooserGroupID})
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			data, ok := step.Prompt.Data.(interaction.ChooserPromptData)
			if !ok || len(data.Accounts) != 2 {
				t.Fatalf("Prompt.Data = %+v, want two accounts", step.Prompt.Data)
			}
			for _, account := range data.Accounts {
				if account.Subject == "" || account.DisplayName != "" {
					t.Errorf("account = %+v, want its subject and no name", account)
				}
			}
			out := log.String()
			if got := strings.Count(out, "\n"); got != tc.lines {
				t.Errorf("%d log lines, want %d: %s", got, tc.lines, out)
			}
			if tc.lines > 0 && (!strings.Contains(out, "level=WARN") || !strings.Contains(out, "connection refused")) {
				t.Errorf("log = %q, want a warning with the error", out)
			}
		})
	}
}
