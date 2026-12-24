// Package chooser implements the built-in account chooser
// [authn.Interaction]. It is registered automatically by op.New for
// embedders that ship multi-account flows; user extensions MUST
// NOT register an interaction whose Name() collides with
// [authn.BuiltinChooserName].
//
// The interaction's job is narrow:
//
//   - Begin enumerates the live accounts in the active chooser group
//     via [sessions.Manager.Accounts] and emits a
//     [interaction.ChooserPromptData] envelope so the SPA / HTML
//     driver can render the picker.
//   - Continue validates that the submitted SessionID belongs to the
//     active chooser group (by calling [sessions.Manager.Switch] for
//     its membership check; the resulting cookie value is discarded
//     here because the HTTP layer regenerates it via the orchestrator
//     state field [authn.State.ChooserSelectedSessionID]).
//   - Continue returns [interaction.Result] with Subject set to the
//     picked session's subject. The orchestrator special-cases the
//     built-in chooser name to propagate Subject onto State and plans
//     the LoginFlow from the picked session ([authn.Input.ChooserPick]).
//
// The cookie rebind itself happens at the HTTP layer in
// internal/authorizeendpoint/interaction_terminal.go::terminateInteraction,
// which reads State.ChooserSelectedSessionID and calls
// [sessions.Manager.Switch] before redirecting back to the RP.
package chooser

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Sentinel errors. The orchestrator surfaces every non-nil error
// verbatim, so the wording shows up in audit logs without wrapping. The
// rejections of a submission wrap [authn.ErrFactorAbort] so the HTTP
// layer answers them with a 4xx.
var (
	// ErrChooserGroupRequired is returned when the orchestrator
	// dispatches to the chooser without an active chooser group ID
	// in BeginInput / ContinueInput. The /authorize hint matrix is
	// mis-wired in that case: the chooser is registered only for
	// requests with an active session, which always carries a
	// chooser group ID.
	ErrChooserGroupRequired = errors.New("chooser: ChooserGroupID is required")

	// ErrSessionIDMissing is returned when the SPA submission omits
	// the session_id field. The orchestrator's [interaction.FieldSpec]
	// validation should already have caught this; the interaction
	// re-checks at the trust boundary.
	ErrSessionIDMissing = fmt.Errorf("chooser: session_id field is missing: %w", authn.ErrFactorAbort)

	// ErrSessionNotInGroup is returned when the SPA submits a
	// session_id that does not belong to the active chooser group.
	// A stale or foreign pick is the submission's fault, not the
	// server's, so the HTTP layer answers it as an invalid request.
	ErrSessionNotInGroup = fmt.Errorf("chooser: session does not belong to chooser group: %w", authn.ErrFactorAbort)
)

// Interaction is the built-in account chooser. Construct with [New];
// safe for concurrent use after construction.
type Interaction struct {
	sessions *sessions.Manager
	users    store.UserStore
	logger   *slog.Logger
}

// New builds a [*Interaction] bound to the supplied sessions manager
// and user store. The manager is the source of truth for chooser-group
// membership and the executor of the cookie rebind; the user store
// supplies the human-readable label each row is shown under.
//
// A nil users store is supported and leaves every row's
// [interaction.ChooserAccount.DisplayName] empty, which the shipped
// drivers render as the raw subject. logger names a fault of the user store,
// which costs a row its label; nil discards it.
func New(mgr *sessions.Manager, users store.UserStore, logger *slog.Logger) *Interaction {
	return &Interaction{sessions: mgr, users: users, logger: panicsafe.Logger(logger)}
}

// Name implements [authn.Interaction]. Always returns
// [authn.BuiltinChooserName].
func (*Interaction) Name() string { return authn.BuiltinChooserName }

// Trigger implements [authn.Interaction]. The chooser runs at
// [authn.TriggerBeforeAuthn] because picking an account binds the
// subject without consulting the factor chain.
func (*Interaction) Trigger() authn.InteractionTrigger { return authn.TriggerBeforeAuthn }

// Begin implements [authn.Interaction]. It lists the live accounts
// in the active chooser group, projects them onto
// [interaction.ChooserPromptData], and returns the prompt step.
//
// The chooser is registered for every Provider but participates only
// when the /authorize hint matrix routed prompt=select_account. For
// any other request the HTTP layer leaves [BeginInput.ChooserGroupID]
// empty; in that case Begin self-skips by returning an empty Result
// step, which the orchestrator records and advances past.
func (i *Interaction) Begin(ctx context.Context, in authn.BeginInput) (interaction.Step, error) {
	if in.ChooserGroupID == "" {
		return interaction.Step{Result: &interaction.Result{}}, nil
	}
	accounts, err := i.sessions.Accounts(ctx, in.ChooserGroupID)
	if err != nil {
		return interaction.Step{}, fmt.Errorf("chooser: list accounts: %w", err)
	}
	rows := make([]interaction.ChooserAccount, 0, len(accounts))
	names := make(map[string]string, len(accounts))
	var fault error
	for _, a := range accounts {
		name, resolved := names[a.Subject]
		if !resolved {
			var err error
			if name, err = i.displayNameFor(ctx, a.Subject); err != nil {
				fault = err
			}
			names[a.Subject] = name
		}
		rows = append(rows, interaction.ChooserAccount{
			SessionID:   a.SessionID,
			Subject:     a.Subject,
			DisplayName: name,
			AuthTime:    a.AuthTime,
		})
	}
	if fault != nil && !endpointsupport.CallerLeft(ctx, fault) {
		i.logger.ErrorContext(ctx, "chooser: user could not be read; the account is shown by its subject", slog.Any("error", fault))
	}
	return interaction.Step{
		Prompt: &interaction.Prompt{
			Type: authn.ChooserPromptType,
			Data: interaction.ChooserPromptData{Accounts: rows},
			Inputs: []interaction.FieldSpec{{
				Name:     authn.ChooserSessionIDField,
				Kind:     interaction.FieldText,
				Label:    "chooser.session_id",
				Required: true,
				MaxLen:   sessionIDMaxLen,
			}},
		},
	}, nil
}

// Continue implements [authn.Interaction]. It validates that the
// submitted SessionID belongs to the active chooser group, looks up
// the picked session's subject, and returns the chooser result. The
// orchestrator's chooser-name special-case propagates Subject onto
// State; the HTTP layer reads [authn.State.ChooserSelectedSessionID]
// (which the orchestrator captures from the submission) to drive
// the cookie rebind via [sessions.Manager.Switch].
func (i *Interaction) Continue(ctx context.Context, in authn.ContinueInput) (interaction.Step, error) {
	if in.ChooserGroupID == "" {
		return interaction.Step{}, ErrChooserGroupRequired
	}
	sid, ok := in.Submission.Values[authn.ChooserSessionIDField]
	if !ok || sid == "" {
		return interaction.Step{}, ErrSessionIDMissing
	}
	// Switch is the membership check: it returns ErrCookieInvalid
	// when the SessionID belongs to a different chooser group, and
	// ErrCurrentSessionExpired when the SessionID has been
	// garbage-collected. Either way the user did not pick a valid
	// row, so we surface the orchestrator-friendly error.
	if _, err := i.sessions.Switch(ctx, in.ChooserGroupID, sid); err != nil {
		if errors.Is(err, sessions.ErrCookieInvalid) || errors.Is(err, sessions.ErrCurrentSessionExpired) {
			return interaction.Step{}, fmt.Errorf("%w: %w", ErrSessionNotInGroup, err)
		}
		return interaction.Step{}, fmt.Errorf("chooser: switch: %w", err)
	}
	// Fetch the picked session to get its Subject. We could plumb
	// the value through Switch's return type, but Switch's contract
	// is "rebind cookie", not "look up subject"; reading the
	// SessionStore directly here keeps Switch focused.
	rows, err := i.sessions.Accounts(ctx, in.ChooserGroupID)
	if err != nil {
		return interaction.Step{}, fmt.Errorf("chooser: list after switch: %w", err)
	}
	for _, a := range rows {
		if a.SessionID == sid {
			return interaction.Step{Result: &interaction.Result{
				Subject:  a.Subject,
				AuthTime: a.AuthTime,
			}}, nil
		}
	}
	// The session vanished between the Switch call and the list
	// call. Treat as expired.
	return interaction.Step{}, fmt.Errorf("%w: %w", ErrSessionNotInGroup, store.ErrNotFound)
}

// displayNameClaim is the [store.User.Claims] entry the chooser reads
// as an account's human-readable label. It is the OIDC Core 1.0 §5.1
// "name" claim, which is also what the "profile" scope releases at
// /userinfo — the chooser deliberately shows the same label the RP
// would see rather than inventing a second notion of display name.
const displayNameClaim = "name"

// displayNameFor resolves the label the chooser row is shown under.
//
// The account chooser exists so a person can tell their own accounts
// apart, and a subject identifier cannot do that job: it is opaque by
// construction, and under pairwise projection it is per-client noise.
// The lookup is therefore part of rendering a usable screen, not a
// decoration.
//
// Every failure mode returns the empty string: an unwired store, a
// user record that was deleted while its session is still live, a
// backend fault, or a record with no "name" claim. The drivers fall
// back to the subject in that case, so a chooser that cannot label a
// row still lists it — losing the label must never lose the account. Only
// the backend fault comes with an error, for the log.
func (i *Interaction) displayNameFor(ctx context.Context, subject string) (string, error) {
	if i.users == nil || subject == "" {
		return "", nil
	}
	user, err := lookup.Exact(ctx, subject, i.users.FindBySubject, func(u *store.User) string { return u.Subject })
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	name, _ := user.Claims[displayNameClaim].(string)
	return name, nil
}

// sessionIDMaxLen caps the submission's session_id field byte length.
// 64 hex chars (256 bits) is well above the 16-byte
// [sessions.IDLength] random value rendered as base64url.
const sessionIDMaxLen = 64

// Compile-time confirmation that *Interaction satisfies the public
// interface.
var _ authn.Interaction = (*Interaction)(nil)
