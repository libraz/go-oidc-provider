package authorizeendpoint

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// errSubjectNotRequested signals that the account an exit bound is not the
// one the request names through id_token_hint or claims.id_token.sub.
// Minting would hand the relying party an ID Token for somebody else,
// which OIDC Core 1.0 §3.1.2.2 forbids.
var errSubjectNotRequested = errors.New("authorizeendpoint: the bound subject is not the one the request names")

// projectedSubject pairs an account with the sub the requesting client
// sees for it, the form a request names its End-User in.
type projectedSubject struct {
	Raw string
	Sub string
}

// projectRequestedSubject projects raw for the client when the request
// names a subject, and skips the projection otherwise. Exits call it
// before opening a transaction, since the projector is embedder code. A nil
// client is loaded here, for a completion that holds only its id.
func projectRequestedSubject(
	ctx context.Context,
	deps resolved,
	req *authorize.Request,
	client *store.Client,
	raw string,
) (projectedSubject, error) {
	if !req.NamesSubject() || deps.SubjectProjector == nil {
		return projectedSubject{Raw: raw, Sub: raw}, nil
	}
	if client == nil {
		var err error
		if client, err = requireFound(deps.Clients.GetClient(ctx, req.ClientID)); err != nil {
			return projectedSubject{}, fmt.Errorf("authorizeendpoint: load client: %w", err)
		}
	}
	sub, err := deps.SubjectProjector(ctx, raw, client)
	if err != nil {
		return projectedSubject{}, fmt.Errorf("authorizeendpoint: project subject: %w", err)
	}
	return projectedSubject{Raw: raw, Sub: sub}, nil
}

// resolveRequestedSession narrows active to the account the request names:
// active itself, a sibling in its chooser group, or nil when nobody signed
// in on this browser matches. A sibling is used without switching the
// browser's current account; only a completed interaction does that.
func resolveRequestedSession(
	ctx context.Context,
	deps resolved,
	req *authorize.Request,
	client *store.Client,
	active *sessions.Active,
) (*sessions.Active, error) {
	if !req.NamesSubject() || active == nil {
		return active, nil
	}
	admits := func(raw string) (bool, error) {
		projected, err := projectRequestedSubject(ctx, deps, req, client, raw)
		return err == nil && req.AdmitsSubject(projected.Sub), err
	}
	if ok, err := admits(active.Session.Subject); ok || err != nil {
		return active, err
	}
	accounts, err := deps.Sessions.Accounts(ctx, active.Session.ChooserGroupID)
	if err != nil {
		return nil, fmt.Errorf("authorizeendpoint: list accounts: %w", err)
	}
	// The most recent authentication is the likeliest to meet max_age.
	slices.SortStableFunc(accounts, func(a, b sessions.Account) int { return b.AuthTime.Compare(a.AuthTime) })
	for _, account := range accounts {
		ok, err := admits(account.Subject)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		sibling, err := deps.Sessions.ResolveSibling(ctx, active, account.SessionID)
		switch {
		case err == nil:
			return sibling, nil
		case errors.Is(err, sessions.ErrCurrentSessionExpired), errors.Is(err, sessions.ErrCookieInvalid):
			continue
		default:
			return nil, fmt.Errorf("authorizeendpoint: resolve sibling session: %w", err)
		}
	}
	return nil, nil //nolint:nilnil // nil is "no session", as resolveSession reports it.
}

// wantsChooser reports whether the request asks for the account chooser.
// A request that names its End-User leaves nothing to choose.
func wantsChooser(req *authorize.Request) bool {
	return slices.Contains(req.Prompt, interaction.PromptSelectAccount) && !req.NamesSubject()
}
