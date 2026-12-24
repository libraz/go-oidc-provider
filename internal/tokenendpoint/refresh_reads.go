package tokenendpoint

import (
	"context"
	"errors"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/clientencjwks"
	"github.com/libraz/go-oidc-provider/internal/grants/refresh"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/op/store"
)

// errChainMoved reports a refresh whose record named another chain on each
// attempt, so what was read for one never fitted the next.
var errChainMoved = errors.New("tokenendpoint: the refresh token changed its chain between two attempts")

// errOutsideTransaction reports a read a refresh owed before its transaction.
var errOutsideTransaction = errors.New("tokenendpoint: read outside the open transaction")

// refreshChain is the part of a refresh token that decides whom the refresh
// issues for.
type refreshChain struct {
	Subject, GrantID string
	SubjectPublic    bool
	Origin           store.RefreshTokenOrigin
}

func recordedChain(rec *store.RefreshToken) refreshChain {
	return refreshChain{rec.Subject, rec.GrantID, rec.SubjectPublic, rec.Origin}
}

func exchangedChain(x *refresh.Exchanged) refreshChain {
	return refreshChain{x.Subject, x.GrantID, x.SubjectPublic, x.Origin}
}

// refreshReads is what a refresh asks others for: the user store, the
// embedder's subject generator and the client's key host. A transactional
// refresh reads it before BeginTx. Any of them may need a connection of the
// pool the transaction holds one of, or keep it waiting. A failure is kept
// and raised where the refresh first needs the answer.
type refreshReads struct {
	chain refreshChain

	// subject is the user-store subject of the chain, empty when none applies.
	subject   string
	user      *store.User
	userStage auditevent.FailureStage
	userErr   error

	publicSubject string
	publicErr     error

	idTokenKey *clientencjwks.Recipient

	// missing is set by an attempt that met another chain than this one, and
	// missingScope to what it was about to issue an id_token for, if any.
	missing      *refreshChain
	missingScope []string
}

// covers reports whether the reads are for the chain of exchanged, and
// otherwise notes that chain as missing.
func (r *refreshReads) covers(exchanged *refresh.Exchanged) bool {
	chain := exchangedChain(exchanged)
	if r.chain == chain {
		return true
	}
	r.missing = &chain
	if !exchanged.InGrace {
		r.missingScope = exchanged.Scope
	}
	return false
}

// readRefreshUser resolves the user a refresh of chain issues for. A chain a
// custom grant rooted records a public subject, so its user-store subject
// comes from the grant it descends from (a token exchange's subject_token
// grant); with no such grant the handler, not the user store, vouched for the
// subject and it is not looked up.
func readRefreshUser(ctx context.Context, deps Deps, chain refreshChain) *refreshReads {
	out := &refreshReads{chain: chain, subject: chain.Subject}
	if !grantIsOwnConsent(chain.Origin) {
		lineage, err := findGrant(ctx, deps, chain.GrantID)
		if err != nil {
			out.userStage, out.userErr = auditevent.StageGrantLookup, err
			return out
		}
		if lineage == nil {
			out.subject = ""
			return out
		}
		out.subject = lineage.Subject
	}
	out.userStage = auditevent.StageUserLookup
	out.user, out.userErr = lookupLiveSubject(ctx, deps, out.subject)
	return out
}

// readBeforeRefreshTransaction reads everything a refresh of chain asks others
// for. scope is what the refresh may issue; without openid no key is fetched.
func readBeforeRefreshTransaction(
	ctx context.Context, deps Deps, client *store.Client, chain refreshChain, scope []string,
) *refreshReads {
	out := readRefreshUser(ctx, deps, chain)
	if out.userErr != nil {
		return out
	}
	if !chain.SubjectPublic {
		out.publicSubject, out.publicErr = projectPublicSubject(ctx, deps, chain.Subject, client)
	}
	if deps.ClientEncJWKs != nil && oidcscope.ContainsOpenID(scope) {
		out.idTokenKey = idTokenRecipient(ctx, deps, client)
	}
	return out
}

// bindTo returns deps for the work inside tx: the substores tx carries, and
// the answers of r in place of whoever gave them. Events go to held.
func (r *refreshReads) bindTo(deps Deps, tx store.Tx, held audit.Emitter) Deps {
	deps.Transactions = nil
	deps.RefreshTokens = tx.RefreshTokens()
	deps.Grants = tx.Grants()
	deps.AccessTokens = tx.AccessTokens()
	deps.OpaqueAccessTokens = tx.OpaqueAccessTokens()
	deps.GrantRevocations = tx.GrantRevocations()
	deps.UserStore = closedUserStore{}
	deps.SubjectProjector = func(_ context.Context, raw string, _ *store.Client) (string, error) {
		if raw != r.chain.Subject {
			return "", errOutsideTransaction
		}
		return r.publicSubject, r.publicErr
	}
	deps.idTokenKey = r.idTokenKey
	deps.Audit = held
	return deps
}

// closedUserStore stands for the user store while a transaction is open.
type closedUserStore struct{}

func (closedUserStore) FindBySubject(context.Context, string) (*store.User, error) {
	return nil, errOutsideTransaction
}
