package revocation

import (
	"context"
	"errors"
	"time"

	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// This file holds what decides, beyond its own record, whether a credential
// may still mint: the state of its grant, its user, the offline policy and the
// "sub" its client now yields.
// The token endpoint refuses by these answers and introspection reports by
// them. What depends on the refresh request itself is not judged here.

// GrantClosedToIssuance reports whether a credential issued under grantID
// at issuedAt may no longer mint. A store that keeps access-token-only
// tombstones apart answers through [store.IssuanceRevocationChecker], so
// revoking one refresh token leaves the grant's other chains and codes
// redeemable; any other store answers through IsRevoked, which counts
// every tombstone and so refuses more, never less. Without a store or a
// grant nothing is closed.
func GrantClosedToIssuance(ctx context.Context, revs store.GrantRevocationStore, grantID string, issuedAt time.Time) (bool, error) {
	if revs == nil || grantID == "" {
		return false, nil
	}
	if checker, ok := revs.(store.IssuanceRevocationChecker); ok {
		return checker.IsIssuanceRevoked(ctx, grantID, issuedAt)
	}
	return revs.IsRevoked(ctx, grantID, "", issuedAt)
}

// GrantRecordGone reports whether the record of the grant a credential was
// issued under no longer exists, which ends the credential like a tombstone
// does; an OP without a tombstone store has no other sign of the revocation.
//
// Only what comes from an authorization code is judged. Such a grant is
// recorded before the code is issued, while the grant of a device_code or CIBA
// chain, a custom grant's, and the one of a chain without an origin may never
// have had a record.
func GrantRecordGone(ctx context.Context, grants store.GrantStore, origin store.RefreshTokenOrigin, grantID string) (bool, error) {
	if origin != store.RefreshOriginAuthCode || grants == nil || grantID == "" {
		return false, nil
	}
	g, err := tokens.FindGrant(ctx, grants, grantID)
	return err == nil && g == nil, err
}

// ErrSubjectDeprovisioned reports that the user store answered
// [store.ErrNotFound] for the subject a credential stands for.
var ErrSubjectDeprovisioned = errors.New("revocation: subject no longer exists")

// LiveSubject resolves the end-user subject a credential stands for. It
// returns [ErrSubjectDeprovisioned] when users no longer holds the subject and
// the store's own error on any other fault. A nil users means the OP runs
// without a user directory, and the user is nil.
func LiveSubject(ctx context.Context, users store.UserStore, subject string) (*store.User, error) {
	if users == nil {
		return nil, nil //nolint:nilnil // documented contract: no user directory wired
	}
	user, err := users.FindBySubject(ctx, subject)
	if err == nil && user == nil {
		// A nil record alongside a nil error violates the store contract;
		// a subject the backend cannot produce is treated as absent.
		err = store.ErrNotFound
	}
	if err == nil {
		// An absent subject ends its grant, which the record of another
		// one must not do.
		err = lookup.Verify(user, subject, func(u *store.User) string { return u.Subject })
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrSubjectDeprovisioned
	}
	if err != nil {
		return nil, err
	}
	return user, nil
}

// ChainSubject returns the user-store subject behind a refresh chain. A chain
// a custom grant rooted records a public subject, so its user-store subject
// comes from the grant it descends from (a token exchange's subject_token
// grant). known is false when there is no such grant: the handler, not the user
// store, vouched for the subject, and it is not looked up.
func ChainSubject(
	ctx context.Context, grants store.GrantStore, origin store.RefreshTokenOrigin, subject, grantID string,
) (userSubject string, known bool, err error) {
	if origin != store.RefreshOriginCustomGrant {
		return subject, true, nil
	}
	lineage, err := tokens.FindGrant(ctx, grants, grantID)
	if err != nil || lineage == nil {
		return "", false, err
	}
	return lineage.Subject, true, nil
}

// OfflineAccessAllows reports whether a chain whose bound scope is scope may
// refresh. Under strict (op.WithStrictOfflineAccess) the scope must contain
// "offline_access", except on a chain a custom grant rooted.
func OfflineAccessAllows(strict bool, scope []string, origin store.RefreshTokenOrigin) bool {
	return !strict || origin == store.RefreshOriginCustomGrant || oidcscope.ContainsOfflineAccess(scope)
}

// ChainPublicSubject returns the "sub" a refresh of rec's chain would yield, and
// whether it is still the one the chain was issued with (OIDC Core 1.0 §12.2).
// A chain that stores a public subject keeps it; otherwise project derives it
// from the client's current record. A record without an issued "sub" fits any.
func ChainPublicSubject(rec *store.RefreshToken, project func() (string, error)) (sub string, kept bool, err error) {
	sub = rec.Subject
	if !rec.SubjectPublic {
		if sub, err = project(); err != nil {
			return "", false, err
		}
	}
	return sub, rec.IssuedSubject == "" || sub == rec.IssuedSubject, nil
}
