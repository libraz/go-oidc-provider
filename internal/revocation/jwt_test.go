package revocation_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/revocation"

	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

type fakeATRegistry struct {
	revokeByGrant []string
	revokeByJTI   []string
	find          *store.AccessTokenRecord
	findErr       error
}

func (f *fakeATRegistry) Register(context.Context, store.AccessTokenRecord) error { return nil }
func (f *fakeATRegistry) Find(context.Context, string) (*store.AccessTokenRecord, error) {
	return f.find, f.findErr
}

func (f *fakeATRegistry) RevokeByJTI(_ context.Context, jti string) error {
	f.revokeByJTI = append(f.revokeByJTI, jti)
	return nil
}

func (f *fakeATRegistry) RevokeByGrant(_ context.Context, grantID string) (int, error) {
	f.revokeByGrant = append(f.revokeByGrant, grantID)
	return 1, nil
}
func (f *fakeATRegistry) GC(context.Context, time.Time) (int, error) { return 0, nil }

// isRevokedCall records the arguments one
// [store.GrantRevocationStore.IsRevoked] call was made with, so a test
// can pin that the reader hands the substore both lookup keys rather
// than gating the call on one of them.
type isRevokedCall struct {
	grantID string
	jti     string
	iat     time.Time
}

type fakeGrantRevocations struct {
	tombstones    []store.GrantTombstone
	revokedJTIs   []store.RevokedJTI
	isRevokedWith []isRevokedCall
	revoked       bool
	err           error
}

func (f *fakeGrantRevocations) RevokeGrant(_ context.Context, t store.GrantTombstone) error {
	f.tombstones = append(f.tombstones, t)
	return nil
}

func (f *fakeGrantRevocations) RevokeJTI(_ context.Context, r store.RevokedJTI) error {
	f.revokedJTIs = append(f.revokedJTIs, r)
	return nil
}

func (f *fakeGrantRevocations) IsRevoked(_ context.Context, grantID, jti string, iat time.Time) (bool, error) {
	f.isRevokedWith = append(f.isRevokedWith, isRevokedCall{grantID: grantID, jti: jti, iat: iat})
	return f.revoked, f.err
}
func (f *fakeGrantRevocations) GC(context.Context, time.Time) (int, error) { return 0, nil }

func TestRevokeJWTAccessTokensByGrant_GrantTombstoneWritesTombstone(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 5, 12, 0, 0, 0, time.UTC)
	revs := &fakeGrantRevocations{}
	_, err := revocation.RevokeJWTAccessTokensByGrant(context.Background(), revocation.JWTGrantCascadeOpts{
		GrantRevocations:   revs,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, "grant-1", now, 15*time.Minute, "logout", false)
	if err != nil {
		t.Fatalf("RevokeJWTAccessTokensByGrant: %v", err)
	}

	if len(revs.tombstones) != 1 {
		t.Fatalf("tombstones=%d want 1", len(revs.tombstones))
	}
	got := revs.tombstones[0]
	if got.GrantID != "grant-1" || got.Reason != "logout" || !got.RevokedAt.Equal(now) || !got.ExpiresAt.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("tombstone=%+v", got)
	}
}

func TestRevokeJWTAccessTokensByGrant_FallsBackToRegistry(t *testing.T) {
	t.Parallel()

	reg := &fakeATRegistry{}
	_, err := revocation.RevokeJWTAccessTokensByGrant(context.Background(), revocation.JWTGrantCascadeOpts{
		AccessTokens:       reg,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, "grant-2", time.Now(), time.Minute, "code_replay", false)
	if err != nil {
		t.Fatalf("RevokeJWTAccessTokensByGrant: %v", err)
	}

	if len(reg.revokeByGrant) != 1 || reg.revokeByGrant[0] != "grant-2" {
		t.Fatalf("revokeByGrant=%v want [grant-2]", reg.revokeByGrant)
	}
}

// runJTIScope revokes one JWT access token through the Revoker and returns
// the persisted flag and the folded error.
func runJTIScope(opts revocation.JWTGrantCascadeOpts, jti, grantID string, exp time.Time) (bool, error) {
	out := revocation.Revoker{
		AccessTokens:     opts.AccessTokens,
		GrantRevocations: opts.GrantRevocations,
		Strategy:         opts.RevocationStrategy,
	}.Run(context.Background(), revocation.JWTAccessTokenByJTI(jti, grantID, exp))
	return out.JTIPersisted, out.Err()
}

func TestRevokeJWTAccessTokenByJTI_GrantTombstoneWritesDenylist(t *testing.T) {
	t.Parallel()

	exp := time.Date(2026, 5, 5, 13, 0, 0, 0, time.UTC)
	revs := &fakeGrantRevocations{}
	persisted, err := runJTIScope(revocation.JWTGrantCascadeOpts{
		GrantRevocations:   revs,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, "jti-1", "grant-1", exp)
	if err != nil || !persisted {
		t.Fatalf("JTI scope: persisted=%v err=%v", persisted, err)
	}

	if len(revs.revokedJTIs) != 1 {
		t.Fatalf("revokedJTIs=%d want 1", len(revs.revokedJTIs))
	}
	got := revs.revokedJTIs[0]
	if got.JTI != "jti-1" || got.GrantID != "grant-1" || !got.ExpiresAt.Equal(exp.Add(revocation.ClockSkewAllowance)) {
		t.Fatalf("revokedJTI=%+v", got)
	}
}

func TestRevokeJWTAccessTokenByJTI_FallsBackToRegistry(t *testing.T) {
	t.Parallel()

	reg := &fakeATRegistry{}
	persisted, err := runJTIScope(revocation.JWTGrantCascadeOpts{
		AccessTokens:       reg,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, "jti-2", "grant-2", time.Now().UTC())
	if err != nil || !persisted {
		t.Fatalf("JTI scope: persisted=%v err=%v", persisted, err)
	}

	if len(reg.revokeByJTI) != 1 || reg.revokeByJTI[0] != "jti-2" {
		t.Fatalf("revokeByJTI=%v want [jti-2]", reg.revokeByJTI)
	}
}

// A strategy that writes nothing must say so, so /revoke does not audit a
// revocation of a token that keeps verifying.
func TestRevokeJWTAccessTokenByJTI_ReportsNothingPersisted(t *testing.T) {
	t.Parallel()

	reg := &fakeATRegistry{}
	revs := &fakeGrantRevocations{}
	for name, opts := range map[string]revocation.JWTGrantCascadeOpts{
		"none":                  {AccessTokens: reg, GrantRevocations: revs, RevocationStrategy: store.RevocationStrategyNone},
		"jti registry unwired":  {GrantRevocations: revs, RevocationStrategy: store.RevocationStrategyJTIRegistry},
		"grant tombstone empty": {RevocationStrategy: store.RevocationStrategyGrantTombstone},
	} {
		persisted, err := runJTIScope(opts, "jti-3", "grant-3", time.Date(2026, 5, 5, 13, 0, 0, 0, time.UTC))
		if err != nil || persisted {
			t.Errorf("%s: persisted=%v err=%v want false, nil", name, persisted, err)
		}
	}
	if len(reg.revokeByJTI) != 0 || len(revs.revokedJTIs) != 0 {
		t.Fatalf("nothing should be written: revokeByJTI=%v revokedJTIs=%v", reg.revokeByJTI, revs.revokedJTIs)
	}
}

func TestJWTAccessTokenRevoked_GrantTombstoneUsesGrantStore(t *testing.T) {
	t.Parallel()

	revs := &fakeGrantRevocations{revoked: true}
	claims := &tokens.AccessTokenClaims{
		JTI:      "jti-3",
		GrantID:  "grant-3",
		IssuedAt: time.Date(2026, 5, 5, 12, 0, 0, 0, time.UTC).Unix(),
	}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		GrantRevocations:   revs,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, claims)
	if !revoked || !ok {
		t.Fatalf("got revoked=%v ok=%v want true,true", revoked, ok)
	}
}

// TestJWTAccessTokenRevoked_GrantTombstoneConsultsDenylistWithoutGrantID
// pins the grantless read path. A client_credentials access token has no
// "gid" claim, so /revocation can only denylist it by jti; a reader that
// consulted the tombstone substore solely for grant-bound tokens would
// never see that row and would keep reporting the token live until exp.
func TestJWTAccessTokenRevoked_GrantTombstoneConsultsDenylistWithoutGrantID(t *testing.T) {
	t.Parallel()

	iat := time.Date(2026, 5, 5, 12, 0, 0, 0, time.UTC)
	revs := &fakeGrantRevocations{revoked: true}
	claims := &tokens.AccessTokenClaims{JTI: "jti-grantless", IssuedAt: iat.Unix()}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		GrantRevocations:   revs,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, claims)
	if !revoked || !ok {
		t.Fatalf("got revoked=%v ok=%v want true,true", revoked, ok)
	}
	if len(revs.isRevokedWith) != 1 {
		t.Fatalf("IsRevoked calls=%d want 1", len(revs.isRevokedWith))
	}
	got := revs.isRevokedWith[0]
	if got.jti != "jti-grantless" || got.grantID != "" || !got.iat.Equal(iat) {
		t.Fatalf("IsRevoked call=%+v want jti=jti-grantless grantID=\"\" iat=%v", got, iat)
	}
}

// TestJWTAccessTokenRevoked_GrantTombstoneLookupErrorWithoutGrantID pins
// that a substore fault on the grantless path is fatal rather than
// silently degrading to "live": userinfo and introspection deny on
// (false, false), which is the fail-secure posture.
func TestJWTAccessTokenRevoked_GrantTombstoneLookupErrorWithoutGrantID(t *testing.T) {
	t.Parallel()

	revs := &fakeGrantRevocations{err: errors.New("boom")}
	claims := &tokens.AccessTokenClaims{JTI: "jti-grantless-fault"}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		GrantRevocations:   revs,
		AccessTokens:       &fakeATRegistry{},
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, claims)
	if revoked || ok {
		t.Fatalf("got revoked=%v ok=%v want false,false", revoked, ok)
	}
}

// faultRecorder collects the errors handed to [revocation.JWTRevocationOpts.OnStoreFault]
// so a test can pin both that the callback fired and what it carried.
type faultRecorder struct {
	errs []error
}

func (r *faultRecorder) record(err error) { r.errs = append(r.errs, err) }

// TestJWTAccessTokenRevoked_GrantTombstoneLookupErrorReportsFault pins the
// fix for the fail-open gate's finding: a GrantRevocations.IsRevoked fault
// still answers (false, false) on the wire, but the underlying error now
// reaches OnStoreFault so a caller with its own audit stream — /introspect
// — can tell a storage outage from a genuine miss.
func TestJWTAccessTokenRevoked_GrantTombstoneLookupErrorReportsFault(t *testing.T) {
	t.Parallel()

	boom := errors.New("boom")
	revs := &fakeGrantRevocations{err: boom}
	rec := &faultRecorder{}
	claims := &tokens.AccessTokenClaims{JTI: "jti-3", GrantID: "grant-3"}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		GrantRevocations:   revs,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
		OnStoreFault:       rec.record,
	}, claims)
	if revoked || ok {
		t.Fatalf("got revoked=%v ok=%v want false,false", revoked, ok)
	}
	if len(rec.errs) != 1 || !errors.Is(rec.errs[0], boom) {
		t.Fatalf("OnStoreFault recorded %v, want exactly [%v]", rec.errs, boom)
	}
}

// TestJWTAccessTokenRevoked_JTIRegistryLookupErrorReportsFault is the
// JTI-registry strategy's counterpart: [store.AccessTokenRegistry.Find]
// faulting must reach OnStoreFault the same way the tombstone path does.
func TestJWTAccessTokenRevoked_JTIRegistryLookupErrorReportsFault(t *testing.T) {
	t.Parallel()

	boom := errors.New("boom")
	rec := &faultRecorder{}
	claims := &tokens.AccessTokenClaims{JTI: "jti-fault"}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		AccessTokens:       &fakeATRegistry{findErr: boom},
		RevocationStrategy: store.RevocationStrategyJTIRegistry,
		OnStoreFault:       rec.record,
	}, claims)
	if revoked || ok {
		t.Fatalf("got revoked=%v ok=%v want false,false", revoked, ok)
	}
	if len(rec.errs) != 1 || !errors.Is(rec.errs[0], boom) {
		t.Fatalf("OnStoreFault recorded %v, want exactly [%v]", rec.errs, boom)
	}
}

// TestJWTAccessTokenRevoked_ErrNotFoundNeverReportsAsAFault keeps a
// genuine miss off the fault channel: [store.ErrNotFound] is the answer
// "no such row", not a lookup that could not be made, and OnStoreFault
// exists to separate the two.
func TestJWTAccessTokenRevoked_ErrNotFoundNeverReportsAsAFault(t *testing.T) {
	t.Parallel()

	rec := &faultRecorder{}
	claims := &tokens.AccessTokenClaims{JTI: "jti-404"}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		AccessTokens:       &fakeATRegistry{findErr: store.ErrNotFound},
		RevocationStrategy: store.RevocationStrategyJTIRegistry,
		OnStoreFault:       rec.record,
	}, claims)
	if revoked || !ok {
		t.Fatalf("got revoked=%v ok=%v want false,true", revoked, ok)
	}
	if len(rec.errs) != 0 {
		t.Errorf("OnStoreFault recorded %v on a plain miss, want none", rec.errs)
	}
}

// TestJWTAccessTokenRevoked_GrantlessLiveTokenStillFallsBackToRegistry
// keeps the migration window intact: when the tombstone substore reports
// a grantless token live, a legacy registry row marking the same jti
// revoked still wins.
func TestJWTAccessTokenRevoked_GrantlessLiveTokenStillFallsBackToRegistry(t *testing.T) {
	t.Parallel()

	revs := &fakeGrantRevocations{}
	reg := &fakeATRegistry{find: &store.AccessTokenRecord{JTI: "jti-legacy", Revoked: true}}
	claims := &tokens.AccessTokenClaims{JTI: "jti-legacy"}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		GrantRevocations:   revs,
		AccessTokens:       reg,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, claims)
	if !revoked || !ok {
		t.Fatalf("got revoked=%v ok=%v want true,true", revoked, ok)
	}
}

// TestJWTAccessTokenRevoked_GrantBoundLiveTokenSkipsRegistry pins that a
// grant-bound token is fully described by the tombstone substore: once it
// reports the token live the registry is not consulted, so a stale legacy
// row cannot resurrect a revocation the operator already cleared.
func TestJWTAccessTokenRevoked_GrantBoundLiveTokenSkipsRegistry(t *testing.T) {
	t.Parallel()

	revs := &fakeGrantRevocations{}
	reg := &fakeATRegistry{find: &store.AccessTokenRecord{JTI: "jti-bound", Revoked: true}}
	claims := &tokens.AccessTokenClaims{JTI: "jti-bound", GrantID: "grant-bound"}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		GrantRevocations:   revs,
		AccessTokens:       reg,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, claims)
	if revoked || !ok {
		t.Fatalf("got revoked=%v ok=%v want false,true", revoked, ok)
	}
}

func TestJWTAccessTokenRevoked_GrantTombstoneFallsBackToRegistry(t *testing.T) {
	t.Parallel()

	reg := &fakeATRegistry{find: &store.AccessTokenRecord{JTI: "jti-4", Revoked: true}}
	claims := &tokens.AccessTokenClaims{JTI: "jti-4"}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		AccessTokens:       reg,
		RevocationStrategy: store.RevocationStrategyGrantTombstone,
	}, claims)
	if !revoked || !ok {
		t.Fatalf("got revoked=%v ok=%v want true,true", revoked, ok)
	}
}

func TestJWTAccessTokenRevoked_LookupErrorReportsNotOK(t *testing.T) {
	t.Parallel()

	reg := &fakeATRegistry{findErr: errors.New("boom")}
	claims := &tokens.AccessTokenClaims{JTI: "jti-1"}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		AccessTokens:       reg,
		RevocationStrategy: store.RevocationStrategyJTIRegistry,
	}, claims)
	if revoked || ok {
		t.Fatalf("got revoked=%v ok=%v want false,false", revoked, ok)
	}
}

func TestJWTAccessTokenRevoked_ErrNotFoundIsTreatedAsAbsent(t *testing.T) {
	t.Parallel()

	reg := &fakeATRegistry{findErr: store.ErrNotFound}
	claims := &tokens.AccessTokenClaims{JTI: "jti-404"}
	revoked, ok := revocation.JWTAccessTokenRevoked(context.Background(), revocation.JWTRevocationOpts{
		AccessTokens:       reg,
		RevocationStrategy: store.RevocationStrategyJTIRegistry,
	}, claims)
	if revoked || !ok {
		t.Fatalf("got revoked=%v ok=%v want false,true", revoked, ok)
	}
}
