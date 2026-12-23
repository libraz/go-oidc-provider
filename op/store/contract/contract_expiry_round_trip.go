package contract

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// expiryRead is one method that returns a stored record.
type expiryRead struct {
	name string
	read func(ctx context.Context) (time.Time, error)
}

// assertExpiryReads runs reads in order and requires each to return want. The
// OP treats a zero ExpiresAt as expired, so a backend that does not return
// the stored one has every record it holds refused.
func assertExpiryReads(t *testing.T, want time.Time, reads ...expiryRead) {
	t.Helper()
	for _, r := range reads {
		got, err := r.read(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if !got.Equal(want) {
			t.Errorf("%s returned ExpiresAt = %v, want the stored %v", r.name, got, want)
		}
	}
}

// expiryOf adapts a lookup by key to [expiryRead].
func expiryOf[T any](
	name, key string,
	lookup func(ctx context.Context, key string) (*T, error),
	expiry func(*T) time.Time,
) expiryRead {
	return expiryRead{name, func(ctx context.Context) (time.Time, error) {
		rec, err := lookup(ctx, key)
		if err != nil {
			return time.Time{}, err
		}
		return expiry(rec), nil
	}}
}

func authCodeExpiryRoundTrip(t *testing.T, f Factory) {
	b := f(t)
	codes := b.Store.AuthorizationCodes()
	rec := newAuthCode(b.Now(), "expiry-kept")
	if err := codes.Save(context.Background(), rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	expiry := func(r *store.AuthorizationCode) time.Time { return r.ExpiresAt }
	assertExpiryReads(t, rec.ExpiresAt,
		expiryOf("Find", rec.ID, codes.Find, expiry),
		expiryOf("Consume", rec.ID, codes.Consume, expiry))
}

func refreshExpiryRoundTrip(t *testing.T, f Factory) {
	b := f(t)
	tokens := b.Store.RefreshTokens()
	rec := newRefresh(b.Now(), "expiry-kept", nil)
	if err := tokens.Save(context.Background(), rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	expiry := func(r *store.RefreshToken) time.Time { return r.ExpiresAt }
	assertExpiryReads(t, rec.ExpiresAt,
		expiryOf("Find", rec.ID, tokens.Find, expiry),
		expiryOf("Consume", rec.ID, tokens.Consume, expiry))
}

func opaqueATExpiryRoundTrip(t *testing.T, f Factory) {
	b := f(t)
	tokens := requireOpaqueAccessTokens(t, b.Store)
	rec := newOpaqueAT(b.Now(), "expiry-kept", "grant")
	if err := tokens.Save(context.Background(), rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	assertExpiryReads(t, rec.ExpiresAt, expiryOf("Find", rec.ID, tokens.Find,
		func(r *store.OpaqueAccessToken) time.Time { return r.ExpiresAt }))
}

func deviceCodeExpiryRoundTrip(t *testing.T, f Factory) {
	b := f(t)
	codes := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	rec := newDeviceCode(b.Now(), "expiry-kept", "KEPT-CODE")
	if err := codes.Save(ctx, rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	expiry := func(r *store.DeviceCode) time.Time { return r.ExpiresAt }
	assertExpiryReads(t, rec.ExpiresAt,
		expiryOf("FindByDeviceCode", "expiry-kept", codes.FindByDeviceCode, expiry),
		expiryOf("FindByUserCode", "KEPT-CODE", codes.FindByUserCode, expiry))
	if err := codes.Approve(ctx, "expiry-kept", "sub", b.Now()); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	assertExpiryReads(t, rec.ExpiresAt,
		expiryOf("FindByDeviceCode after Approve", "expiry-kept", codes.FindByDeviceCode, expiry),
		expiryOf("Consume", "expiry-kept", codes.Consume, expiry))
}

func cibaExpiryRoundTrip(t *testing.T, f Factory) {
	b := f(t)
	requests := requireCIBA(t, b.Store)
	ctx := context.Background()
	rec := newCIBARequest(b.Now(), "expiry-kept")
	if err := requests.Save(ctx, rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	expiry := func(r *store.CIBARequest) time.Time { return r.ExpiresAt }
	assertExpiryReads(t, rec.ExpiresAt, expiryOf("FindByAuthReqID", rec.ID, requests.FindByAuthReqID, expiry))
	if err := requests.Approve(ctx, rec.ID, rec.Subject, "", b.Now()); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	assertExpiryReads(t, rec.ExpiresAt,
		expiryOf("FindByAuthReqID after Approve", rec.ID, requests.FindByAuthReqID, expiry),
		expiryOf("Consume", rec.ID, requests.Consume, expiry))
}

func parExpiryRoundTrip(t *testing.T, f Factory) {
	b := f(t)
	pars := b.Store.PushedAuthRequests()
	rec := newPAR(b.Now(), "urn:expiry-kept")
	if err := pars.Save(context.Background(), rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	expiry := func(r *store.PushedAuthRequest) time.Time { return r.ExpiresAt }
	assertExpiryReads(t, rec.ExpiresAt,
		expiryOf("Find", rec.URI, pars.Find, expiry),
		expiryOf("Consume", rec.URI, pars.Consume, expiry))
}

func iatExpiryRoundTrip(t *testing.T, f Factory) {
	b := f(t)
	tokens := requireIATStore(t, b.Store)
	rec := newIAT(b.Now(), "expiry-kept", "hash-expiry-kept")
	if err := tokens.Put(context.Background(), rec); err != nil {
		t.Fatalf("Put: %v", err)
	}
	assertExpiryReads(t, rec.ExpiresAt, expiryOf("GetByHash", rec.HashedValue, tokens.GetByHash,
		func(r *store.InitialAccessToken) time.Time { return r.ExpiresAt }))
}

func sessionExpiryRoundTrip(t *testing.T, f Factory) {
	b := f(t)
	sessions := b.Store.Sessions()
	rec := newSession(b.Now(), "expiry-kept")
	if err := sessions.Save(context.Background(), rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	expiry := func(r *store.Session) time.Time { return r.ExpiresAt }
	assertExpiryReads(t, rec.ExpiresAt,
		expiryOf("Find", rec.ID, sessions.Find, expiry),
		expiryOf("ListByChooserGroup", rec.ChooserGroupID,
			func(ctx context.Context, group string) (*store.Session, error) {
				list, err := sessions.ListByChooserGroup(ctx, group)
				if err != nil {
					return nil, err
				}
				if len(list) != 1 {
					return nil, store.ErrNotFound
				}
				return list[0], nil
			}, expiry))
}

func interactionExpiryRoundTrip(t *testing.T, f Factory) {
	b := f(t)
	interactions := b.Store.Interactions()
	rec := newInteraction(b.Now(), "expiry-kept")
	if err := interactions.Save(context.Background(), rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	assertExpiryReads(t, rec.ExpiresAt, expiryOf("Find", rec.ID, interactions.Find,
		func(r *store.Interaction) time.Time { return r.ExpiresAt }))
}
