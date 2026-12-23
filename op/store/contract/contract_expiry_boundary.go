package contract

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// expiryBoundary checks one substore at the instant a record expires: with
// the clock exactly on ExpiresAt the record is gone, and one second earlier
// it is live. save stores a record under id with the given expiry.
func expiryBoundary(
	save func(ctx context.Context, b Backend, id string, expiresAt time.Time) error,
	find func(ctx context.Context, b Backend, id string) error,
) func(*testing.T, Factory) {
	return func(t *testing.T, f Factory) {
		b := f(t)
		ctx := context.Background()
		const ttl = time.Minute
		if err := save(ctx, b, "boundary-dead", b.Now()); err != nil {
			t.Fatalf("save a record expiring now: %v", err)
		}
		if err := find(ctx, b, "boundary-dead"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("lookup at exactly ExpiresAt: want ErrNotFound, got %v", err)
		}
		if err := save(ctx, b, "boundary-live", b.Now().Add(ttl)); err != nil {
			t.Fatalf("save a live record: %v", err)
		}
		if b.Advance != nil {
			b.Advance(ttl - time.Second)
		}
		if err := find(ctx, b, "boundary-live"); err != nil {
			t.Fatalf("lookup before ExpiresAt: %v", err)
		}
		if b.Advance == nil {
			return
		}
		b.Advance(time.Second)
		if err := find(ctx, b, "boundary-live"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("lookup once the clock reaches ExpiresAt: want ErrNotFound, got %v", err)
		}
	}
}

func authCodeExpiryBoundary(t *testing.T, f Factory) {
	expiryBoundary(func(ctx context.Context, b Backend, id string, at time.Time) error {
		rec := newAuthCode(b.Now(), id)
		rec.ExpiresAt = at
		return b.Store.AuthorizationCodes().Save(ctx, rec)
	}, func(ctx context.Context, b Backend, id string) error {
		_, err := b.Store.AuthorizationCodes().Find(ctx, id)
		return err
	})(t, f)
}

func refreshExpiryBoundary(t *testing.T, f Factory) {
	expiryBoundary(func(ctx context.Context, b Backend, id string, at time.Time) error {
		rec := newRefresh(b.Now(), id, nil)
		rec.ExpiresAt = at
		return b.Store.RefreshTokens().Save(ctx, rec)
	}, func(ctx context.Context, b Backend, id string) error {
		_, err := b.Store.RefreshTokens().Find(ctx, id)
		return err
	})(t, f)
}

func sessionExpiryBoundary(t *testing.T, f Factory) {
	expiryBoundary(func(ctx context.Context, b Backend, id string, at time.Time) error {
		rec := newSession(b.Now(), id)
		rec.ExpiresAt = at
		return b.Store.Sessions().Save(ctx, rec)
	}, func(ctx context.Context, b Backend, id string) error {
		_, err := b.Store.Sessions().Find(ctx, id)
		return err
	})(t, f)
}

func parExpiryBoundary(t *testing.T, f Factory) {
	expiryBoundary(func(ctx context.Context, b Backend, id string, at time.Time) error {
		rec := newPAR(b.Now(), id)
		rec.ExpiresAt = at
		return b.Store.PushedAuthRequests().Save(ctx, rec)
	}, func(ctx context.Context, b Backend, id string) error {
		_, err := b.Store.PushedAuthRequests().Find(ctx, id)
		return err
	})(t, f)
}

func interactionExpiryBoundary(t *testing.T, f Factory) {
	expiryBoundary(func(ctx context.Context, b Backend, id string, at time.Time) error {
		rec := newInteraction(b.Now(), id)
		rec.ExpiresAt = at
		return b.Store.Interactions().Save(ctx, rec)
	}, func(ctx context.Context, b Backend, id string) error {
		_, err := b.Store.Interactions().Find(ctx, id)
		return err
	})(t, f)
}

// deviceCodeExpiryBoundary also covers a state transition, which a backend
// may guard with an expression of its own.
func deviceCodeExpiryBoundary(t *testing.T, f Factory) {
	userCode := func(id string) string { return "UC-" + id }
	expiryBoundary(func(ctx context.Context, b Backend, id string, at time.Time) error {
		rec := newDeviceCode(b.Now(), id, userCode(id))
		rec.ExpiresAt = at
		return requireDeviceCodes(t, b.Store).Save(ctx, rec)
	}, func(ctx context.Context, b Backend, id string) error {
		_, byDevice := b.Store.DeviceCodes().FindByDeviceCode(ctx, id)
		_, byUser := b.Store.DeviceCodes().FindByUserCode(ctx, userCode(id))
		if byDevice != nil && byUser != nil {
			if err := b.Store.DeviceCodes().Deny(ctx, id, "late"); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("Deny at ExpiresAt: want ErrNotFound, got %v", err)
			}
			return byUser
		}
		return errors.Join(byDevice, byUser)
	})(t, f)
}

func cibaRequestExpiryBoundary(t *testing.T, f Factory) {
	expiryBoundary(func(ctx context.Context, b Backend, id string, at time.Time) error {
		rec := newCIBARequest(b.Now(), id)
		rec.ExpiresAt = at
		return requireCIBA(t, b.Store).Save(ctx, rec)
	}, func(ctx context.Context, b Backend, id string) error {
		_, err := b.Store.CIBARequests().FindByAuthReqID(ctx, id)
		if err != nil {
			if late := b.Store.CIBARequests().Deny(ctx, id, "late"); !errors.Is(late, store.ErrNotFound) {
				t.Errorf("Deny at ExpiresAt: want ErrNotFound, got %v", late)
			}
		}
		return err
	})(t, f)
}

// emailOTPExpiryBoundary pins both of a challenge's instants: the code stops
// redeeming at ExpiresAt, the record stops being returned at RetainUntil.
func emailOTPExpiryBoundary(t *testing.T, b EmailOTPBackend) {
	ctx := context.Background()
	rec := emailOTPContractRecord(b.Now())
	rec.ExpiresAt = b.Now()
	rec.RetainUntil = b.Now().Add(time.Hour)
	if err := b.Store.Put(ctx, rec); err != nil {
		t.Fatalf("Put: %v", err)
	}
	stored, err := b.Store.Get(ctx, rec.Subject)
	if err != nil {
		t.Fatalf("Get within retention: %v", err)
	}
	if err := b.Store.Consume(ctx, stored); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Consume at exactly ExpiresAt: want ErrNotFound, got %v", err)
	}
	rec.RetainUntil = b.Now()
	if err := b.Store.Put(ctx, rec); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := b.Store.Get(ctx, rec.Subject); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Get at exactly RetainUntil: want ErrNotFound, got %v", err)
	}
}
