package op

import (
	"context"

	"github.com/libraz/go-oidc-provider/internal/nilcheck"
	"github.com/libraz/go-oidc-provider/op/store"
)

// substores reads the substores of the configured [store.Store]. Every read
// in this package goes through it: an accessor that returns an unset pointer
// field yields a typed nil, which the endpoints' `== nil` checks for an
// absent optional substore would miss.
func (c *config) substores() substoreView { return substoreView{inner: c.store} }

// absentIfNil returns the untyped nil for a typed-nil substore.
func absentIfNil[T any](substore T) T {
	if nilcheck.IsNil(substore) {
		var absent T
		return absent
	}
	return substore
}

// substoreView holds the store in a named field rather than embedding it, so
// a new [store.Store] accessor does not compile until it is added here.
type substoreView struct{ inner store.Store }

var _ store.Store = substoreView{}

func (s substoreView) Clients() store.ClientStore {
	clients := absentIfNil(s.inner.Clients())
	if clients == nil {
		return nil
	}
	return exactClientStore{clients}
}

func (s substoreView) AuthorizationCodes() store.AuthorizationCodeStore {
	return absentIfNil(s.inner.AuthorizationCodes())
}

func (s substoreView) RefreshTokens() store.RefreshTokenStore {
	return absentIfNil(s.inner.RefreshTokens())
}

func (s substoreView) Grants() store.GrantStore {
	return absentIfNil(s.inner.Grants())
}

func (s substoreView) Sessions() store.SessionStore {
	return absentIfNil(s.inner.Sessions())
}

func (s substoreView) PushedAuthRequests() store.PushedAuthRequestStore {
	return absentIfNil(s.inner.PushedAuthRequests())
}

func (s substoreView) Interactions() store.InteractionStore {
	return absentIfNil(s.inner.Interactions())
}

func (s substoreView) ConsumedJTIs() store.ConsumedJTIStore {
	return absentIfNil(s.inner.ConsumedJTIs())
}

func (s substoreView) InitialAccessTokens() store.InitialAccessTokenStore {
	return absentIfNil(s.inner.InitialAccessTokens())
}

func (s substoreView) RegistrationAccessTokens() store.RegistrationAccessTokenStore {
	return absentIfNil(s.inner.RegistrationAccessTokens())
}

func (s substoreView) AccessTokens() store.AccessTokenRegistry {
	return absentIfNil(s.inner.AccessTokens())
}

func (s substoreView) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return absentIfNil(s.inner.OpaqueAccessTokens())
}

func (s substoreView) GrantRevocations() store.GrantRevocationStore {
	return absentIfNil(s.inner.GrantRevocations())
}

func (s substoreView) Metadata() store.MetadataStore {
	return absentIfNil(s.inner.Metadata())
}

func (s substoreView) DeviceCodes() store.DeviceCodeStore {
	return absentIfNil(s.inner.DeviceCodes())
}

func (s substoreView) CIBARequests() store.CIBARequestStore {
	return absentIfNil(s.inner.CIBARequests())
}

// transactionalStore returns s's transactions, or nil when s has none.
func transactionalStore(s store.Store) store.Transactional {
	tx, ok := s.(store.Transactional)
	if !ok || nilcheck.IsNil(tx) {
		return nil
	}
	return substoreTransactions{inner: tx}
}

// substoreTransactions applies the [substoreView] rule inside a transaction.
type substoreTransactions struct{ inner store.Transactional }

func (s substoreTransactions) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.inner.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return substoreTx{inner: tx}, nil
}

type substoreTx struct{ inner store.Tx }

func (s substoreTx) Commit() error   { return s.inner.Commit() }
func (s substoreTx) Rollback() error { return s.inner.Rollback() }

func (s substoreTx) AuthorizationCodes() store.AuthorizationCodeStore {
	return absentIfNil(s.inner.AuthorizationCodes())
}

func (s substoreTx) Grants() store.GrantStore {
	return absentIfNil(s.inner.Grants())
}

func (s substoreTx) RefreshTokens() store.RefreshTokenStore {
	return absentIfNil(s.inner.RefreshTokens())
}

func (s substoreTx) PushedAuthRequests() store.PushedAuthRequestStore {
	return absentIfNil(s.inner.PushedAuthRequests())
}

func (s substoreTx) AccessTokens() store.AccessTokenRegistry {
	return absentIfNil(s.inner.AccessTokens())
}

func (s substoreTx) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return absentIfNil(s.inner.OpaqueAccessTokens())
}

func (s substoreTx) GrantRevocations() store.GrantRevocationStore {
	return absentIfNil(s.inner.GrantRevocations())
}
