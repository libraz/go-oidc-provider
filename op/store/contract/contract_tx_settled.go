package contract

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// txHandleExtensions lists the opt-in interfaces a substore handle of a
// transaction may implement on top of the one its accessor returns.
//
//nolint:gochecknoglobals // lookup table; read-only.
var txHandleExtensions = []reflect.Type{
	typeOf[store.GrantClientLister](),
	typeOf[store.GrantSubjectLister](),
	typeOf[store.RefreshChainResolver](),
	typeOf[store.RefreshRetryResponseStore](),
	typeOf[store.OpaqueAccessTokenChainRevoker](),
	typeOf[store.IssuanceRevocationChecker](),
	typeOf[store.RevokeByClient](),
}

// txEveryMethodAfterCommit calls every method reachable through a committed
// transaction, once with empty keys and once with keys that name nothing. The
// empty key is a separate case because a backend may answer it without
// touching the transaction, and for a revocation check that answer is "not
// revoked".
func txEveryMethodAfterCommit(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	tx := beginTx(t, txr, ctx)
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	accessors := typeOf[store.Tx]()
	for i := range accessors.NumMethod() {
		accessor := accessors.Method(i)
		if accessor.Type.NumOut() != 1 || accessor.Type.Out(0).Kind() != reflect.Interface || accessor.Type.Out(0) == typeOf[error]() {
			continue
		}
		handle := reflect.ValueOf(tx).MethodByName(accessor.Name).Call(nil)[0]
		if handle.IsNil() {
			continue
		}
		handle = handle.Elem()
		assertSurfaceSettled(t, accessor.Name, handle, accessor.Type.Out(0), b.Now())
		for _, extension := range txHandleExtensions {
			if handle.Type().Implements(extension) {
				assertSurfaceSettled(t, accessor.Name, handle, extension, b.Now())
			}
		}
	}
}

// assertSurfaceSettled calls every method of surface on handle, which
// accessor returned from a committed transaction.
func assertSurfaceSettled(t *testing.T, accessor string, handle reflect.Value, surface reflect.Type, now time.Time) {
	t.Helper()
	for m := range surface.NumMethod() {
		name := surface.Method(m).Name
		for _, key := range []string{"", "tx-settled-key"} {
			err := callSettled(context.Background(), handle.MethodByName(name), key, now)
			if !errors.Is(err, store.ErrTxRequired) {
				t.Errorf("%s().%s with key %q through a committed Tx: want an error satisfying store.ErrTxRequired, got %v",
					accessor, name, key, err)
			}
		}
	}
}

// callSettled calls method with key in every string it takes, directly or as
// a field of a record, and returns its error.
func callSettled(ctx context.Context, method reflect.Value, key string, now time.Time) error {
	args := make([]reflect.Value, method.Type().NumIn())
	for i := range args {
		in := method.Type().In(i)
		switch {
		case in == typeOf[context.Context]():
			args[i] = reflect.ValueOf(ctx)
		case in.Kind() == reflect.Pointer:
			args[i] = reflect.New(in.Elem())
			fillSettled(args[i].Elem(), key, now)
		default:
			args[i] = reflect.New(in).Elem()
			fillSettled(args[i], key, now)
		}
	}
	out := method.Call(args)
	err, _ := out[len(out)-1].Interface().(error)
	return err
}

func fillSettled(v reflect.Value, key string, now time.Time) {
	switch {
	case v.Type() == typeOf[time.Time]():
		v.Set(reflect.ValueOf(now))
	case v.Kind() == reflect.String:
		v.SetString(key)
	case v.Kind() == reflect.Int:
		v.SetInt(1)
	case v.Kind() == reflect.Struct:
		for i := range v.NumField() {
			fillSettled(v.Field(i), key, now)
		}
	}
}
