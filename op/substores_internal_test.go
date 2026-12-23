package op

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// unsetStore is a backend whose accessors all return an unset pointer.
type unsetStore struct{}

func (unsetStore) BeginTx(context.Context) (store.Tx, error) { return unsetTx{}, nil }

func (unsetStore) Clients() store.ClientStore {
	return (*struct{ store.ClientStore })(nil)
}

func (unsetStore) AuthorizationCodes() store.AuthorizationCodeStore {
	return (*struct{ store.AuthorizationCodeStore })(nil)
}

func (unsetStore) RefreshTokens() store.RefreshTokenStore {
	return (*struct{ store.RefreshTokenStore })(nil)
}

func (unsetStore) Grants() store.GrantStore {
	return (*struct{ store.GrantStore })(nil)
}

func (unsetStore) Sessions() store.SessionStore {
	return (*struct{ store.SessionStore })(nil)
}

func (unsetStore) PushedAuthRequests() store.PushedAuthRequestStore {
	return (*struct{ store.PushedAuthRequestStore })(nil)
}

func (unsetStore) Interactions() store.InteractionStore {
	return (*struct{ store.InteractionStore })(nil)
}

func (unsetStore) ConsumedJTIs() store.ConsumedJTIStore {
	return (*struct{ store.ConsumedJTIStore })(nil)
}

func (unsetStore) InitialAccessTokens() store.InitialAccessTokenStore {
	return (*struct{ store.InitialAccessTokenStore })(nil)
}

func (unsetStore) RegistrationAccessTokens() store.RegistrationAccessTokenStore {
	return (*struct {
		store.RegistrationAccessTokenStore
	})(nil)
}

func (unsetStore) AccessTokens() store.AccessTokenRegistry {
	return (*struct{ store.AccessTokenRegistry })(nil)
}

func (unsetStore) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return (*struct{ store.OpaqueAccessTokenStore })(nil)
}

func (unsetStore) GrantRevocations() store.GrantRevocationStore {
	return (*struct{ store.GrantRevocationStore })(nil)
}

func (unsetStore) Metadata() store.MetadataStore {
	return (*struct{ store.MetadataStore })(nil)
}

func (unsetStore) DeviceCodes() store.DeviceCodeStore {
	return (*struct{ store.DeviceCodeStore })(nil)
}

func (unsetStore) CIBARequests() store.CIBARequestStore {
	return (*struct{ store.CIBARequestStore })(nil)
}

// unsetTx is the transaction [unsetStore] opens.
type unsetTx struct{}

func (unsetTx) Commit() error   { return nil }
func (unsetTx) Rollback() error { return nil }

func (unsetTx) AuthorizationCodes() store.AuthorizationCodeStore {
	return (*struct{ store.AuthorizationCodeStore })(nil)
}

func (unsetTx) Grants() store.GrantStore {
	return (*struct{ store.GrantStore })(nil)
}

func (unsetTx) RefreshTokens() store.RefreshTokenStore {
	return (*struct{ store.RefreshTokenStore })(nil)
}

func (unsetTx) PushedAuthRequests() store.PushedAuthRequestStore {
	return (*struct{ store.PushedAuthRequestStore })(nil)
}

func (unsetTx) AccessTokens() store.AccessTokenRegistry {
	return (*struct{ store.AccessTokenRegistry })(nil)
}

func (unsetTx) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return (*struct{ store.OpaqueAccessTokenStore })(nil)
}

func (unsetTx) GrantRevocations() store.GrantRevocationStore {
	return (*struct{ store.GrantRevocationStore })(nil)
}

// TestSubstores_TypedNilReadsAsAbsent walks every accessor of [store.Store]
// and [store.Tx]: the endpoints compare the result with nil.
func TestSubstores_TypedNilReadsAsAbsent(t *testing.T) {
	t.Parallel()

	opened, err := transactionalStore(unsetStore{}).BeginTx(t.Context())
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	for _, tc := range []struct {
		iface reflect.Type
		view  any
	}{
		{reflect.TypeFor[store.Store](), (&config{store: unsetStore{}}).substores()},
		{reflect.TypeFor[store.Tx](), opened},
	} {
		walked := 0
		for i := range tc.iface.NumMethod() {
			method := tc.iface.Method(i)
			if method.Type.NumIn() != 0 || method.Type.Out(0) == reflect.TypeFor[error]() {
				continue
			}
			walked++
			if got := reflect.ValueOf(tc.view).MethodByName(method.Name).Call(nil)[0]; !got.IsNil() {
				t.Errorf("%s.%s() = %v, want an untyped nil", tc.iface.Name(), method.Name, got.Elem().Type())
			}
		}
		if walked == 0 {
			t.Errorf("%s: no accessor walked", tc.iface.Name())
		}
	}
}

// TestSubstores_AreReadThroughTheView fails when a file of this package reads
// a substore from the configured store directly, which skips the nil rule.
func TestSubstores_AreReadThroughTheView(t *testing.T) {
	t.Parallel()

	direct := regexp.MustCompile(`\bc(?:fg)?\.store\.[A-Z]\w*\(\)`)
	if !direct.MatchString("p.cfg.store.Grants()") {
		t.Fatal("the pattern does not match a direct read")
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(name) //nolint:gosec // a file of this package.
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		for _, hit := range direct.FindAllString(string(body), -1) {
			t.Errorf("%s reads %s; use substores()", name, hit)
		}
	}
}
