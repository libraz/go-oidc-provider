package op

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// coreOnlyStore hides every optional extension of the substores it returns,
// the way a decorator that embeds only the core interfaces does.
type coreOnlyStore struct {
	store.Store
	backing *inmem.Store
}

func newCoreOnlyStore() coreOnlyStore {
	st := inmem.New()
	return coreOnlyStore{Store: st, backing: st}
}

func (s coreOnlyStore) Grants() store.GrantStore {
	return struct{ store.GrantStore }{s.backing.Grants()}
}

func (s coreOnlyStore) RefreshTokens() store.RefreshTokenStore {
	return struct{ store.RefreshTokenStore }{s.backing.RefreshTokens()}
}

func (s coreOnlyStore) AccessTokens() store.AccessTokenRegistry {
	return struct{ store.AccessTokenRegistry }{s.backing.AccessTokens()}
}

func (s coreOnlyStore) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return struct{ store.OpaqueAccessTokenStore }{s.backing.OpaqueAccessTokens()}
}

func (s coreOnlyStore) GrantRevocations() store.GrantRevocationStore {
	return struct{ store.GrantRevocationStore }{s.backing.GrantRevocations()}
}

func (s coreOnlyStore) DeviceCodes() store.DeviceCodeStore {
	return struct{ store.DeviceCodeStore }{s.backing.DeviceCodes()}
}

func (s coreOnlyStore) CIBARequests() store.CIBARequestStore {
	return struct{ store.CIBARequestStore }{s.backing.CIBARequests()}
}

func (s coreOnlyStore) ClientRegistry() (store.ClientRegistry, bool) {
	return struct{ store.ClientRegistry }{s.backing}, true
}

func (s coreOnlyStore) SSFStreams() store.SSFStreamStore {
	return struct{ store.SSFStreamStore }{s.backing.SSFStreams()}
}

func (s coreOnlyStore) SSFEvents() store.SSFEventStore { return s.backing.SSFEvents() }

// unreportedStoreInterfaces are the op/store interfaces the startup line
// leaves out, grouped by why.
var unreportedStoreInterfaces = map[string][]string{
	"core": {
		"Store", "Tx", "AccessTokenRegistry", "AuthorizationCodeStore", "CIBARequestStore", "ClientStore",
		"ConsumedJTIStore", "DeviceCodeStore", "GrantRevocationStore", "GrantStore", "InitialAccessTokenStore",
		"InteractionStore", "MetadataStore", "OpaqueAccessTokenStore", "PushedAuthRequestStore",
		"RefreshTokenStore", "RegistrationAccessTokenStore", "SessionStore",
	},
	"passed to an option": {
		"AuthnLockoutStore", "EmailOTPStore", "PasskeyStore", "RecoveryStore", "TOTPStore",
		"UserPasswordStore", "UserStore",
	},
	"required by New when used": {
		"AuthnLockoutProvider", "ClientRegistry", "GrantClientLister", "InteractionStoreCAS",
		"RefreshRetryResponseStore", "SSFEventStore", "SSFStreamStore", "SharedSignalsStore",
		"StaticClientReconciler", "Transactional",
	},
	"required by ForgetSubject":                                  {"AuthnLockoutDeleter", "SessionSubjectDeleter"},
	"Find answers the same unless the backend stores digests":    {"RefreshChainResolver"},
	"a backend without a schema has nothing to check":            {"SchemaValidator"},
	"has a startup line of its own":                              {"SessionDurabilityReporter"},
	"belongs to the store of the password step, not to op.Store": {"UserPasswordHashUpdater"},
}

// TestMissingStoreCapabilities_NamesEveryOptionalExtension hides every
// extension from a configuration that uses all of them. An interface added to
// op/store fails here until it is reported or listed as unreported.
func TestMissingStoreCapabilities_NamesEveryOptionalExtension(t *testing.T) {
	t.Parallel()

	missing := func(st store.Store) []string {
		return (&config{
			store:         st,
			dcr:           &DynamicRegistration{},
			sharedSignals: true,
			grants:        []grant.Type{grant.RefreshToken, grant.DeviceCode, grant.CIBA},
		}).missingStoreCapabilities()
	}
	if got := missing(inmem.New()); len(got) != 0 {
		t.Errorf("bundled store: missing %v, want none", got)
	}
	if got := (&config{store: newCoreOnlyStore()}).missingStoreCapabilities(); len(got) != 2 {
		t.Errorf("no feature enabled: missing %v, want the two revocation capabilities", got)
	}

	classified := map[string]int{}
	for _, names := range unreportedStoreInterfaces {
		for _, name := range names {
			classified[name]++
		}
	}
	labels := missing(newCoreOnlyStore())
	// One interface, several substores: each row is a separate gap.
	for _, substore := range []string{"RefreshTokens", "Grants", "AccessTokens", "OpaqueAccessTokens"} {
		if label := substore + ": store.RevokeByClient"; !slices.Contains(labels, label) {
			t.Errorf("missing %v, want it to name %q", labels, label)
		}
	}
	reported := map[string]bool{}
	for _, label := range labels {
		_, name, _ := strings.Cut(label, "store.")
		reported[name] = true
	}
	for name := range reported {
		classified[name]++
	}

	for _, name := range exportedStoreInterfaces(t) {
		if classified[name] != 1 {
			t.Errorf("store.%s: classified %d times, want once: report it in missingStoreCapabilities or list why not",
				name, classified[name])
		}
		delete(classified, name)
	}
	for name := range classified {
		t.Errorf("store.%s is classified but op/store does not declare it", name)
	}
}

// exportedStoreInterfaces lists the interface types op/store declares.
func exportedStoreInterfaces(tb testing.TB) []string {
	tb.Helper()
	files, err := filepath.Glob(filepath.Join("store", "*.go"))
	if err != nil {
		tb.Fatalf("Glob: %v", err)
	}
	var names []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			tb.Fatalf("ParseFile: %v", err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if spec, ok := n.(*ast.TypeSpec); ok && spec.Name.IsExported() {
				if _, ok := spec.Type.(*ast.InterfaceType); ok {
					names = append(names, spec.Name.Name)
				}
			}
			return true
		})
	}
	if len(names) < 45 {
		tb.Fatalf("found %d interfaces in op/store, want at least 45", len(names))
	}
	return names
}
