package op

import (
	"reflect"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// storeWithoutSubstores returns nil for every substore whose absence
// validateStoreCapabilities reports.
type storeWithoutSubstores struct{ *inmem.Store }

func (storeWithoutSubstores) Clients() store.ClientStore                       { return nil }
func (storeWithoutSubstores) AuthorizationCodes() store.AuthorizationCodeStore { return nil }
func (storeWithoutSubstores) RefreshTokens() store.RefreshTokenStore           { return nil }
func (storeWithoutSubstores) Grants() store.GrantStore                         { return nil }
func (storeWithoutSubstores) Sessions() store.SessionStore                     { return nil }
func (storeWithoutSubstores) Interactions() store.InteractionStore             { return nil }
func (storeWithoutSubstores) ConsumedJTIs() store.ConsumedJTIStore             { return nil }
func (storeWithoutSubstores) PushedAuthRequests() store.PushedAuthRequestStore { return nil }

// A missing substore is reported by the method the embedder has to implement.
func TestNilSubstoreErrors_NameTheStoreMethod(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		cfg  *config
		want []string
	}{
		"browser flow with refresh and PAR": {
			cfg: &config{
				grants:   []grant.Type{grant.AuthorizationCode, grant.RefreshToken},
				features: []feature.Flag{feature.PAR},
			},
			want: []string{
				"Clients", "ConsumedJTIs", "Grants", "RefreshTokens",
				"AuthorizationCodes", "Sessions", "Interactions", "PushedAuthRequests",
			},
		},
		"client credentials": {
			cfg:  &config{grants: []grant.Type{grant.ClientCredentials}},
			want: []string{"Clients", "ConsumedJTIs"},
		},
		"client credentials with grant management": {
			cfg:  &config{grants: []grant.Type{grant.ClientCredentials}, grantManagementEnabled: true},
			want: []string{"Clients", "ConsumedJTIs", "Grants"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.cfg.store = storeWithoutSubstores{inmem.New()}
			var got []string
			for _, err := range tc.cfg.nilSubstoreErrors() {
				if _, rest, ok := strings.Cut(err.Error(), "Store."); ok {
					if method, _, ok := strings.Cut(rest, "() returned nil but "); ok {
						got = append(got, method)
					}
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("methods named = %v, want %v", got, tc.want)
			}
		})
	}
}

// Startup errors print a manifest label as the method to implement, so every
// label has to be one.
func TestStoreTableManifest_LabelsAreStoreMethods(t *testing.T) {
	t.Parallel()
	storeType := reflect.TypeFor[store.Store]()
	signalsType := reflect.TypeFor[store.SharedSignalsStore]()
	for _, row := range storeTableManifest {
		_, inStore := storeType.MethodByName(row.label)
		_, inSignals := signalsType.MethodByName(row.label)
		if !inStore && !inSignals {
			t.Errorf("label %q is no method of store.Store or store.SharedSignalsStore", row.label)
		}
	}
}
