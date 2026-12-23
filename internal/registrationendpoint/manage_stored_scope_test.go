package registrationendpoint_test

import (
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestManage_Update_StoredScope sends an update for a client whose record
// holds scopes the OP no longer registers: a held scope passes, and a scope
// new to the record is judged as at registration.
func TestManage_Update_StoredScope(t *testing.T) {
	t.Parallel()

	stored := []string{"openid", "日本", "retired", "a b"}
	for name, tc := range map[string]struct {
		scope  string
		status int
		want   []string
	}{
		"as read":                   {"openid 日本 retired a b", http.StatusOK, stored},
		"narrowed to held names":    {"openid retired", http.StatusOK, []string{"openid", "retired"}},
		"registered name added":     {"openid 日本 profile", http.StatusOK, []string{"openid", "日本", "profile"}},
		"unregistered name added":   {"openid unknown", http.StatusBadRequest, stored},
		"half of a name with space": {"openid a", http.StatusBadRequest, stored},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, op.DynamicRegistration{})
			created := f.register(t, nil)
			record, err := f.prov.Store.GetClient(t.Context(), created.clientID)
			if err != nil {
				t.Fatal(err)
			}
			record.Scopes = slices.Clone(stored)
			if err := f.prov.Store.UpdateClient(t.Context(), record); err != nil {
				t.Fatal(err)
			}
			body := minimalMetadata()
			body["scope"] = tc.scope
			resp := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, body)
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				raw, _ := io.ReadAll(resp.Body)
				t.Errorf("status = %d, want %d: %s", resp.StatusCode, tc.status, raw)
			}
			record, err = f.prov.Store.GetClient(t.Context(), created.clientID)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(record.Scopes, tc.want) {
				t.Errorf("stored scopes = %q, want %q", record.Scopes, tc.want)
			}
		})
	}
}
