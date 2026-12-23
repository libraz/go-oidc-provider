package authorizeendpoint

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/op/store"
)

// numberedDetails returns n elements whose ids count up from from, each
// carrying size bytes of filler.
func numberedDetails(from, n, size int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = map[string]any{"type": "payment", "id": strconv.Itoa(from + i), "note": strings.Repeat("<", size)}
	}
	return out
}

// Every write of a grant leaves it within its limit. The ordinary paths drop
// the oldest elements; a merge that adds to a full grant is refused.
func TestGrantWrites_KeepTheDetailLimit(t *testing.T) {
	t.Parallel()

	const large = 1 << 14
	request := numberedDetails(100, 1, large/2)
	upsert := func(ctx context.Context, d resolved, action string, add []map[string]any) (int, error) {
		_, dropped, err := upsertGrant(ctx, d, grantUpsert{
			Subject: "user-1", ClientID: "client-1", GMAction: action, GMGrantID: "grant-1", AuthorizationDetails: add,
		})
		return dropped, err
	}
	paths := map[string]func(context.Context, resolved, []map[string]any) (int, error){
		"ordinary": func(ctx context.Context, d resolved, add []map[string]any) (int, error) {
			return upsert(ctx, d, "", add)
		},
		"merge": func(ctx context.Context, d resolved, add []map[string]any) (int, error) {
			return upsert(ctx, d, gmActionMerge, add)
		},
		"silent": func(ctx context.Context, d resolved, add []map[string]any) (int, error) {
			_, dropped, err := resolveSilentGrant(ctx, d,
				&authorize.Request{ClientID: "client-1", AuthorizationDetails: add},
				authorizeHint{grant: &store.Grant{ID: "grant-1"}}, grantAuthContext{ACR: "urn:acr:2"})
			return dropped, err
		},
	}
	for name, tc := range map[string]struct {
		path          string
		stored, added []map[string]any
		first         string // id of the oldest element left
		dropped       int
		refused       bool
	}{
		"ordinary, many small elements":       {"ordinary", numberedDetails(0, 1000, 1), request, "0", 0, false},
		"ordinary, past the limit":            {"ordinary", numberedDetails(0, 15, large), numberedDetails(100, 2, large), "2", 2, false},
		"ordinary, over it, nothing added":    {"ordinary", numberedDetails(0, 20, large), nil, "5", 5, false},
		"ordinary, over it, oldest requested": {"ordinary", numberedDetails(0, 20, large), numberedDetails(0, 1, large), "0", 5, false},
		"silent, over it":                     {"silent", numberedDetails(0, 20, large), nil, "5", 5, false},
		"merge, many small elements":          {"merge", numberedDetails(0, 1000, 1), request, "0", 0, false},
		"merge, past the limit":               {"merge", numberedDetails(0, 15, large), numberedDetails(100, 1, large), "0", 0, true},
		"merge, over it, nothing added":       {"merge", numberedDetails(0, 20, large), nil, "5", 5, false},
		"merge, past it, with duplicates": {
			"merge", append(numberedDetails(0, 15, large), numberedDetails(0, 5, large)...), numberedDetails(100, 1, large), "0", 0, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := &store.Grant{ID: "grant-1", Subject: "user-1", ClientID: "client-1", AuthorizationDetails: tc.stored}
			grants := &corruptGrantStore{findResult: g, findBySubjectResult: g}
			deps := resolveDeps(Deps{Grants: grants})
			dropped, err := paths[tc.path](context.Background(), deps, tc.added)
			if tc.refused {
				if !errors.Is(err, errGrantDetailsTooLarge) || grants.saved != nil {
					t.Fatalf("err = %v, saved = %t; want a refusal and no write", err, grants.saved != nil)
				}
				return
			}
			if err != nil || grants.saved == nil {
				t.Fatalf("err = %v, saved = %t", err, grants.saved != nil)
			}
			got := grants.saved.AuthorizationDetails
			if dropped != tc.dropped || got[0]["id"] != tc.first {
				t.Errorf("dropped = %d, oldest left = %v; want %d and %s", dropped, got[0]["id"], tc.dropped, tc.first)
			}
			if !authorizationdetails.WithinGrantLimit(got, 0) {
				t.Error("the stored list is over the limit")
			}
		})
	}
}

// A grant_id no store can hold is answered as an unknown one, without a lookup.
func TestMutateManagedGrant_UnstorableGrantIDIsUnknown(t *testing.T) {
	t.Parallel()
	for name, id := range map[string]string{
		"too long": strings.Repeat("g", identifier.MaxLen+1), "NUL": "g\x00", "invalid UTF-8": "g\xff",
	} {
		for _, action := range []string{gmActionReplace, gmActionMerge} {
			grants := &corruptGrantStore{findErr: errors.New("the store was asked")}
			_, _, err := mutateManagedGrant(context.Background(), resolved{Deps: Deps{Grants: grants}}, grantUpsert{
				Subject: "user-1", ClientID: "client-1", GMAction: action, GMGrantID: id,
			})
			if !errors.Is(err, errGrantNotOwned) {
				t.Errorf("%s, %s: err = %v, want errGrantNotOwned", action, name, err)
			}
		}
	}
}
