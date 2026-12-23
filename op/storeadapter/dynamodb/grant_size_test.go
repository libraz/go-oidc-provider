//go:build testcontainers

package oidcdynamo_test

import (
	"reflect"
	"testing"

	oidcdynamo "github.com/libraz/go-oidc-provider/op/storeadapter/dynamodb"
)

// The engine takes the largest grants and returns them unchanged.
func TestDynamoDB_StoresTheLargestGrants(t *testing.T) {
	t.Parallel()
	grants := newIsolatedStore(t, "largest_grants_").Grants()
	for name, grant := range oidcdynamo.LargestGrants(t) {
		if err := grants.Save(t.Context(), grant); err != nil {
			t.Errorf("%s: Save: %v", name, err)
			continue
		}
		got, err := grants.Find(t.Context(), grant.ID)
		if err != nil {
			t.Fatalf("%s: Find: %v", name, err)
		}
		if !reflect.DeepEqual(got, grant) {
			t.Errorf("%s: the stored grant differs", name)
		}
	}
}
