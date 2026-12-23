//go:build testcontainers

package oidcsql_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/testutil/storednumbers"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
)

func TestPostgres_KeepsTheValueOfNumbers(t *testing.T) {
	t.Parallel()
	runKeepsNumbers(t, newPostgresFactory(t))
}

func TestMySQL_KeepsTheValueOfNumbers(t *testing.T) {
	t.Parallel()
	runKeepsNumbers(t, newMySQLFactory(t))
}

// runKeepsNumbers pins that an engine may respell a number the OP accepts in
// authorization_details but never changes its value.
func runKeepsNumbers(t *testing.T, f contract.Factory) {
	t.Helper()
	b := f(t)
	for i, number := range []string{
		"0", "-0", "7", "10.50", "0.1", "1e2", "-1.5e-3", "0.30000000000000004", "100000000000000000000",
		"9007199254740993", "9223372036854775807", "-9223372036854775808",
		"1.7976931348623157e308", "2.2250738585072014e-308", "5e-324",
	} {
		sent := []map[string]any{{"type": "payment", "amount": json.Number(number)}}
		g := &store.Grant{
			ID: fmt.Sprintf("grant-%d", i), Subject: fmt.Sprintf("user-%d", i), ClientID: "client",
			AuthorizationDetails: sent, CreatedAt: contract.Reference, UpdatedAt: contract.Reference,
		}
		if err := b.Store.Grants().Save(t.Context(), g); err != nil {
			t.Errorf("%s: Save: %v", number, err)
			continue
		}
		got, err := b.Store.Grants().Find(t.Context(), g.ID)
		if err != nil {
			t.Fatalf("Find: %v", err)
		}
		if len(got.AuthorizationDetails) != 1 || !authorizationdetails.NewSet(sent).Has(got.AuthorizationDetails[0]) {
			t.Errorf("%s came back as %v", number, got.AuthorizationDetails)
		}
	}
}

func TestPostgres_ReturnsOneSpellingPerNumber(t *testing.T) {
	t.Parallel()
	b := newPostgresFactory(t)(t)
	storednumbers.RunRelease(t, b.Store, b.Now())
}

func TestMySQL_ReturnsOneSpellingPerNumber(t *testing.T) {
	t.Parallel()
	b := newMySQLFactory(t)(t)
	storednumbers.RunRelease(t, b.Store, b.Now())
}
