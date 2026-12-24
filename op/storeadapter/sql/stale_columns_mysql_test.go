//go:build testcontainers

package oidcsql_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestMySQL_SchemaCheckSeesUnappliedColumnChanges pins that a MySQL schema
// which has every column but not the lengths and collations of 000007 fails
// the checks instead of the request that first needs them.
func TestMySQL_SchemaCheckSeesUnappliedColumnChanges(t *testing.T) {
	t.Parallel()
	onSupportedMySQL(t, testSchemaCheckSeesUnappliedColumnChanges)
}

func testSchemaCheckSeesUnappliedColumnChanges(t *testing.T, image string) { //nolint:thelper // a test body: a failure names its own line.
	e := mysqlServerEngine(t, image)

	t.Run("substores of the previous level", func(t *testing.T) {
		t.Parallel()
		db := e.openDB(t)
		s := e.newStore(t, db)
		e.applyThrough(t, s, db, latestVersion-1)
		for _, c := range []struct {
			substore any
			want     []string
		}{
			{s.Clients(), []string{"column id of oidc_clients has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.AuthorizationCodes(), []string{"column grant_id of oidc_authorization_codes has collation utf8mb4_0900_ai_ci, not utf8mb4_0900_bin", "column nonce of oidc_authorization_codes holds 255", "column state of oidc_authorization_codes holds 255", "column client_id of oidc_authorization_codes has collation utf8mb4_bin, not utf8mb4_0900_bin", "column subject of oidc_authorization_codes has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.RefreshTokens(), []string{"column grant_id of oidc_refresh_tokens has collation utf8mb4_0900_ai_ci, not utf8mb4_0900_bin", "column nonce of oidc_refresh_tokens holds 255", "column client_id of oidc_refresh_tokens has collation utf8mb4_bin, not utf8mb4_0900_bin", "column subject of oidc_refresh_tokens has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.AccessTokens(), []string{"column grant_id of oidc_access_tokens has collation utf8mb4_0900_ai_ci, not utf8mb4_0900_bin", "column client_id of oidc_access_tokens has collation utf8mb4_bin, not utf8mb4_0900_bin", "column subject of oidc_access_tokens has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.OpaqueAccessTokens(), []string{"column grant_id of oidc_opaque_access_tokens has collation utf8mb4_0900_ai_ci, not utf8mb4_0900_bin", "column acr of oidc_opaque_access_tokens holds 64", "column client_id of oidc_opaque_access_tokens has collation utf8mb4_bin, not utf8mb4_0900_bin", "column subject of oidc_opaque_access_tokens has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.Grants(), []string{"column acr of oidc_grants holds 64", "column id of oidc_grants has collation utf8mb4_0900_ai_ci, not utf8mb4_0900_bin", "column client_id of oidc_grants has collation utf8mb4_bin, not utf8mb4_0900_bin", "column subject of oidc_grants has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.Sessions(), []string{"column acr of oidc_sessions holds 64", "column id of oidc_sessions has collation utf8mb4_0900_ai_ci, not utf8mb4_0900_bin", "column subject of oidc_sessions has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.GrantRevocations(), []string{"column grant_id of oidc_revoked_jtis has collation utf8mb4_0900_ai_ci, not utf8mb4_0900_bin", "column grant_id of oidc_grant_revocations has collation utf8mb4_0900_ai_ci, not utf8mb4_0900_bin"}},
			{s.PushedAuthRequests(), []string{"column client_id of oidc_par_records has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.Interactions(), []string{"column id of oidc_interactions has collation utf8mb4_0900_ai_ci, not utf8mb4_0900_bin", "column client_id of oidc_interactions has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.RegistrationAccessTokens(), []string{"column client_id of oidc_registration_access_tokens has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.DeviceCodes(), []string{"column deny_reason of oidc_device_codes holds 64", "column client_id of oidc_device_codes has collation utf8mb4_bin, not utf8mb4_0900_bin", "column subject of oidc_device_codes has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.CIBARequests(), []string{"column deny_reason of oidc_ciba_requests holds 64", "column client_id of oidc_ciba_requests has collation utf8mb4_bin, not utf8mb4_0900_bin", "column subject of oidc_ciba_requests has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.Users(), []string{"column subject of oidc_users has collation utf8mb4_bin, not utf8mb4_0900_bin", "column username of oidc_users has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.TOTPs(), []string{"column subject of oidc_totp_secrets has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.Passkeys(), []string{"column subject of oidc_passkeys has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.RecoveryCodes(), []string{"column subject of oidc_recovery_codes has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.EmailOTPs(), []string{"column subject of oidc_email_otps has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
			{s.AuthnLockouts(), []string{"column subject of oidc_authn_lockouts has collation utf8mb4_bin, not utf8mb4_0900_bin"}},
		} {
			v, ok := c.substore.(store.SchemaValidator)
			if !ok {
				t.Fatalf("%T does not implement store.SchemaValidator", c.substore)
			}
			err := v.ValidateSchema(t.Context())
			for _, want := range append(c.want, "apply migration 000007") {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("%T ValidateSchema = %v, want it to contain %q", c.substore, err, want)
				}
			}
		}
	})

	t.Run("only the statements that add columns applied", func(t *testing.T) {
		t.Parallel()
		db := e.openDB(t)
		s := e.newStore(t, db)
		e.applyThrough(t, s, db, latestVersion-1)
		_, bodies := migrationFiles(t, s)
		statements := strings.Split(bodies[latestVersion-1], ";")
		for _, statement := range statements[:2] {
			if _, err := db.ExecContext(t.Context(), statement); err != nil {
				t.Fatalf("apply %s: %v", statement, err)
			}
		}
		if err := s.Migrate(t.Context()); err == nil || !strings.Contains(err.Error(), "apply migration 000007") {
			t.Fatalf("Migrate = %v, want a refusal that names migration 000007", err)
		}
		if n := tableCount(t, db, versionTable); n != 0 {
			t.Fatal("Migrate recorded a version for a schema it refused")
		}
	})
}
