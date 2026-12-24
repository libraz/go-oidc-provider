package tokenendpoint_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/op/store"
)

// issueHook runs during once a refresh token is stored, and keeps its ID.
type issueHook struct {
	store.RefreshTokenStore
	during func()
	saved  *string
}

func (s issueHook) Save(ctx context.Context, rt *store.RefreshToken) error {
	id := rt.ID
	if err := s.RefreshTokenStore.Save(ctx, rt); err != nil {
		return err
	}
	*s.saved = id
	s.during()
	return nil
}

// switchedGrants fails every read once down is true.
type switchedGrants struct {
	store.GrantStore
	down *bool
}

func (g switchedGrants) Find(ctx context.Context, id string) (*store.Grant, error) {
	if *g.down {
		return nil, errInjectedGrantFind
	}
	return g.GrantStore.Find(ctx, id)
}

// An OP without a tombstone store learns of a revocation from the missing
// grant record. It ends what came from an authorization code; a store that
// cannot answer ends nothing, and no other chain is judged.
func TestToken_GrantRecordGone(t *testing.T) {
	t.Parallel()
	type answer struct {
		status int
		code   string
	}
	var (
		issues  = answer{http.StatusOK, ""}
		refuses = answer{http.StatusBadRequest, "invalid_grant"}
		fault   = answer{http.StatusInternalServerError, "server_error"}
	)
	for name, tc := range map[string]struct {
		refresh bool // refresh_token request, authorization_code otherwise
		origin  store.RefreshTokenOrigin
		record  bool // the grant is stored
		noID    bool // the credential names no grant
		noStore bool // the OP has no grant store
		vanish  bool // the record goes while the tokens are issued
		down    bool // the grant store fails from then on
		want    answer
	}{
		"code":                           {record: true, want: issues},
		"code, record gone":              {want: refuses},
		"code, record goes during issue": {record: true, vanish: true, want: refuses},
		"code, store fails during issue": {record: true, down: true, want: fault},
		"code without a grant":           {noID: true, want: issues},
		"code, no grant store":           {noStore: true, want: issues},

		"refresh":                           {refresh: true, origin: store.RefreshOriginAuthCode, record: true, want: issues},
		"refresh, record gone":              {refresh: true, origin: store.RefreshOriginAuthCode, want: refuses},
		"refresh, record goes during issue": {refresh: true, origin: store.RefreshOriginAuthCode, record: true, vanish: true, want: refuses},
		"refresh, store fails during issue": {refresh: true, origin: store.RefreshOriginAuthCode, record: true, down: true, want: fault},
		"refresh without a grant":           {refresh: true, origin: store.RefreshOriginAuthCode, noID: true, want: issues},
		"refresh, no grant store":           {refresh: true, origin: store.RefreshOriginAuthCode, noStore: true, want: issues},

		"device_code chain, record gone":        {refresh: true, origin: store.RefreshOriginDeviceCode, want: issues},
		"CIBA chain, record gone":               {refresh: true, origin: store.RefreshOriginCIBA, want: issues},
		"custom-grant chain, record gone":       {refresh: true, origin: store.RefreshOriginCustomGrant, want: issues},
		"chain without an origin, record gone":  {refresh: true, want: issues},
		"device_code chain, record goes during": {refresh: true, origin: store.RefreshOriginDeviceCode, record: true, vanish: true, want: issues},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newCIBAFixture(t)
			const redirect = "https://rp.example/callback"
			f.client.GrantTypes = append(f.client.GrantTypes, "authorization_code")
			f.client.RedirectURIs = []string{redirect}
			if err := f.store.UpdateClient(ctx, f.client); err != nil {
				t.Fatalf("UpdateClient: %v", err)
			}
			seedSubject(t, f.store, "user-1")
			grantID := "grant-1"
			if tc.noID {
				grantID = ""
			}
			if tc.record {
				if err := f.store.Grants().Save(ctx, &store.Grant{
					ID: grantID, Subject: "user-1", ClientID: f.client.ID, Scope: []string{"openid"},
					CreatedAt: f.clock.now, UpdatedAt: f.clock.now,
				}); err != nil {
					t.Fatalf("Grants.Save: %v", err)
				}
			}

			var form url.Values
			if tc.refresh {
				if err := f.store.RefreshTokens().Save(ctx, &store.RefreshToken{
					ID: "refresh-1", ClientID: f.client.ID, Subject: "user-1", GrantID: grantID, Origin: tc.origin,
					Scope: []string{"openid"}, CreatedAt: f.clock.now, ExpiresAt: f.clock.now.Add(time.Hour),
				}); err != nil {
					t.Fatalf("RefreshTokens.Save: %v", err)
				}
				form = refreshForm("refresh-1", "")
			} else {
				verifier, challenge := pkcePair()
				if err := f.store.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{
					ID: "code-1", ClientID: f.client.ID, Subject: "user-1", GrantID: grantID,
					RedirectURI: redirect, Scope: []string{"openid"}, CodeChallenge: challenge, CodeChallengeMethod: "S256",
					CreatedAt: f.clock.now, ExpiresAt: f.clock.now.Add(time.Minute),
				}); err != nil {
					t.Fatalf("AuthorizationCodes.Save: %v", err)
				}
				form = authCodeForm("code-1", redirect, verifier)
			}

			var down bool
			var issued string
			var log bytes.Buffer
			f.deps.Audit = audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), audit.Discard())
			f.deps.RevocationStrategy = store.RevocationStrategyNone
			f.deps.Grants = switchedGrants{f.store.Grants(), &down}
			if tc.noStore {
				f.deps.Grants = nil
			}
			f.deps.RefreshTokens = issueHook{f.store.RefreshTokens(), func() {
				down = tc.down
				if tc.vanish {
					if err := f.store.Grants().Delete(ctx, grantID); err != nil {
						t.Errorf("Grants.Delete: %v", err)
					}
				}
			}, &issued}

			rec := f.post(t, form)
			got := answer{status: rec.Code}
			if rec.Code != http.StatusOK {
				got.code = cibaDecodeError(t, rec.Body.Bytes())
			}
			if got != tc.want {
				t.Fatalf("answer = %v, want %v; body=%s", got, tc.want, rec.Body.String())
			}
			if logged := strings.Contains(log.String(), "failure_stage=grant_lookup"); logged != (tc.want == fault) {
				t.Errorf("failure of the grant lookup logged = %t with answer %v: %s", logged, got, log.String())
			}
			if issued == "" {
				if tc.want == issues {
					t.Error("no refresh token was stored")
				}
				return
			}
			stored, err := f.store.RefreshTokens().Find(ctx, issued)
			if err != nil {
				t.Fatalf("RefreshTokens.Find: %v", err)
			}
			if stored.Revoked != (tc.want != issues) {
				t.Errorf("the issued refresh token: revoked = %t with answer %v", stored.Revoked, got)
			}
		})
	}
}
