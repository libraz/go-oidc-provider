package scenarios_test

import (
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// storeWithoutMetadata keeps no record of the subject configuration, so
// op.New cannot refuse a changed one.
type storeWithoutMetadata struct{ *inmem.Store }

func (storeWithoutMetadata) Metadata() store.MetadataStore { return nil }

// TestRefreshSubject_SaltChange restarts the OP with another pairwise salt,
// which moves the sub of every pairwise client. A chain that recorded its sub
// is refused; one that did not takes the new sub and is then held to it.
func TestRefreshSubject_SaltChange(t *testing.T) {
	t.Parallel()

	for _, format := range []op.AccessTokenFormat{op.AccessTokenFormatJWT, op.AccessTokenFormatOpaque} {
		for _, recorded := range []bool{true, false} {
			name := format.String() + "/recorded"
			if !recorded {
				name = format.String() + "/not recorded"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				before, tokens, _ := issuedSubjectFixture(t, format)
				issued := idTokenSub(t, tokens.Raw)
				if !recorded {
					rec, err := before.Store.RefreshTokens().Find(t.Context(), tokens.RefreshToken)
					if err != nil {
						t.Fatalf("Find: %v", err)
					}
					old := *rec
					old.ID, old.IssuedSubject = "refresh-token-without-issued-sub", ""
					if err := before.Store.RefreshTokens().Save(t.Context(), &old); err != nil {
						t.Fatalf("Save: %v", err)
					}
					tokens.RefreshToken = old.ID
				}
				after := testkit.NewProvider(t, testkit.WithOptions(
					op.WithStore(storeWithoutMetadata{before.Store}), op.WithUserStore(before.Store.Users()),
					op.WithAccessTokenFormat(format), op.WithFeature(feature.Introspect),
					op.WithPairwiseSubject([]byte("another-pairwise-salt-of-32-bytes!!")),
				))
				got := postRefreshToken(t, after, tokens.RefreshToken, opaqueClientID, opaqueClientSecret)
				if recorded {
					if got.StatusCode != http.StatusBadRequest || got.Raw["error"] != "invalid_grant" {
						t.Errorf("refresh: %d %v, want 400 invalid_grant", got.StatusCode, got.Raw)
					}
					return
				}
				healed := idTokenSub(t, got.Raw)
				if got.StatusCode != http.StatusOK || healed == issued {
					t.Fatalf("refresh: %d sub %v, want 200 with another sub than %v", got.StatusCode, healed, issued)
				}
				again := postRefreshToken(t, after, got.RefreshToken, opaqueClientID, opaqueClientSecret)
				if again.StatusCode != http.StatusOK || idTokenSub(t, again.Raw) != healed {
					t.Errorf("second refresh: %d, want 200 with sub %v", again.StatusCode, healed)
				}
			})
		}
	}
}
