package subject_test

import (
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/subject"
)

// TestPairwise_RedirectSectorIsStable pins the sub issued to a client whose
// sector comes from its redirect URIs. The value is stored by relying
// parties: a change here signs every such user in as a stranger.
func TestPairwise_RedirectSectorIsStable(t *testing.T) {
	t.Parallel()

	const want = "srhvCfCiLBkxTuBTN9KUoFQHRVvo7Jt0GxE88ohC83k" // SHA-256(salt ":" "app.example" ":" "user-1")
	g := subject.Pairwise(fixedSalt())
	for name, uris := range map[string][]string{
		"one URI":              {"https://app.example/cb"},
		"mixed case and port":  {"https://App.Example:8443/cb"},
		"two URIs on one host": {"https://app.example/a", "https://APP.example/b"},
		"private-use scheme":   {"com.example.app:/cb", "https://app.example/cb"},
		"unparsable entry":     {"https://%zz/", "https://app.example/cb"},
	} {
		got, err := g.Generate(t.Context(), subject.GeneratorInput{
			InternalUserID: "user-1", Client: &store.Client{ID: "c", RedirectURIs: uris},
		})
		if err != nil || string(got) != want {
			t.Errorf("%s: Generate = (%q, %v), want %q", name, got, err, want)
		}
	}
	for name, uris := range map[string][]string{
		"none":      nil,
		"no host":   {"com.example.app:/cb"},
		"two hosts": {"https://app.example/cb", "https://other.example/cb"},
	} {
		if _, err := g.Generate(t.Context(), subject.GeneratorInput{
			InternalUserID: "user-1", Client: &store.Client{ID: "c", RedirectURIs: uris},
		}); !errors.Is(err, subject.ErrSectorUnresolved) {
			t.Errorf("%s: err = %v, want ErrSectorUnresolved", name, err)
		}
	}
}
