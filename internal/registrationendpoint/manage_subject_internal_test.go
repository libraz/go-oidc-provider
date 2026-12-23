package registrationendpoint

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/subject"
)

// TestUpdate_KeepsTheSubject refuses exactly the updates that would change
// the sub derived for the client's users. The expectation comes from the
// generator itself, so the rule cannot drift from the derivation.
func TestUpdate_KeepsTheSubject(t *testing.T) {
	t.Parallel()

	https := []string{"https://rp.example.com/cb"}
	const sectorURI = "https://rp.example.com/sector.json"
	public := store.Client{SubjectType: "public", RedirectURIs: https}
	pairwise := store.Client{SubjectType: "pairwise", RedirectURIs: https}
	withSector := store.Client{SubjectType: "pairwise", RedirectURIs: https, SectorIdentifierURI: sectorURI}
	for name, tc := range map[string]struct{ from, to store.Client }{
		"public, other host": {public, store.Client{SubjectType: "public", RedirectURIs: []string{"https://new.example.com/cb"}}},
		"stored without a subject_type": {
			store.Client{RedirectURIs: https}, public,
		},
		"public to pairwise":                 {public, pairwise},
		"pairwise to public":                 {pairwise, public},
		"pairwise, other path":               {pairwise, store.Client{SubjectType: "pairwise", RedirectURIs: []string{"https://rp.example.com/b"}}},
		"pairwise, other host":               {pairwise, store.Client{SubjectType: "pairwise", RedirectURIs: []string{"https://new.example.com/cb"}}},
		"sector_identifier_uri added":        {pairwise, store.Client{SubjectType: "pairwise", RedirectURIs: https, SectorIdentifierURI: "https://group.example.com/s.json"}},
		"sector_identifier_uri on same host": {pairwise, withSector},
		"sector_identifier_uri changed":      {withSector, store.Client{SubjectType: "pairwise", RedirectURIs: https, SectorIdentifierURI: "https://group.example.com/s.json"}},
		"sector_identifier_uri removed": {
			store.Client{SubjectType: "pairwise", RedirectURIs: https, SectorIdentifierURI: "https://group.example.com/s.json"}, pairwise,
		},
		"redirect host changed beside sector_identifier_uri": {
			withSector, store.Client{SubjectType: "pairwise", RedirectURIs: []string{"https://new.example.com/cb"}, SectorIdentifierURI: sectorURI},
		},
		"no sector before": {store.Client{SubjectType: "pairwise", RedirectURIs: []string{"com.example.app:/cb"}}, withSector},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before, after := subjectOf(t, tc.from), subjectOf(t, tc.to)
			m := ClientMetadata{SubjectType: tc.to.SubjectType, RedirectURIs: tc.to.RedirectURIs, SectorIdentifierURI: tc.to.SectorIdentifierURI}
			err := validateSubjectUnchanged(&tc.from, m)
			if want := before == "" || before == after; (err == nil) != want {
				t.Errorf("err = %v; sub %q becomes %q", err, before, after)
			}
		})
	}
}

// subjectOf returns the sub c's users get, or "" when none can be derived.
func subjectOf(t *testing.T, c store.Client) string {
	t.Helper()
	const user = "user-1"
	if c.SubjectType != store.SubjectModePairwise {
		return user
	}
	sub, err := subject.Pairwise([]byte("0123456789abcdef0123456789abcdef")).
		Generate(context.Background(), subject.GeneratorInput{InternalUserID: user, Client: &c})
	if err != nil {
		return ""
	}
	return string(sub)
}
