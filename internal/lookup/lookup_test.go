package lookup_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/op/store"
)

func TestExact(t *testing.T) {
	t.Parallel()

	backend := errors.New("backend down")
	stored := &store.Grant{ID: "grant-a"}
	for name, tc := range map[string]struct {
		id      string
		rec     *store.Grant
		err     error
		want    error
		unasked bool
	}{
		"same id":            {id: "grant-a", rec: stored},
		"another case":       {id: "GRANT-A", rec: stored, want: lookup.ErrOtherRecord},
		"trailing space":     {id: "grant-a ", rec: stored, want: lookup.ErrOtherRecord},
		"nil record":         {id: "grant-a", want: store.ErrNotFound},
		"not found":          {id: "grant-b", err: store.ErrNotFound, want: store.ErrNotFound},
		"backend fault":      {id: "grant-a", err: backend, want: backend},
		"id with a NUL":      {id: "grant\x00", rec: stored, want: store.ErrNotFound, unasked: true},
		"id past the column": {id: strings.Repeat("g", 256), rec: stored, want: store.ErrNotFound, unasked: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			asked := false
			got, err := lookup.Exact(t.Context(), tc.id, func(context.Context, string) (*store.Grant, error) {
				asked = true
				return tc.rec, tc.err
			}, func(g *store.Grant) string { return g.ID })
			if !errors.Is(err, tc.want) || (tc.want == nil) != (got == stored) {
				t.Errorf("Exact = %v, %v; want error %v", got, err, tc.want)
			}
			if other := errors.Is(err, lookup.ErrOtherRecord); other != errors.Is(tc.want, lookup.ErrOtherRecord) || other && !errors.Is(err, store.ErrNotFound) {
				t.Errorf("Exact error = %v; want ErrOtherRecord, itself an ErrNotFound, for another identifier only", err)
			}
			if asked == tc.unasked {
				t.Errorf("store asked = %v, want %v", asked, !tc.unasked)
			}
		})
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()

	subjectOf := func(g *store.Grant) string { return g.Subject }
	for _, subject := range []string{"alice ", "Alice", ""} {
		if err := lookup.Verify(&store.Grant{Subject: subject}, "alice", subjectOf); err == nil || errors.Is(err, store.ErrNotFound) {
			t.Errorf("Verify of %q = %v, want a fault that is not ErrNotFound", subject, err)
		}
	}
	for _, g := range []*store.Grant{nil, {Subject: "alice"}} {
		if err := lookup.Verify(g, "alice", subjectOf); err != nil {
			t.Errorf("Verify(%v) = %v", g, err)
		}
	}
}

func TestFilter(t *testing.T) {
	t.Parallel()

	own, second := &store.Grant{ID: "a", Subject: "alice"}, &store.Grant{ID: "b", Subject: "alice"}
	subjectOf := func(g *store.Grant) string { return g.Subject }
	got := lookup.Filter([]*store.Grant{
		{ID: "c", Subject: "alice "}, own, nil, {ID: "d", Subject: "Alice"}, {ID: "e"}, second,
	}, "alice", subjectOf)
	if !slices.Equal(got, []*store.Grant{own, second}) {
		t.Errorf("Filter = %v, want the two grants of alice in order", got)
	}
	if got := lookup.Filter(nil, "alice", subjectOf); len(got) != 0 {
		t.Errorf("Filter(nil) = %v", got)
	}
}
