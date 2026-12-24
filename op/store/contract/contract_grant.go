package contract

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// --- GrantStore --------------------------------------------------------------

//nolint:gochecknoglobals // sub-test table; declared once so [Run] can iterate.
var grantCases = []subtest{
	{"SaveFind", grantSaveFind},
	{"FindMissing", grantFindMissing},
	{"LookupsMatchVerbatim", grantLookupsVerbatim},
	{"FindBySubjectClient", grantFindBySubjectClient},
	{"FindBySubjectClientSettlesATie", grantFindBySubjectClientTie},
	{"FindBySubjectClientMissing", grantFindBySubjectClientMissing},
	{"ListBySubject", grantListBySubject},
	{"ListBySubjectMatchesVerbatim", grantListBySubjectVerbatim},
	{"ListBySubjectEmpty", grantListBySubjectEmpty},
	{"ListClientIDsBySubject", grantListClientIDsBySubject},
	{"ListClientIDsBySubjectMatchesVerbatim", grantListClientIDsVerbatim},
	{"ListClientIDsBySubjectEmpty", grantListClientIDsBySubjectEmpty},
	{"ListClientIDsBySubjectRejectsInvalidLimit", grantListClientIDsRejectsInvalidLimit},
	{"ListSubjectsByClient", grantListSubjectsByClient},
	{"ListSubjectsByClientMatchesVerbatim", grantListSubjectsVerbatim},
	{"ListSubjectsByClientEmpty", grantListSubjectsByClientEmpty},
	{"ListSubjectsByClientRejectsInvalidLimit", grantListSubjectsByClientRejectsInvalidLimit},
	{"Delete", grantDelete},
	{"SaveReplacesClaims", grantSaveReplacesClaims},
}

func grantSaveFind(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	g := newGrant(b.Now(), "g-1", "sub-1", "client-1")
	if err := b.Store.Grants().Save(ctx, g); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := b.Store.Grants().Find(ctx, "g-1")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if got.Subject != "sub-1" || got.ClientID != "client-1" {
		t.Fatalf("unexpected grant: %+v", got)
	}
}

// grantSaveReplacesClaims pins that a second Save leaves nothing of the claims
// the first one stored. The OP takes an approval back this way: with a map that
// lacks it, or with no map at all once nothing is left. A backend that reads
// "no claims" as "keep them" would release a claim the user has refused.
func grantSaveReplacesClaims(t *testing.T, f Factory) {
	recorded := recordedClaimsRequest()
	unapproved := map[string]any{"request": recorded["request"]}
	for how, amend := range map[string]func(context.Context, store.Store, *store.Grant) error{
		"Direct": func(ctx context.Context, s store.Store, g *store.Grant) error { return s.Grants().Save(ctx, g) },
		"Staged": func(ctx context.Context, s store.Store, g *store.Grant) error {
			return amendGrantInTx(ctx, requireTransactional(t, s), g)
		},
	} {
		b := f(t)
		ctx := context.Background()
		g := newGrant(b.Now(), "g-claims", "sub-claims", "client")
		if err := b.Store.Grants().Save(ctx, g); err != nil {
			t.Fatalf("Save: %v", err)
		}
		for step, claims := range []map[string]any{recorded, unapproved, recorded, nil, recorded, {}} {
			g.Claims = claims
			if err := amend(ctx, b.Store, g); err != nil {
				t.Fatalf("%s, step %d: Save: %v", how, step, err)
			}
			requireGrantClaims(t, b.Store, g, how+", step "+strconv.Itoa(step))
		}
	}
}

// amendGrantInTx reads the grant and writes g over it, as the OP amends one.
func amendGrantInTx(ctx context.Context, txr store.Transactional, g *store.Grant) error {
	tx, err := txr.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Grants().Find(ctx, g.ID); err != nil {
		return err
	}
	if err := tx.Grants().Save(ctx, g); err != nil {
		return err
	}
	return tx.Commit()
}

// requireGrantClaims asserts that both lookups return the claims of want. No
// claims may read back as a nil or an empty map.
func requireGrantClaims(t *testing.T, s store.Store, want *store.Grant, step string) {
	t.Helper()
	ctx := context.Background()
	byID, err := s.Grants().Find(ctx, want.ID)
	if err != nil {
		t.Fatalf("%s: Find: %v", step, err)
	}
	byPair, err := s.Grants().FindBySubjectClient(ctx, want.Subject, want.ClientID)
	if err != nil {
		t.Fatalf("%s: FindBySubjectClient: %v", step, err)
	}
	for lookup, got := range map[string]map[string]any{"Find": byID.Claims, "FindBySubjectClient": byPair.Claims} {
		if len(got)+len(want.Claims) > 0 && !reflect.DeepEqual(got, want.Claims) {
			t.Errorf("%s: %s claims = %v, want %v", step, lookup, got, want.Claims)
		}
	}
}

func grantFindMissing(t *testing.T, f Factory) {
	b := f(t)
	_, err := b.Store.Grants().Find(context.Background(), "absent")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Find missing: want ErrNotFound, got %v", err)
	}
}

// grantFindBySubjectClient pins the rule declared on
// [store.GrantStore.FindBySubjectClient]: a backend that retains
// superseded grants for the pair returns the most recent one.
//
// The fixture ids run against recency on purpose — the older grant
// sorts first — because a backend that answers from an unordered index
// scan hands back whichever row its pages yielded first, and an id
// scheme where the newest also happens to sort first lets that pass.
// What it costs when it is wrong is the consent gate: a repeat
// authorization matched against a superseded grant skips the prompt on
// the narrower scope the earlier grant recorded, and the amendment
// lands on a record nothing else reads.
func grantFindBySubjectClient(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	// Several superseded rows rather than one, with ids that sort both
	// before and after the newest: a backend answering from an unordered
	// scan has to be wrong about most of them, so the case does not turn
	// on which row a particular index happened to yield first.
	superseded := []string{"g-aaa", "g-mmm", "g-yyy", "g-zzy"}
	for i, id := range superseded {
		g := newGrant(b.Now().Add(-time.Duration(i+2)*time.Hour), id, "sub", "client")
		g.UpdatedAt = b.Now().Add(-time.Duration(i+2) * time.Hour)
		if err := b.Store.Grants().Save(ctx, g); err != nil {
			t.Fatalf("Save %s: %v", g.ID, err)
		}
	}
	newest := newGrant(b.Now(), "g-zzz", "sub", "client")
	newest.UpdatedAt = b.Now()
	if err := b.Store.Grants().Save(ctx, newest); err != nil {
		t.Fatalf("Save %s: %v", newest.ID, err)
	}
	got, err := b.Store.Grants().FindBySubjectClient(ctx, "sub", "client")
	if err != nil {
		t.Fatalf("FindBySubjectClient: %v", err)
	}
	if got.ID != newest.ID {
		t.Fatalf("FindBySubjectClient returned %q, want the most recent grant %q", got.ID, newest.ID)
	}
}

func grantLookupsVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	grants := b.Store.Grants()
	if err := grants.Save(ctx, newGrant(b.Now(), "g-1", "sub-1", "client-1")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	assertOtherSpellingsMissing(t, "Find", "g-1", func(id string) error {
		_, err := grants.Find(ctx, id)
		return err
	})
	assertOtherSpellingsMissing(t, "FindBySubjectClient by subject", "sub-1", func(id string) error {
		_, err := grants.FindBySubjectClient(ctx, id, "client-1")
		return err
	})
	assertOtherSpellingsMissing(t, "FindBySubjectClient by client", "client-1", func(id string) error {
		_, err := grants.FindBySubjectClient(ctx, "sub-1", id)
		return err
	})
	assertOtherSpellingsMissing(t, "Delete", "g-1", func(id string) error { return grants.Delete(ctx, id) })
}

// grantFindBySubjectClientTie: which of two equally recent grants is the active
// one is up to the backend, but it must not change from call to call.
func grantFindBySubjectClientTie(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	now := b.Now()
	for _, id := range []string{"grant-a", "grant-b"} {
		if err := b.Store.Grants().Save(ctx, newGrant(now, id, "sub", "client")); err != nil {
			t.Fatalf("Save %s: %v", id, err)
		}
	}
	first := ""
	for range 20 {
		got, err := b.Store.Grants().FindBySubjectClient(ctx, "sub", "client")
		if err != nil {
			t.Fatalf("FindBySubjectClient: %v", err)
		}
		if first == "" {
			first = got.ID
		}
		if got.ID != first {
			t.Fatalf("FindBySubjectClient returned %q and then %q for the same records", first, got.ID)
		}
	}
}

func grantFindBySubjectClientMissing(t *testing.T, f Factory) {
	b := f(t)
	_, err := b.Store.Grants().FindBySubjectClient(context.Background(), "absent", "absent")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindBySubjectClient missing: want ErrNotFound, got %v", err)
	}
}

func grantListBySubject(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	rows := []*store.Grant{
		newGrant(b.Now(), "g-a", "sub", "client-a"),
		newGrant(b.Now(), "g-b", "sub", "client-b"),
		newGrant(b.Now(), "g-other", "other-sub", "client-a"),
	}
	for _, g := range rows {
		if err := b.Store.Grants().Save(ctx, g); err != nil {
			t.Fatalf("Save %s: %v", g.ID, err)
		}
	}
	got, err := b.Store.Grants().ListBySubject(ctx, "sub")
	if err != nil {
		t.Fatalf("ListBySubject: %v", err)
	}
	clients := make(map[string]struct{}, len(got))
	for _, g := range got {
		if g.Subject != "sub" {
			t.Fatalf("ListBySubject returned wrong subject: %+v", g)
		}
		clients[g.ClientID] = struct{}{}
	}
	if len(clients) != 2 {
		t.Fatalf("ListBySubject got %d distinct clients, want 2: %+v", len(clients), got)
	}
	if _, ok := clients["client-a"]; !ok {
		t.Fatalf("ListBySubject missing client-a")
	}
	if _, ok := clients["client-b"]; !ok {
		t.Fatalf("ListBySubject missing client-b")
	}
}

func grantListBySubjectEmpty(t *testing.T, f Factory) {
	b := f(t)
	got, err := b.Store.Grants().ListBySubject(context.Background(), "absent")
	if err != nil {
		t.Fatalf("ListBySubject empty: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ListBySubject empty: want 0 entries, got %d", len(got))
	}
}

// requireGrantClientLister skips the current test when the backend's GrantStore
// does not implement the optional [store.GrantClientLister] extension.
func requireGrantClientLister(t *testing.T, s store.Store) store.GrantClientLister {
	t.Helper()
	return requireCapability[store.GrantClientLister](t, s.Grants())
}

func grantListClientIDsBySubject(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	lister := requireGrantClientLister(t, b.Store)
	rows := []*store.Grant{
		newGrant(b.Now(), "g-c-1", "sub", "client-c"),
		newGrant(b.Now(), "g-a-1", "sub", "client-a"),
		newGrant(b.Now(), "g-a-2", "sub", "client-a"),
		newGrant(b.Now(), "g-b-1", "sub", "client-b"),
		newGrant(b.Now(), "g-other", "other-sub", "client-z"),
	}
	for _, g := range rows {
		if err := b.Store.Grants().Save(ctx, g); err != nil {
			t.Fatalf("Save %s: %v", g.ID, err)
		}
	}
	first, err := lister.ListClientIDsBySubject(ctx, "sub", "", 2)
	if err != nil {
		t.Fatalf("ListClientIDsBySubject first page: %v", err)
	}
	if !slices.Equal(first.ClientIDs, []string{"client-a", "client-b"}) {
		t.Fatalf("first page client IDs = %v", first.ClientIDs)
	}
	if first.NextCursor != "client-b" {
		t.Fatalf("first page next cursor = %q, want client-b", first.NextCursor)
	}
	second, err := lister.ListClientIDsBySubject(ctx, "sub", first.NextCursor, 2)
	if err != nil {
		t.Fatalf("ListClientIDsBySubject second page: %v", err)
	}
	if !slices.Equal(second.ClientIDs, []string{"client-c"}) {
		t.Fatalf("second page client IDs = %v", second.ClientIDs)
	}
	if second.NextCursor != "" {
		t.Fatalf("second page next cursor = %q, want empty", second.NextCursor)
	}
}

func grantListClientIDsBySubjectEmpty(t *testing.T, f Factory) {
	b := f(t)
	lister := requireGrantClientLister(t, b.Store)
	got, err := lister.ListClientIDsBySubject(context.Background(), "absent", "", 2)
	if err != nil {
		t.Fatalf("ListClientIDsBySubject empty: %v", err)
	}
	if len(got.ClientIDs) != 0 || got.NextCursor != "" {
		t.Fatalf("ListClientIDsBySubject empty: got %+v", got)
	}
}

func grantListClientIDsRejectsInvalidLimit(t *testing.T, f Factory) {
	b := f(t)
	lister := requireGrantClientLister(t, b.Store)
	if _, err := lister.ListClientIDsBySubject(
		context.Background(),
		"sub",
		"",
		0,
	); err == nil {
		t.Fatal("ListClientIDsBySubject limit=0: want error")
	}
}

func requireGrantSubjectLister(t *testing.T, s store.Store) store.GrantSubjectLister {
	t.Helper()
	return requireCapability[store.GrantSubjectLister](t, s.Grants())
}

func grantListSubjectsByClient(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	lister := requireGrantSubjectLister(t, b.Store)
	rows := []*store.Grant{
		newGrant(b.Now(), "g-s-c", "subject-c", "client"),
		newGrant(b.Now(), "g-s-a-1", "subject-a", "client"),
		newGrant(b.Now(), "g-s-a-2", "subject-a", "client"),
		newGrant(b.Now(), "g-s-b", "subject-b", "client"),
		newGrant(b.Now(), "g-s-other", "subject-z", "other-client"),
	}
	for _, g := range rows {
		if err := b.Store.Grants().Save(ctx, g); err != nil {
			t.Fatalf("Save %s: %v", g.ID, err)
		}
	}
	revoked := newGrant(b.Now(), "g-s-revoked", "subject-revoked", "client")
	if err := b.Store.Grants().Save(ctx, revoked); err != nil {
		t.Fatalf("Save revoked grant: %v", err)
	}
	if err := b.Store.Grants().Delete(ctx, revoked.ID); err != nil {
		t.Fatalf("Delete revoked grant: %v", err)
	}
	first, err := lister.ListSubjectsByClient(ctx, "client", "", 2)
	if err != nil {
		t.Fatalf("ListSubjectsByClient first page: %v", err)
	}
	if !slices.Equal(first.Subjects, []string{"subject-a", "subject-b"}) {
		t.Fatalf("first page subjects = %v", first.Subjects)
	}
	if first.NextCursor != "subject-b" {
		t.Fatalf("first page next cursor = %q, want subject-b", first.NextCursor)
	}
	second, err := lister.ListSubjectsByClient(ctx, "client", first.NextCursor, 2)
	if err != nil {
		t.Fatalf("ListSubjectsByClient second page: %v", err)
	}
	if !slices.Equal(second.Subjects, []string{"subject-c"}) {
		t.Fatalf("second page subjects = %v", second.Subjects)
	}
	if second.NextCursor != "" {
		t.Fatalf("second page next cursor = %q, want empty", second.NextCursor)
	}
}

func grantListSubjectsByClientEmpty(t *testing.T, f Factory) {
	b := f(t)
	lister := requireGrantSubjectLister(t, b.Store)
	got, err := lister.ListSubjectsByClient(context.Background(), "absent", "", 2)
	if err != nil {
		t.Fatalf("ListSubjectsByClient empty: %v", err)
	}
	if len(got.Subjects) != 0 || got.NextCursor != "" {
		t.Fatalf("ListSubjectsByClient empty: got %+v", got)
	}
}

func grantListSubjectsByClientRejectsInvalidLimit(t *testing.T, f Factory) {
	b := f(t)
	lister := requireGrantSubjectLister(t, b.Store)
	if _, err := lister.ListSubjectsByClient(context.Background(), "client", "", 0); err == nil {
		t.Fatal("ListSubjectsByClient limit=0: want error")
	}
}

func grantDelete(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	g := newGrant(b.Now(), "g-del", "sub", "client")
	if err := b.Store.Grants().Save(ctx, g); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := b.Store.Grants().Delete(ctx, "g-del"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	err := b.Store.Grants().Delete(ctx, "g-del")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("repeat Delete: want ErrNotFound, got %v", err)
	}
}
