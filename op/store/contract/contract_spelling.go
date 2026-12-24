package contract

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// The cases here hold a store to the rule that the keys it is asked by match
// byte for byte, in what it lists, writes and deletes as well as in a lookup.
// Two keys that differ in letter case or in a trailing space name two owners:
// a column whose collation folds case, or pads as utf8mb4_bin does, takes them
// for one and lets the records of one answer for, or go with, the other.

// otherSpellings returns the keys such a collation takes for id, which needs a
// lower-case letter.
func otherSpellings(id string) []string {
	return []string{strings.ToUpper(id), id + " "}
}

// errNoRecord stands for an answer the interfaces rule out. The cases report it
// as a failed call, where they would dereference nil otherwise.
var errNoRecord = errors.New("the store returned neither a record nor an error; a missing record is store.ErrNotFound")

// recordOf returns what a lookup answered, and [errNoRecord] for nil, nil.
func recordOf[T any](rec *T, err error) (*T, error) {
	if err == nil && rec == nil {
		return nil, errNoRecord
	}
	return rec, err
}

// assertOtherSpellingsMissing fails unless find reports [store.ErrNotFound]
// for the [otherSpellings] of id.
func assertOtherSpellingsMissing(t *testing.T, lookup, id string, find func(id string) error) {
	t.Helper()
	for _, other := range otherSpellings(id) {
		if err := find(other); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s(%q) with only %q stored = %v, want ErrNotFound", lookup, other, id, err)
		}
	}
}

// grantListBySubjectVerbatim matters because the OP revokes what the list
// returns.
func grantListBySubjectVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	grants := b.Store.Grants()
	owners := map[string]string{"g-list-0": "sub-1"}
	for i, other := range otherSpellings("sub-1") {
		owners["g-list-"+string(rune('1'+i))] = other
	}
	for id, subject := range owners {
		if err := grants.Save(ctx, newGrant(b.Now(), id, subject, "client-1")); err != nil {
			t.Fatalf("Save %s: %v", id, err)
		}
	}
	for id, subject := range owners {
		got, err := grants.ListBySubject(ctx, subject)
		if err != nil {
			t.Fatalf("ListBySubject(%q): %v", subject, err)
		}
		if len(got) != 1 || got[0] == nil || got[0].ID != id {
			t.Errorf("ListBySubject(%q) = %d grants, want only %s", subject, len(got), id)
		}
	}
}

func grantListClientIDsVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	lister := requireGrantClientLister(t, b.Store)
	assertPagesVerbatim(t, "ListClientIDsBySubject",
		func(id, scope, key string) error { return lister.Save(ctx, newGrant(b.Now(), id, scope, key)) },
		func(scope, cursor string) ([]string, string, error) {
			page, err := lister.ListClientIDsBySubject(ctx, scope, cursor, 1)
			return page.ClientIDs, page.NextCursor, err
		})
}

func grantListSubjectsVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	lister := requireGrantSubjectLister(t, b.Store)
	assertPagesVerbatim(t, "ListSubjectsByClient",
		func(id, scope, key string) error { return lister.Save(ctx, newGrant(b.Now(), id, key, scope)) },
		func(scope, cursor string) ([]string, string, error) {
			page, err := lister.ListSubjectsByClient(ctx, scope, cursor, 1)
			return page.Subjects, page.NextCursor, err
		})
}

// assertPagesVerbatim saves a grant for each spelling of a listed key under one
// scope, and one under each other spelling of the scope, and pages through the
// scope one key at a time: every key has to come back once, and no other.
func assertPagesVerbatim(
	t *testing.T,
	method string,
	save func(id, scope, key string) error,
	list func(scope, cursor string) (keys []string, next string, err error),
) {
	t.Helper()
	want := append(otherSpellings("key-1"), "key-1")
	for i, key := range want {
		if err := save("g-key-"+string(rune('0'+i)), "scope-1", key); err != nil {
			t.Fatalf("Save the grant of %q: %v", key, err)
		}
	}
	for i, scope := range otherSpellings("scope-1") {
		if err := save("g-scope-"+string(rune('0'+i)), scope, "key-of-another"); err != nil {
			t.Fatalf("Save the grant in %q: %v", scope, err)
		}
	}
	var got []string
	cursor := ""
	for range len(want) + 2 {
		keys, next, err := list("scope-1", cursor)
		if err != nil {
			t.Fatalf("%s after %q: %v", method, cursor, err)
		}
		got = append(got, keys...)
		if cursor = next; cursor == "" {
			break
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s in pages of one = %q, want %q", method, got, want)
	}
}

func sessionDeleteBySubjectVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	deleter := requireSessionSubjectDeleter(t, b.Store)
	saveSubjectSession(t, deleter, b.Now(), "s-spelling", "sub-1", "cg-spelling")
	for _, other := range otherSpellings("sub-1") {
		if err := deleter.DeleteBySubject(ctx, other); err != nil {
			t.Fatalf("DeleteBySubject(%q): %v", other, err)
		}
		if _, err := recordOf(deleter.Find(ctx, "s-spelling")); err != nil {
			t.Errorf("the session of %q after DeleteBySubject(%q): %v", "sub-1", other, err)
		}
	}
}

// sessionChooserGroupVerbatim matters because the group ID comes from a cookie,
// and the OP offers every session it lists for sign-in.
func sessionChooserGroupVerbatim(t *testing.T, f Factory) {
	b := f(t)
	sessions := b.Store.Sessions()
	saveSubjectSession(t, sessions, b.Now(), "s-spelling", "sub-1", "cg-spelling")
	for _, other := range otherSpellings("cg-spelling") {
		got, err := sessions.ListByChooserGroup(context.Background(), other)
		if err != nil || len(got) != 0 {
			t.Errorf("ListByChooserGroup(%q) with only %q stored = %d sessions, %v; want none", other, "cg-spelling", len(got), err)
		}
	}
}

func interactionIDVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	interactions := b.Store.Interactions()
	if err := interactions.Save(ctx, newInteraction(b.Now(), "i-spelling")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	assertOtherSpellingsMissing(t, "Find", "i-spelling", func(id string) error {
		_, err := recordOf(interactions.Find(ctx, id))
		return err
	})
	assertOtherSpellingsMissing(t, "Delete", "i-spelling", func(id string) error {
		return interactions.Delete(ctx, id)
	})
	if cas, ok := interactions.(store.InteractionStoreCAS); ok {
		assertOtherSpellingsMissing(t, "CompareAndSwap", "i-spelling", func(id string) error {
			return cas.CompareAndSwap(ctx, newInteraction(b.Now(), id), newInteraction(b.Now(), id))
		})
		assertOtherSpellingsMissing(t, "DeleteIfUnchanged", "i-spelling", func(id string) error {
			return cas.DeleteIfUnchanged(ctx, newInteraction(b.Now(), id))
		})
	}
	if _, err := recordOf(interactions.Find(ctx, "i-spelling")); err != nil {
		t.Errorf("Find after the calls under other spellings: %v", err)
	}
}

func clientCascadeVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	handles := participating(t, b)
	for _, sub := range clientKeyedSubstores {
		revoke, ok := handles[sub.name]
		if !ok {
			continue
		}
		id := sub.name + "-spelling"
		sub.seed(t, b, id, cascadeTargetClient)
		for _, other := range otherSpellings(cascadeTargetClient) {
			if err := revoke.RevokeByClient(ctx, other); err != nil {
				t.Errorf("%s.RevokeByClient(%q): %v", sub.name, other, err)
			}
			if !sub.live(t, b, id) {
				t.Errorf("%s.RevokeByClient(%q) retired the record of %q", sub.name, other, cascadeTargetClient)
			}
		}
	}
}

func refreshRevokeByGrantVerbatim(t *testing.T, f Factory) {
	b := f(t)
	assertRevokeByGrantVerbatim(t, b, refreshCascade, "grant", func(ctx context.Context, grantID string) (int, error) {
		return 0, b.Store.RefreshTokens().RevokeByGrant(ctx, grantID)
	})
}

func accessTokenRevokeByGrantVerbatim(t *testing.T, f Factory) {
	b := f(t)
	assertRevokeByGrantVerbatim(t, b, accessTokenCascade, "grant-at", requireAccessTokens(t, b.Store).RevokeByGrant)
}

func opaqueATRevokeByGrantVerbatim(t *testing.T, f Factory) {
	b := f(t)
	assertRevokeByGrantVerbatim(t, b, opaqueAccessTokenCascade, "grant-at", requireOpaqueAccessTokens(t, b.Store).RevokeByGrant)
}

// assertRevokeByGrantVerbatim seeds the record "at", which sub issues under
// grantID, and revokes by the other spellings of grantID.
func assertRevokeByGrantVerbatim(
	t *testing.T,
	b Backend,
	sub clientKeyedSubstore,
	grantID string,
	revoke func(ctx context.Context, grantID string) (int, error),
) {
	t.Helper()
	sub.seed(t, b, "at", "client-1")
	for _, other := range otherSpellings(grantID) {
		if n, err := revoke(context.Background(), other); err != nil || n != 0 {
			t.Errorf("%s.RevokeByGrant(%q) = %d, %v; want 0, nil", sub.name, other, n, err)
		}
		if !sub.live(t, b, "at") {
			t.Fatalf("%s.RevokeByGrant(%q) retired the record of %q", sub.name, other, grantID)
		}
	}
}

func grantRevGrantIDVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	s := requireGrantRevocations(t, b.Store)
	now := b.Now()
	if err := s.RevokeGrant(ctx, store.GrantTombstone{
		GrantID: "grant-1", RevokedAt: now, ExpiresAt: now.Add(time.Hour), Reason: "logout",
	}); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	for _, other := range otherSpellings("grant-1") {
		if revoked, err := s.IsRevoked(ctx, other, "jti-1", now.Add(-time.Minute)); err != nil || revoked {
			t.Errorf("IsRevoked(%q) with only %q revoked = %v, %v; want false", other, "grant-1", revoked, err)
		}
	}
}

func clientWritesVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	registry := requireRegistry(t, b.Store)
	if err := registry.RegisterClient(ctx, &store.Client{ID: "client-1", ClientName: "before"}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	assertOtherSpellingsMissing(t, "UpdateClient", "client-1", func(id string) error {
		return registry.UpdateClient(ctx, &store.Client{ID: id, ClientName: "after"})
	})
	assertOtherSpellingsMissing(t, "DeleteClient", "client-1", func(id string) error {
		return registry.DeleteClient(ctx, id)
	})
	if got, err := recordOf(registry.GetClient(ctx, "client-1")); err != nil || got.ClientName != "before" {
		t.Errorf("GetClient after the writes = %+v, %v; want the client unchanged", got, err)
	}
}

func clientCASVerbatim(t *testing.T, f Factory) {
	cas, b, token := seedClientCAS(t, f)
	assertOtherSpellingsMissing(t, "CompareAndSwapClient", casClientID, func(id string) error {
		c := casClient("after")
		c.ID = id
		previous := *token
		previous.ClientID = id
		return cas.CompareAndSwapClient(context.Background(), c, &previous, newRAT(b.Now(), id, "hash-after"))
	})
	assertClientCASState(t, cas, b, "before", "hash-before")
}

func ratClientIDVerbatim(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	s := requireRATStore(t, b.Store)
	assertKeyVerbatim(t, "client-1", keyedStore{
		put: func(id, value string) error { return s.Put(ctx, newRAT(b.Now(), id, value)) },
		get: func(id string) (string, error) {
			got, err := recordOf(s.GetByClientID(ctx, id))
			if err != nil {
				return "", err
			}
			return got.HashedValue, nil
		},
		del: func(id string) error { return s.Delete(ctx, id) },
	})
}

// keyedStore is a substore that holds one record for each client or subject.
// Its value is any field that tells two records apart.
type keyedStore struct {
	put func(key, value string) error
	get func(key string) (value string, err error)
	del func(key string) error
}

// assertKeyVerbatim stores a record under key and requires that its other
// spellings neither read, delete nor replace it. Such a put may be refused; if
// it succeeds, it has stored a second record.
func assertKeyVerbatim(t *testing.T, key string, s keyedStore) {
	t.Helper()
	if err := s.put(key, "own"); err != nil {
		t.Fatalf("Put(%q): %v", key, err)
	}
	assertOtherSpellingsMissing(t, "Get", key, func(other string) error {
		_, err := s.get(other)
		return err
	})
	assertOtherSpellingsMissing(t, "Delete", key, s.del)
	for _, other := range otherSpellings(key) {
		if err := s.put(other, "other"); err == nil {
			if got, err := s.get(other); err != nil || got != "other" {
				t.Errorf("Get(%q) after its own Put = %q, %v", other, got, err)
			}
		}
		if got, err := s.get(key); err != nil || got != "own" {
			t.Errorf("the record of %q after Put(%q) = %q, %v; want it unchanged", key, other, got, err)
		}
	}
}

func cibaApproveSubjectVerbatim(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	rec := newCIBARequest(b.Now(), "ar-subject-spelling")
	rec.Subject = "sub-1"
	if err := cr.Save(ctx, rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for _, other := range otherSpellings(rec.Subject) {
		if err := cr.Approve(ctx, rec.ID, other, "", b.Now()); !errors.Is(err, store.ErrConflict) {
			t.Errorf("Approve(%q) of a request for %q = %v, want ErrConflict", other, rec.Subject, err)
		}
	}
	got, err := recordOf(cr.FindByAuthReqID(ctx, rec.ID))
	if err != nil {
		t.Fatalf("FindByAuthReqID: %v", err)
	}
	if got.Status != store.CIBARequestStatusPending || got.Subject != rec.Subject {
		t.Errorf("the request = %q in state %s, want it pending for %q", got.Subject, got.Status, rec.Subject)
	}
}

func userSubjectVerbatim(t *testing.T, f Factory) {
	b, user, _, hash := seededUserBackend(t, f)
	ctx := context.Background()
	assertOtherSpellingsMissing(t, "FindBySubject", user.Subject, func(subject string) error {
		_, err := recordOf(b.Users.FindBySubject(ctx, subject))
		return err
	})
	passwords, ok := b.Users.(store.UserPasswordStore)
	if !ok {
		return
	}
	assertOtherSpellingsMissing(t, "ReadPasswordHash", user.Subject, func(subject string) error {
		_, err := passwords.ReadPasswordHash(ctx, subject)
		return err
	})
	if updater, ok := b.Users.(store.UserPasswordHashUpdater); ok {
		assertOtherSpellingsMissing(t, "UpdatePasswordHash", user.Subject, func(subject string) error {
			return updater.UpdatePasswordHash(ctx, subject, []byte(rehashedPassword))
		})
	}
	if got, err := passwords.ReadPasswordHash(ctx, user.Subject); err != nil || !bytes.Equal(got, hash) {
		t.Errorf("ReadPasswordHash(%q) after the updates = %q, %v; want it unchanged", user.Subject, got, err)
	}
}

func totpSubjectVerbatim(t *testing.T, b TOTPBackend) {
	t.Helper()
	ctx := context.Background()
	s := b.Store
	record := func(subject, secret string) *store.TOTPRecord {
		rec := totpContractRecord()
		rec.Subject, rec.SecretCiphertext = subject, []byte(secret)
		return rec
	}
	if err := s.Put(ctx, record("alice", "own")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	stored, err := recordOf(s.Get(ctx, "alice"))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	for _, other := range otherSpellings("alice") {
		previous, next := *stored, *stored
		previous.Subject, next.Subject = other, other
		next.FailedCount++
		if err := s.CompareAndSwap(ctx, &previous, &next); err == nil {
			t.Errorf("CompareAndSwap for %q with only %q stored succeeded", other, "alice")
		}
		next.LastAcceptedStep++
		if err := s.Accept(ctx, &next); err == nil {
			t.Errorf("Accept for %q with only %q stored succeeded", other, "alice")
		}
	}
	got, err := recordOf(s.Get(ctx, "alice"))
	if err != nil {
		t.Fatalf("Get after the refused writes: %v", err)
	}
	assertTOTPEqual(t, got, stored)
	assertKeyVerbatim(t, "alice", keyedStore{
		put: func(subject, value string) error { return s.Put(ctx, record(subject, value)) },
		get: func(subject string) (string, error) {
			got, err := recordOf(s.Get(ctx, subject))
			if err != nil {
				return "", err
			}
			return string(got.SecretCiphertext), nil
		},
		del: func(subject string) error { return s.Delete(ctx, subject) },
	})
}

func recoverySubjectVerbatim(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	if err := s.Put(ctx, recoveryContractBatch()); err != nil {
		t.Fatalf("Put: %v", err)
	}
	assertOtherSpellingsMissing(t, "Consume", "alice", func(subject string) error {
		batch := recoveryContractBatch()
		batch.Subject, batch.Codes[0].ConsumedAt = subject, Reference
		return s.Consume(ctx, batch, 0)
	})
	got, err := recordOf(s.Get(ctx, "alice"))
	if err != nil {
		t.Fatalf("Get after the refused Consume: %v", err)
	}
	assertRecoveryEqual(t, got, recoveryContractBatch())
	assertKeyVerbatim(t, "alice", keyedStore{
		put: func(subject, value string) error {
			batch := recoveryContractBatch()
			batch.Subject, batch.Codes[0].Hash = subject, value
			return s.Put(ctx, batch)
		},
		get: func(subject string) (string, error) {
			got, err := recordOf(s.Get(ctx, subject))
			if err != nil {
				return "", err
			}
			return got.Codes[0].Hash, nil
		},
		del: func(subject string) error { return s.Delete(ctx, subject) },
	})
}

func emailOTPSubjectVerbatim(t *testing.T, b EmailOTPBackend) {
	t.Helper()
	ctx := context.Background()
	s := b.Store
	record := func(subject, hash string) *store.EmailOTPRecord {
		rec := emailOTPContractRecord(b.Now())
		rec.Subject, rec.CodeHash = subject, []byte(hash)
		return rec
	}
	if err := s.Put(ctx, record("alice", "own")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	stored, err := recordOf(s.Get(ctx, "alice"))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	for _, other := range otherSpellings("alice") {
		previous, next := *stored, *stored
		previous.Subject, next.Subject = other, other
		next.FailedCount++
		if err := s.CompareAndSwap(ctx, &previous, &next); err == nil {
			t.Errorf("CompareAndSwap for %q with only %q stored succeeded", other, "alice")
		}
		next.ConsumedAt = b.Now()
		if err := s.Consume(ctx, &next); err == nil {
			t.Errorf("Consume for %q with only %q stored succeeded", other, "alice")
		}
	}
	got, err := recordOf(s.Get(ctx, "alice"))
	if err != nil {
		t.Fatalf("Get after the refused writes: %v", err)
	}
	assertEmailOTPEqual(t, got, stored)
	assertKeyVerbatim(t, "alice", keyedStore{
		put: func(subject, value string) error { return s.Put(ctx, record(subject, value)) },
		get: func(subject string) (string, error) {
			got, err := recordOf(s.Get(ctx, subject))
			if err != nil {
				return "", err
			}
			return string(got.CodeHash), nil
		},
		del: func(subject string) error { return s.Delete(ctx, subject) },
	})
}

func authnLockoutSubjectVerbatim(t *testing.T, f AuthnLockoutFactory) {
	ctx := context.Background()
	s := f(t)
	seedLockout(t, s, "alice")
	assertOtherSpellingsMissing(t, "Get", "alice", func(subject string) error {
		_, err := recordOf(s.Get(ctx, subject))
		return err
	})
	stored, err := recordOf(s.Get(ctx, "alice"))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	for _, other := range otherSpellings("alice") {
		next := *stored
		next.Subject, next.FailedCount = other, 1
		if swapped, err := s.CompareAndSwap(ctx, stored.Version, &next); err != nil || swapped {
			t.Errorf("CompareAndSwap for %q with only %q stored = %v, %v; want it refused", other, "alice", swapped, err)
		}
	}
	if deleter, ok := s.(store.AuthnLockoutDeleter); ok {
		assertOtherSpellingsMissing(t, "Delete", "alice", func(subject string) error {
			return deleter.Delete(ctx, subject)
		})
	}
	got, err := recordOf(s.Get(ctx, "alice"))
	if err != nil {
		t.Fatalf("Get after the refused writes: %v", err)
	}
	if got.Version != stored.Version || got.FailedCount != stored.FailedCount {
		t.Errorf("the record of %q = %+v, want it unchanged", "alice", got)
	}
}

// passkeySubjectVerbatim matters because the OP lets a listed credential sign
// its subject in.
func passkeySubjectVerbatim(t *testing.T, s store.PasskeyStore) {
	t.Helper()
	ctx := context.Background()
	seedPasskey(t, ctx, s)
	owner := passkeyContractRecord()
	for _, other := range otherSpellings(owner.Subject) {
		listed, err := s.ListBySubject(ctx, other)
		if err != nil {
			t.Fatalf("ListBySubject(%q): %v", other, err)
		}
		if len(listed) != 0 {
			t.Errorf("ListBySubject(%q) returned the credential of %q", other, owner.Subject)
		}
		taken := passkeyContractRecord()
		taken.Subject, taken.PublicKey = other, []byte("another-key")
		if err := s.Put(ctx, taken); !errors.Is(err, store.ErrAlreadyExists) {
			t.Errorf("Put for %q of the credential of %q = %v, want ErrAlreadyExists", other, owner.Subject, err)
		}
	}
	got, err := recordOf(s.Get(ctx, owner.CredentialID))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Subject != owner.Subject || !bytes.Equal(got.PublicKey, owner.PublicKey) {
		t.Errorf("the credential belongs to %q with key %q, want it unchanged", got.Subject, got.PublicKey)
	}
}
