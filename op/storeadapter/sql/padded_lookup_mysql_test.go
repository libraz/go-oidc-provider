//go:build testcontainers

package oidcsql_test

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestMySQL_PaddedKeyIsAnotherKey starts from a v1.5 schema that holds a grant
// of "alice" and one of "alice ", which that release accepted as a subject, and
// expects every store call after the upgrade to keep such keys apart.
func TestMySQL_PaddedKeyIsAnotherKey(t *testing.T) {
	t.Parallel()
	onSupportedMySQL(t, testPaddedKeyIsAnotherKey)
}

func testPaddedKeyIsAnotherKey(t *testing.T, image string) { //nolint:thelper // a test body: a failure names its own line.
	const plain, padded = "alice", "alice "
	ctx := t.Context()
	now := contract.Reference
	later := now.Add(time.Hour)
	e := mysqlServerEngine(t, image)
	db := e.openDB(t)
	s, err := oidcsql.New(db, oidcsql.MySQL(), oidcsql.WithClock(&fixedClock{now: now}))
	if err != nil {
		t.Fatalf("oidcsql.New: %v", err)
	}
	e.applyThrough(t, s, db, latestVersion-1)
	e.recordVersion(t, db, latestVersion-1, false)
	for i, key := range [][2]string{{plain, "rp"}, {padded, "rp"}, {plain, "rp "}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO oidc_grants (id, client_id, subject, scope, claims, amr, authorization_details, created_at, updated_at)
			VALUES (?, ?, ?, '[]', '{}', '[]', '[]', 1, ?)`, "g-"+strconv.Itoa(i), key[1], key[0], i+1); err != nil {
			t.Fatalf("store a v1.5 grant: %v", err)
		}
	}
	if err := e.migrate(t, s); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	for _, subject := range []string{plain, padded} {
		must("PutUserWithPassword", s.PutUserWithPassword(ctx, &store.User{Subject: subject, UpdatedAt: now}, "login of "+subject, []byte("hash of "+subject)))
		must("PutUser", s.PutUser(ctx, &store.User{Subject: subject, Claims: map[string]any{"name": subject}, UpdatedAt: now}))
		must("EmailOTPs.Put", s.EmailOTPs().Put(ctx, &store.EmailOTPRecord{
			Subject: subject, CodeSalt: []byte("salt"), CodeHash: []byte(subject), SentAt: now, ExpiresAt: later, RetainUntil: later,
		}))
		must("RecoveryCodes.Put", s.RecoveryCodes().Put(ctx, &store.RecoveryBatch{
			Subject: subject, Codes: []store.RecoveryCode{{Hash: "hash of " + subject}}, GeneratedAt: now,
		}))
		must("TOTPs.Put", s.TOTPs().Put(ctx, &store.TOTPRecord{Subject: subject, SecretCiphertext: []byte(subject), ConfirmedAt: now}))
		must("Passkeys.Put", s.Passkeys().Put(ctx, &store.PasskeyRecord{
			CredentialID: []byte("credential of " + subject), Subject: subject, PublicKey: []byte("key"), AAGUID: make([]byte, 16), CreatedAt: now,
		}))
		must("Sessions.Save", s.Sessions().Save(ctx, &store.Session{
			ID: "session of " + subject, Subject: subject, CreatedAt: now, UpdatedAt: now, ExpiresAt: later,
		}))
	}
	for _, client := range []string{"rp", "rp "} {
		must("RegisterClient", s.RegisterClient(ctx, &store.Client{ID: client, ClientName: client, Source: store.ClientSourceStatic}))
		must("RegistrationAccessTokens.Put", s.RegistrationAccessTokens().Put(ctx, &store.RegistrationAccessToken{
			ClientID: client, HashedValue: "hash of " + client, CreatedAt: now,
		}))
		must("AccessTokens.Register", s.AccessTokens().Register(ctx, store.AccessTokenRecord{
			JTI: "token of " + client, ClientID: client, Subject: plain, IssuedAt: now, ExpiresAt: later,
		}))
		must("SSFStreams.Create", s.SSFStreams().Create(ctx, &store.SSFStream{
			ID: "stream of " + client, ClientID: client, Status: store.SSFStreamEnabled,
			Delivery: store.SSFDelivery{Method: store.SSFDeliveryPoll}, CreatedAt: now, UpdatedAt: now,
		}))
	}

	t.Run("reads", func(t *testing.T) {
		for call, read := range map[string]func(key string) (string, error){
			"FindBySubject": func(key string) (string, error) {
				u, err := s.Users().FindBySubject(ctx, key)
				if err != nil {
					return "", err
				}
				if name := u.Claims["name"]; name != key {
					return fmt.Sprint(name), nil
				}
				return u.Subject, nil
			},
			"FindByUsername": func(key string) (string, error) {
				u, err := s.UserPasswords().FindByUsername(ctx, "login of "+key)
				if err != nil {
					return "", err
				}
				return u.Subject, nil
			},
			"ReadPasswordHash": func(key string) (string, error) {
				hash, err := s.UserPasswords().ReadPasswordHash(ctx, key)
				return strings.TrimPrefix(string(hash), "hash of "), err
			},
			"EmailOTPs.Get": func(key string) (string, error) {
				rec, err := s.EmailOTPs().Get(ctx, key)
				if err != nil {
					return "", err
				}
				return string(rec.CodeHash), nil
			},
			"RecoveryCodes.Get": func(key string) (string, error) {
				batch, err := s.RecoveryCodes().Get(ctx, key)
				if err != nil || len(batch.Codes) != 1 {
					return "", err
				}
				return strings.TrimPrefix(batch.Codes[0].Hash, "hash of "), nil
			},
			"TOTPs.Get": func(key string) (string, error) {
				rec, err := s.TOTPs().Get(ctx, key)
				if err != nil {
					return "", err
				}
				return string(rec.SecretCiphertext), nil
			},
			"Passkeys.ListBySubject": func(key string) (string, error) {
				recs, err := s.Passkeys().ListBySubject(ctx, key)
				if err != nil || len(recs) != 1 {
					return strconv.Itoa(len(recs)) + " passkeys", err
				}
				return recs[0].Subject, nil
			},
			"Grants.ListBySubject": func(key string) (string, error) {
				grants, err := s.Grants().ListBySubject(ctx, key)
				if err != nil || len(grants) == 0 {
					return "no grant", err
				}
				for _, g := range grants {
					if g.Subject != key {
						return g.Subject, nil
					}
				}
				return key, nil
			},
		} {
			for _, key := range []string{plain, padded} {
				if got, err := read(key); err != nil || got != key {
					t.Errorf("%s(%q) = %q, %v; want its own record", call, key, got, err)
				}
			}
		}
		for i, key := range [][2]string{{plain, "rp"}, {padded, "rp"}, {plain, "rp "}} {
			if g, err := s.Grants().FindBySubjectClient(ctx, key[0], key[1]); err != nil || g.ID != "g-"+strconv.Itoa(i) {
				t.Errorf("FindBySubjectClient(%q) = %+v, %v; want g-%d", key, g, err, i)
			}
		}
		if g, err := s.Grants().FindBySubjectClient(ctx, padded, "rp "); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("FindBySubjectClient of a pair without a grant = %+v, %v; want ErrNotFound", g, err)
		}
		for _, client := range []string{"rp", "rp "} {
			if c, err := s.GetClient(ctx, client); err != nil || c.ID != client {
				t.Errorf("GetClient(%q) = %+v, %v", client, c, err)
			}
			if rec, err := s.SSFStreams().GetByClient(ctx, client); err != nil || rec.ClientID != client {
				t.Errorf("GetByClient(%q) = %+v, %v", client, rec, err)
			}
			if rec, err := s.RegistrationAccessTokens().GetByClientID(ctx, client); err != nil || rec.HashedValue != "hash of "+client {
				t.Errorf("GetByClientID(%q) = %+v, %v", client, rec, err)
			}
		}
	})

	t.Run("pages", func(t *testing.T) {
		clients, ok := s.Grants().(store.GrantClientLister)
		if !ok {
			t.Fatal("the grant store is no GrantClientLister")
		}
		subjects, ok := s.Grants().(store.GrantSubjectLister)
		if !ok {
			t.Fatal("the grant store is no GrantSubjectLister")
		}
		var ids, subs []string
		for cursor := ""; ; {
			page, err := clients.ListClientIDsBySubject(ctx, plain, cursor, 1)
			must("ListClientIDsBySubject", err)
			ids = append(ids, page.ClientIDs...)
			if cursor = page.NextCursor; cursor == "" {
				break
			}
		}
		for cursor := ""; ; {
			page, err := subjects.ListSubjectsByClient(ctx, "rp", cursor, 1)
			must("ListSubjectsByClient", err)
			subs = append(subs, page.Subjects...)
			if cursor = page.NextCursor; cursor == "" {
				break
			}
		}
		if !slices.Equal(ids, []string{"rp", "rp "}) || !slices.Equal(subs, []string{plain, padded}) {
			t.Errorf("clients of %q = %q, subjects of rp = %q; want both of each", plain, ids, subs)
		}
	})

	t.Run("writes", func(t *testing.T) {
		sessions, ok := s.Sessions().(store.SessionSubjectDeleter)
		if !ok {
			t.Fatal("the session store is no SessionSubjectDeleter")
		}
		must("DeleteBySubject", sessions.DeleteBySubject(ctx, plain))
		if _, err := s.Sessions().Find(ctx, "session of "+padded); err != nil {
			t.Errorf("DeleteBySubject(%q) deleted the session of %q: %v", plain, padded, err)
		}
		tokens, ok := s.AccessTokens().(store.RevokeByClient)
		if !ok {
			t.Fatal("the access token registry is no RevokeByClient")
		}
		must("RevokeByClient", tokens.RevokeByClient(ctx, "rp"))
		if rec, err := s.AccessTokens().Find(ctx, "token of rp "); err != nil || rec.Revoked {
			t.Errorf("RevokeByClient(rp) reached the token of the padded client: %+v, %v", rec, err)
		}

		const code = "BCDFGHJK"
		codes := s.DeviceCodes()
		must("DeviceCodes.Save", codes.Save(ctx, &store.DeviceCode{ID: "device-code", ClientID: "rp", UserCode: code, IssuedAt: now, ExpiresAt: later}))
		for call, write := range map[string]func() error{
			"FindByUserCode":                    func() error { _, err := codes.FindByUserCode(ctx, code+" "); return err },
			"ApproveByUserCode":                 func() error { return codes.ApproveByUserCode(ctx, code+" ", "user", now) },
			"DenyByUserCode":                    func() error { return codes.DenyByUserCode(ctx, code+" ", "denied") },
			"IncrementUserCodeStrikeByUserCode": func() error { _, err := codes.IncrementUserCodeStrikeByUserCode(ctx, code+" "); return err },
		} {
			if err := write(); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s with a trailing space = %v, want ErrNotFound", call, err)
			}
		}
	})
}
