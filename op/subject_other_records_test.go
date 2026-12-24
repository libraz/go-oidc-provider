package op_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// paddedLists lists the grants and passkeys of erasedSubject+" " with those of
// erasedSubject, as a database that ignores trailing spaces does.
type paddedLists struct{ *inmem.Store }

func (s paddedLists) Grants() store.GrantStore {
	return paddedGrantList{s.Store.Grants().(store.GrantClientLister)}
}

func (s paddedLists) Passkeys() store.PasskeyStore { return paddedPasskeyList{s.Store.Passkeys()} }

type paddedGrantList struct{ store.GrantClientLister }

func (s paddedGrantList) ListBySubject(ctx context.Context, subject string) ([]*store.Grant, error) {
	return listPadded(ctx, subject, s.GrantClientLister.ListBySubject)
}

type paddedPasskeyList struct{ store.PasskeyStore }

func (s paddedPasskeyList) ListBySubject(ctx context.Context, subject string) ([]*store.PasskeyRecord, error) {
	return listPadded(ctx, subject, s.PasskeyStore.ListBySubject)
}

func listPadded[T any](ctx context.Context, subject string, list func(context.Context, string) ([]*T, error)) ([]*T, error) {
	others, err := list(ctx, subject+" ")
	if err != nil {
		return nil, err
	}
	own, err := list(ctx, subject)
	return append(others, own...), err
}

// TestProvider_RecordsOfAnotherSubjectStay revokes and forgets a subject over
// a store that lists the records of another subject with its own.
func TestProvider_RecordsOfAnotherSubjectStay(t *testing.T) {
	t.Parallel()

	const other = erasedSubject + " "
	for name, call := range map[string]func(*op.Provider) error{
		"RevokeSubject": func(p *op.Provider) error { return p.RevokeSubject(context.Background(), erasedSubject) },
		"ForgetSubject": func(p *op.Provider) error { return p.ForgetSubject(context.Background(), erasedSubject) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := newErasureStore()
			users := newErasureUsers(other)
			factors := erasureFactors{passkey: true}
			flow := erasureLoginFlow(st, users, factors)
			primary := flow.Primary.(op.PrimaryPasskey)
			primary.Store = paddedLists{st}.Passkeys()
			flow.Primary = primary
			p := newErasureOP(t, st, paddedLists{st}, users, flow)
			seedSubjectRecords(t, st, erasedSubject)
			seedSubjectRecords(t, st, other)

			if err := call(p); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			assertSubjectRecords(t, st, other, true, factors)
			if name == "ForgetSubject" {
				assertSubjectRecords(t, st, erasedSubject, false, factors)
			}
		})
	}
}

// respellingUsers answers for erasedSubject with a user of the subject answer.
type respellingUsers struct {
	*erasureUsers
	answer string
}

func (u respellingUsers) FindBySubject(ctx context.Context, sub string) (*store.User, error) {
	if sub == erasedSubject {
		return &store.User{Subject: u.answer}, nil
	}
	return u.erasureUsers.FindBySubject(ctx, sub)
}

// TestProvider_ForgetSubject_RefusesOnTheUserOfAnotherSubject forgets a subject
// while the user store answers with another user. That does not show whether the
// subject is gone, so it is a store fault and nothing is erased.
func TestProvider_ForgetSubject_RefusesOnTheUserOfAnotherSubject(t *testing.T) {
	t.Parallel()

	for name, answer := range map[string]string{
		"trailing space": erasedSubject + " ", "another case": strings.ToUpper(erasedSubject), "no subject": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := newErasureStore()
			users := respellingUsers{newErasureUsers(keptSubject), answer}
			factors := erasureFactors{passkey: true}
			p := newErasureOP(t, st, st, users, erasureLoginFlow(st, users, factors))
			seedSubjectRecords(t, st, erasedSubject)

			err := p.ForgetSubject(t.Context(), erasedSubject)
			var fault *op.Error
			if !errors.As(err, &fault) || fault.Code != "server_error" || strings.Contains(err.Error(), "still resolves") {
				t.Errorf("ForgetSubject = %v, want a server_error about the store", err)
			}
			assertSubjectRecords(t, st, erasedSubject, true, factors)
		})
	}
}
