package contract

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// This file holds the cases for the approvals that record how the user
// authenticated: [store.DeviceCodeStoreAuthContext] and
// [store.CIBARequestStoreAuthContext].

//nolint:gochecknoglobals // sub-test table; declared once so [Run] can iterate.
var approvalAuthContextCases = []subtest{
	{"RoundTrip", authContextRoundTrip},
	{"PlainApprovalRecordsNoMethods", authContextPlainApproval},
	{"DecidedRecordIsRefused", authContextDecidedRecord},
	{"MissingRecord", authContextMissingRecord},
	{"ConcurrentApproveDenyHasOneWinner", authContextConcurrentApproveDeny},
}

const (
	authContextACR     = "urn:mace:incommon:iap:gold"
	authContextSubject = "sub"
)

// decided is the part of a device code or CIBA request an approval writes.
type decided struct {
	approved, denied bool
	subject, acr     string
	amr              []string
}

// approval drives one approving method over a record of its own.
type approval struct {
	name    string
	save    func(id string) error
	plain   func(id string) error
	approve func(id string, amr []string) error
	deny    func(id string) error
	consume func(id string) (decided, error)
	find    func(id string) (decided, error)
}

// forEachApproval runs fn against every approving method the backend
// offers, skipping a substore without the extension.
func forEachApproval(t *testing.T, f Factory, fn func(t *testing.T, a approval)) {
	t.Helper()
	ctx := context.Background()
	t.Run("DeviceCode", func(t *testing.T) {
		b := f(t)
		dc := requireCapability[store.DeviceCodeStoreAuthContext](t, requireDeviceCodes(t, b.Store))
		fn(t, deviceCodeApproval(ctx, b, dc, false))
	})
	t.Run("DeviceCodeByUserCode", func(t *testing.T) {
		b := f(t)
		dc := requireCapability[store.DeviceCodeStoreAuthContext](t, requireDeviceCodes(t, b.Store))
		fn(t, deviceCodeApproval(ctx, b, dc, true))
	})
	t.Run("CIBA", func(t *testing.T) {
		b := f(t)
		cr := requireCapability[store.CIBARequestStoreAuthContext](t, requireCIBA(t, b.Store))
		read := func(rec *store.CIBARequest, err error) (decided, error) {
			if err != nil {
				return decided{}, err
			}
			return decided{
				approved: rec.Status == store.CIBARequestStatusApproved, denied: rec.Status == store.CIBARequestStatusDenied,
				subject: rec.Subject, acr: rec.ACR, amr: rec.AMR,
			}, nil
		}
		fn(t, approval{
			name:  "CIBARequests().ApproveWithAuthContext",
			save:  func(id string) error { return cr.Save(ctx, newCIBARequest(b.Now(), id)) },
			plain: func(id string) error { return cr.Approve(ctx, id, authContextSubject, "", b.Now()) },
			approve: func(id string, amr []string) error {
				return cr.ApproveWithAuthContext(ctx, id, authContextSubject, authContextACR, amr, b.Now())
			},
			deny:    func(id string) error { return cr.Deny(ctx, id, "user_denied") },
			consume: func(id string) (decided, error) { return read(cr.Consume(ctx, id)) },
			find:    func(id string) (decided, error) { return read(cr.FindByAuthReqID(ctx, id)) },
		})
	})
}

func deviceCodeApproval(ctx context.Context, b Backend, dc store.DeviceCodeStoreAuthContext, byUserCode bool) approval {
	read := func(rec *store.DeviceCode, err error) (decided, error) {
		if err != nil {
			return decided{}, err
		}
		return decided{
			approved: rec.Status == store.DeviceCodeStatusApproved, denied: rec.Status == store.DeviceCodeStatusDenied,
			subject: rec.Subject, acr: rec.ACR, amr: rec.AMR,
		}, nil
	}
	a := approval{
		name:  "DeviceCodes().ApproveWithAuthContext",
		save:  func(id string) error { return dc.Save(ctx, newDeviceCode(b.Now(), id, "UC-"+id)) },
		plain: func(id string) error { return dc.Approve(ctx, id, authContextSubject, b.Now()) },
		approve: func(id string, amr []string) error {
			return dc.ApproveWithAuthContext(ctx, id, authContextSubject, authContextACR, amr, b.Now())
		},
		deny:    func(id string) error { return dc.Deny(ctx, id, "user_denied") },
		consume: func(id string) (decided, error) { return read(dc.Consume(ctx, id)) },
		find:    func(id string) (decided, error) { return read(dc.FindByDeviceCode(ctx, id)) },
	}
	if byUserCode {
		a.name = "DeviceCodes().ApproveByUserCodeWithAuthContext"
		a.plain = func(id string) error { return dc.ApproveByUserCode(ctx, "UC-"+id, authContextSubject, b.Now()) }
		a.approve = func(id string, amr []string) error {
			return dc.ApproveByUserCodeWithAuthContext(ctx, "UC-"+id, authContextSubject, authContextACR, amr, b.Now())
		}
	}
	return a
}

// authContextRoundTrip pins that the record the token endpoint consumes
// carries the approval's context, and that the store keeps its own copy.
func authContextRoundTrip(t *testing.T, f Factory) {
	forEachApproval(t, f, func(t *testing.T, a approval) {
		if err := a.save("ctx-1"); err != nil {
			t.Fatalf("Save: %v", err)
		}
		amr := []string{"pwd", "otp"}
		if err := a.approve("ctx-1", amr); err != nil {
			t.Fatalf("%s: %v", a.name, err)
		}
		amr[0] = "mutated"
		assertAuthContext(t, "Find", a.find)
		assertAuthContext(t, "Consume", a.consume)
	})
}

func assertAuthContext(t *testing.T, step string, read func(string) (decided, error)) {
	t.Helper()
	got, err := read("ctx-1")
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	if got.subject != authContextSubject || got.acr != authContextACR || !slices.Equal(got.amr, []string{"pwd", "otp"}) {
		t.Fatalf("%s after the approval = %+v, want its subject, acr and amr", step, got)
	}
}

// authContextPlainApproval pins that an approval which states no methods
// leaves none on the record.
func authContextPlainApproval(t *testing.T, f Factory) {
	forEachApproval(t, f, func(t *testing.T, a approval) {
		if err := a.save("ctx-plain"); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if err := a.plain("ctx-plain"); err != nil {
			t.Fatalf("plain approval: %v", err)
		}
		got, err := a.consume("ctx-plain")
		if err != nil {
			t.Fatalf("Consume: %v", err)
		}
		if got.acr != "" || len(got.amr) != 0 {
			t.Fatalf("a plain approval recorded acr %q and amr %v, want neither", got.acr, got.amr)
		}
	})
}

func authContextDecidedRecord(t *testing.T, f Factory) {
	forEachApproval(t, f, func(t *testing.T, a approval) {
		for id, decide := range map[string]func(string) error{
			"ctx-denied":   a.deny,
			"ctx-approved": a.plain,
			"ctx-consumed": func(id string) error {
				if err := a.plain(id); err != nil {
					return err
				}
				_, err := a.consume(id)
				return err
			},
		} {
			assertDecidedRefusesApproval(t, a, id, decide)
		}
	})
}

// assertDecidedRefusesApproval saves id, decides it and checks that a later
// approval conflicts and leaves no context on the record.
func assertDecidedRefusesApproval(t *testing.T, a approval, id string, decide func(string) error) {
	t.Helper()
	if err := a.save(id); err != nil {
		t.Fatalf("Save %s: %v", id, err)
	}
	if err := decide(id); err != nil {
		t.Fatalf("decide %s: %v", id, err)
	}
	if err := a.approve(id, []string{"pwd"}); !errors.Is(err, store.ErrConflict) {
		t.Errorf("%s on %s: want ErrConflict, got %v", a.name, id, err)
	}
	got, err := a.find(id)
	if err != nil {
		t.Fatalf("find %s: %v", id, err)
	}
	if got.acr != "" || len(got.amr) != 0 {
		t.Errorf("a refused approval wrote its context onto %s: %+v", id, got)
	}
}

func authContextMissingRecord(t *testing.T, f Factory) {
	forEachApproval(t, f, func(t *testing.T, a approval) {
		if err := a.approve("ctx-absent", nil); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s of an absent record: want ErrNotFound, got %v", a.name, err)
		}
	})
}

func authContextConcurrentApproveDeny(t *testing.T, f Factory) {
	forEachApproval(t, f, func(t *testing.T, a approval) {
		if err := a.save("ctx-race"); err != nil {
			t.Fatalf("Save: %v", err)
		}
		errs := race(
			func() { _, _ = a.find("ctx-race-warmup") },
			func() error { return a.approve("ctx-race", []string{"pwd"}) },
			func() error { return a.deny("ctx-race") },
		)
		assertExactlyOneWinsFromPending(t, a.name+"/Deny", errs[0], errs[1])
		got, err := a.find("ctx-race")
		if err != nil {
			t.Fatalf("find after the race: %v", err)
		}
		if got.approved != (errs[0] == nil) || got.denied != (errs[1] == nil) {
			t.Fatalf("record after the race = %+v, approve error %v, deny error %v", got, errs[0], errs[1])
		}
		if got.denied && len(got.amr) != 0 {
			t.Fatalf("the denied record carries the losing approval's amr %v", got.amr)
		}
	})
}
