package recoverykit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/recoverykit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestReplace covers the two properties in one pass, deliberately.
// Each batch costs ten argon2id hashings at 64 MiB, so a test file
// that mints a fresh batch per assertion is a measurable share of the
// suite's memory and wall-clock budget — the parameters are meant to
// be expensive.
//
//   - The persisted half must carry only hashes. A generator that
//     wrote the plaintext through to storage would satisfy "ten codes
//     came back" and hand every future database reader a working set
//     of credentials.
//   - Replacement is wholesale. Appending would leave the printout the
//     user asked to invalidate still working, which is the failure
//     mode "regenerate my codes" exists to prevent.
//
// That the codes verify at all is pinned where the verifier lives; the
// argon2id parameters and the code alphabet are fixed there and are
// not reachable from here.
func TestReplace(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st := inmem.New()
	first, err := recoverykit.Replace(ctx, st.RecoveryCodes(), "sub-1")
	if err != nil {
		t.Fatalf("first Replace: %v", err)
	}
	if len(first.Codes) == 0 {
		t.Fatal("Replace returned no plaintext codes")
	}
	if len(first.Batch.Codes) != len(first.Codes) {
		t.Fatalf("batch has %d slots but %d codes were returned", len(first.Batch.Codes), len(first.Codes))
	}

	stored, err := st.RecoveryCodes().Get(ctx, "sub-1")
	if err != nil {
		t.Fatalf("Get persisted batch: %v", err)
	}
	for i, slot := range stored.Codes {
		if slot.Hash == "" {
			t.Fatalf("slot %d persisted with an empty hash", i)
		}
		if slot.Hash == first.Codes[i] {
			t.Fatalf("slot %d persisted the plaintext code verbatim", i)
		}
		if !strings.HasPrefix(slot.Hash, "$argon2id$") {
			t.Fatalf("slot %d hash is not an argon2id encoding: %q", i, slot.Hash)
		}
		if !slot.ConsumedAt.IsZero() {
			t.Fatalf("slot %d arrived already consumed", i)
		}
	}

	second, err := recoverykit.Replace(ctx, st.RecoveryCodes(), "sub-1")
	if err != nil {
		t.Fatalf("second Replace: %v", err)
	}
	stored, err = st.RecoveryCodes().Get(ctx, "sub-1")
	if err != nil {
		t.Fatalf("Get after replacement: %v", err)
	}
	if len(stored.Codes) != len(second.Batch.Codes) {
		t.Fatalf("stored batch has %d slots; the second batch had %d — the batches were merged",
			len(stored.Codes), len(second.Batch.Codes))
	}
	firstHashes := make(map[string]struct{}, len(first.Batch.Codes))
	for _, slot := range first.Batch.Codes {
		firstHashes[slot.Hash] = struct{}{}
	}
	for i, slot := range stored.Codes {
		if _, ok := firstHashes[slot.Hash]; ok {
			t.Fatalf("slot %d still carries a hash from the invalidated batch", i)
		}
	}
}

// TestGenerate_DoesNotTouchStorage pins the difference between the two
// entry points: Generate hands the batch back for the caller to write,
// so a caller staging it in its own transaction is not racing a write
// this package already did.
func TestGenerate_DoesNotTouchStorage(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st := inmem.New()
	res, err := recoverykit.Generate(ctx, "sub-1")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	// The package-level entry point routes through a zero-value Kit, so
	// it has to land on the system clock rather than on a zero stamp.
	if res.Batch.GeneratedAt.IsZero() {
		t.Error("GeneratedAt is zero; the default clock did not stamp the batch")
	}
	if _, err := st.RecoveryCodes().Get(ctx, "sub-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Get after Generate: err=%v, want store.ErrNotFound; Generate persisted the batch", err)
	}
}

// pinnedClock is the injected wall clock the Kit cases read.
type pinnedClock struct{ now time.Time }

func (c pinnedClock) Now() time.Time { return c.now }

// TestKit_ClockDatesThePersistedBatch drives the injected clock all the
// way to storage: what the account page later reads back as "codes
// issued on" has to be the instant the embedder's clock reported, not
// the host's. Reading the stamp off the store rather than off the
// returned value is the point — a Kit that dated the returned batch but
// persisted something else would pass a field-level assertion.
func TestKit_ClockDatesThePersistedBatch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st := inmem.New()
	pinned := time.Date(2087, 3, 14, 9, 26, 53, 0, time.UTC)
	kit := recoverykit.Kit{Clock: pinnedClock{now: pinned}}

	res, err := kit.Replace(ctx, st.RecoveryCodes(), "sub-clock")
	if err != nil {
		t.Fatalf("Replace: %v", err)
	}
	if !res.Batch.GeneratedAt.Equal(pinned) {
		t.Errorf("returned GeneratedAt=%v, want the injected clock reading %v", res.Batch.GeneratedAt, pinned)
	}
	stored, err := st.RecoveryCodes().Get(ctx, "sub-clock")
	if err != nil {
		t.Fatalf("Get persisted batch: %v", err)
	}
	if !stored.GeneratedAt.Equal(pinned) {
		t.Errorf("persisted GeneratedAt=%v, want the injected clock reading %v", stored.GeneratedAt, pinned)
	}
}

func TestRejectsMissingArguments(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st := inmem.New()
	if _, err := recoverykit.Generate(ctx, ""); err == nil {
		t.Error("Generate accepted an empty subject")
	}
	if _, err := recoverykit.Replace(ctx, st.RecoveryCodes(), ""); err == nil {
		t.Error("Replace accepted an empty subject")
	}
	if _, err := recoverykit.Replace(ctx, nil, "sub-1"); err == nil {
		t.Error("Replace accepted a nil store")
	}
}

// TestRequiredArguments pins the sentinels for an empty subject and for nil
// and typed-nil stores; none of them reaches the (expensive) hashing step.
func TestRequiredArguments(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if _, err := recoverykit.Generate(ctx, ""); !errors.Is(err, recoverykit.ErrSubjectRequired) {
		t.Errorf("Generate empty subject: err = %v, want ErrSubjectRequired", err)
	}
	if _, err := recoverykit.Replace(ctx, nil, "sub"); !errors.Is(err, recoverykit.ErrStoreRequired) {
		t.Errorf("Replace nil store: err = %v, want ErrStoreRequired", err)
	}
	if _, err := recoverykit.Replace(ctx, (*nilRecoveryStore)(nil), "sub"); !errors.Is(err, recoverykit.ErrStoreRequired) {
		t.Errorf("Replace typed-nil store: err = %v, want ErrStoreRequired", err)
	}
}

// TestUnusableSubject pins that no batch is minted for a subject no
// sign-in accepts, and that Replace leaves the stored batch alone.
func TestUnusableSubject(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	codes := inmem.New().RecoveryCodes()

	for _, subject := range []string{"", "sub-1 ", " sub-1", "sub-1\u00A0", "sub\x00-1", "sub\xff-1", strings.Repeat("s", 256)} {
		if _, err := recoverykit.Generate(ctx, subject); !errors.Is(err, recoverykit.ErrSubjectRequired) {
			t.Errorf("Generate(%q): err = %v, want ErrSubjectRequired", subject, err)
		}
		if _, err := recoverykit.Replace(ctx, codes, subject); !errors.Is(err, recoverykit.ErrSubjectRequired) {
			t.Errorf("Replace(%q): err = %v, want ErrSubjectRequired", subject, err)
		}
		if batch, err := codes.Get(ctx, subject); err == nil {
			t.Errorf("Replace(%q) stored %+v", subject, batch)
		}
	}
}

// nilRecoveryStore lets a nil pointer satisfy the interface; its methods are
// never reached.
type nilRecoveryStore struct{ store.RecoveryStore }
