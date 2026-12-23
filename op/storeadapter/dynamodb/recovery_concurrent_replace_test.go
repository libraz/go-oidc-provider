//go:build testcontainers

package oidcdynamo_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcdynamo "github.com/libraz/go-oidc-provider/op/storeadapter/dynamodb"
)

// labelledBatch is a batch whose hashes name the generation they belong to.
func labelledBatch(subject, label string, codes int) *store.RecoveryBatch {
	b := newRecoveryBatch(subject, codes)
	for i := range b.Codes {
		b.Codes[i].Hash = fmt.Sprintf("%s-%d", label, i)
	}
	return b
}

// requireBatch fails unless the stored slots are exactly those of want.
func requireBatch(t *testing.T, s *oidcdynamo.Store, want *store.RecoveryBatch) {
	t.Helper()
	got, err := s.RecoveryCodes().Get(t.Context(), want.Subject)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(got.Codes) != len(want.Codes) {
		t.Fatalf("stored %d codes, want the %d of one batch", len(got.Codes), len(want.Codes))
	}
	for i, code := range got.Codes {
		if code.Hash != want.Codes[i].Hash {
			t.Errorf("slot %d holds %q, want %q", i, code.Hash, want.Codes[i].Hash)
		}
	}
}

// TestRecoveryCodes_CompetingReplacementLeavesOneBatch commits a longer
// batch between another caller's read and its write. The later writer must
// remove the slots it did not see, or codes of a replaced batch stay
// redeemable.
func TestRecoveryCodes_CompetingReplacementLeavesOneBatch(t *testing.T) {
	t.Parallel()

	client := newEmulatorClient(t)
	competing := func(t *testing.T, s *oidcdynamo.Store, subject string) func(context.Context) {
		return func(ctx context.Context) {
			if err := s.RecoveryCodes().Put(ctx, labelledBatch(subject, "competing", 10)); err != nil {
				t.Errorf("competing Put: %v", err)
			}
		}
	}

	for _, tc := range []struct {
		name   string
		stored int
	}{{"OverABatch", 8}, {"OverNothing", 0}} {
		t.Run("Put"+tc.name, func(t *testing.T) {
			t.Parallel()
			s, api := newHookedStore(t, client, "recrace_put"+strconv.Itoa(tc.stored)+"_")
			subject := "put-" + tc.name
			if tc.stored > 0 {
				if err := s.RecoveryCodes().Put(t.Context(), labelledBatch(subject, "old", tc.stored)); err != nil {
					t.Fatalf("seed: %v", err)
				}
			}
			api.beforeTransact = competing(t, s, subject)
			want := labelledBatch(subject, "last", 3)
			if err := s.RecoveryCodes().Put(t.Context(), want); err != nil {
				t.Fatalf("Put: %v", err)
			}
			requireBatch(t, s, want)
		})
	}

	t.Run("Delete", func(t *testing.T) {
		t.Parallel()
		s, api := newHookedStore(t, client, "recrace_delete_")
		const subject = "delete"
		if err := s.RecoveryCodes().Put(t.Context(), labelledBatch(subject, "old", 3)); err != nil {
			t.Fatalf("seed: %v", err)
		}
		api.beforeTransact = competing(t, s, subject)
		if err := s.RecoveryCodes().Delete(t.Context(), subject); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if got, err := s.RecoveryCodes().Get(t.Context(), subject); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("Get after Delete = %+v, %v; want ErrNotFound", got, err)
		}
	})
}

// TestRecoveryCodes_ParallelReplacementsLeaveOneBatch runs batches of
// different lengths at once; whichever lands last must stand alone.
func TestRecoveryCodes_ParallelReplacementsLeaveOneBatch(t *testing.T) {
	t.Parallel()

	client := newEmulatorClient(t)
	s, _ := newHookedStore(t, client, "recpar_")
	const subject = "parallel"

	batches := map[int]*store.RecoveryBatch{}
	for _, codes := range []int{3, 6, 10} {
		batches[codes] = labelledBatch(subject, fmt.Sprintf("of-%d", codes), codes)
	}
	var wg sync.WaitGroup
	for _, b := range batches {
		wg.Go(func() {
			if err := s.RecoveryCodes().Put(t.Context(), b); err != nil && !errors.Is(err, store.ErrConflict) {
				t.Errorf("Put: %v", err)
			}
		})
	}
	wg.Wait()

	got, err := s.RecoveryCodes().Get(t.Context(), subject)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	want, ok := batches[len(got.Codes)]
	if !ok {
		t.Fatalf("stored %d codes, which no batch has", len(got.Codes))
	}
	requireBatch(t, s, want)
}
