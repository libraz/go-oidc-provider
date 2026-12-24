package oidcsql

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

func TestInsertReclaimingExpired_RetriesOnlyOnDuplicate(t *testing.T) {
	t.Parallel()

	dup := errors.New("UNIQUE constraint failed: oidc_device_codes.user_code")
	other := errors.New("disk I/O error")

	broken := errors.New("database is locked")

	cases := []struct {
		name         string
		inserts      []error
		reclaimErr   error
		wantErr      error
		wantReclaims int
		wantTries    int
	}{
		{"success", []error{nil}, nil, nil, 0, 1},
		{"duplicate reclaimed", []error{dup, nil}, nil, nil, 1, 2},
		{"duplicate is genuine", []error{dup, dup}, nil, dup, 1, 2},
		{"reclaim fails", []error{dup}, broken, broken, 1, 1},
		{"non-duplicate error is not retried", []error{other}, nil, other, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var reclaims, tries int
			err := insertReclaimingExpired(context.Background(),
				func(context.Context) error { reclaims++; return tc.reclaimErr },
				func() error { e := tc.inserts[tries]; tries++; return e })
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if reclaims != tc.wantReclaims || tries != tc.wantTries {
				t.Fatalf("reclaims/tries = %d/%d, want %d/%d", reclaims, tries, tc.wantReclaims, tc.wantTries)
			}
		})
	}
}

func TestAnchorVersion(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		v    uint64
		want bool
	}{{0, false}, {1, true}, {1<<63 - 2, true}, {1<<63 - 1, false}, {1 << 63, false}} {
		got, ok := anchorVersion(tc.v)
		if ok != tc.want || (ok && got != int64(tc.v)) { //nolint:gosec // tc.v < MaxInt64 whenever ok.
			t.Errorf("anchorVersion(%d) = %d, %v, want ok=%v", tc.v, got, ok, tc.want)
		}
	}
	if err := versionedSwap(context.Background(), nil, "", "x", "s", 0, 0, nil, nil); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("unusable version: %v, want ErrAlreadyConsumed", err)
	}
}
