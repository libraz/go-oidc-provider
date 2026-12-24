package oidcdynamo

import (
	"math"
	"testing"
)

// TestNextVersion_LeavesRoomToCount: a new item starts at an unpredictable
// version that leaves half the int64 range for increments, and a stored one
// goes up by one.
func TestNextVersion_LeavesRoomToCount(t *testing.T) {
	t.Parallel()

	seen := make(map[int64]bool)
	for range 64 {
		got, err := nextVersion(nil, attrRecordVersion)
		if err != nil {
			t.Fatalf("nextVersion: %v", err)
		}
		if got < 1 || got > math.MaxInt64/2+1 {
			t.Fatalf("a new item starts at %d", got)
		}
		seen[got] = true
	}
	if len(seen) != 64 {
		t.Errorf("64 new items share %d versions", len(seen))
	}
	for _, stored := range []int64{1, 2, math.MaxInt64 / 2} {
		got, err := nextVersion(item{attrRecordVersion: avN(stored)}, attrRecordVersion)
		if err != nil {
			t.Fatalf("nextVersion: %v", err)
		}
		if got != stored+1 {
			t.Errorf("version after %d = %d", stored, got)
		}
	}
}
