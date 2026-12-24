package oidcsql

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

var errDeadlockVictim = errors.New("Error 1213 (40001): Deadlock found when trying to get lock")

// TestRerun_VictimsOfADeadlockDoNotRestartTogether: every attempt after the
// first starts later than the failure before it, and not always equally late.
func TestRerun_VictimsOfADeadlockDoNotRestartTogether(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		firstWaits := map[time.Duration]bool{}
		for range 10 {
			var at []time.Time
			err := rerun(t.Context(), lockConflictAttempts, func() error {
				at = append(at, time.Now())
				return errDeadlockVictim
			})
			if !errors.Is(err, errDeadlockVictim) || len(at) != lockConflictAttempts {
				t.Fatalf("ran %d times and returned %v, want %d runs and the failure", len(at), err, lockConflictAttempts)
			}
			for i := 1; i < len(at); i++ {
				if !at[i].After(at[i-1]) {
					t.Errorf("attempt %d started at the moment the one before it failed", i+1)
				}
			}
			firstWaits[at[1].Sub(at[0])] = true
		}
		if len(firstWaits) < 2 {
			t.Errorf("ten victims all waited %v", firstWaits)
		}
	})
}

// TestRerun_EndsWithTheCaller: no attempt starts for a caller that has left.
func TestRerun_EndsWithTheCaller(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runs := 0
	err := rerun(ctx, lockConflictAttempts, func() error {
		runs++
		cancel()
		return errDeadlockVictim
	})
	if !errors.Is(err, context.Canceled) || runs != 1 {
		t.Errorf("ran %d times and returned %v, want one run and context.Canceled", runs, err)
	}
}
