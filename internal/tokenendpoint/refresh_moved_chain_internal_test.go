package tokenendpoint

import (
	"errors"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/commitretry"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestRefreshAttempts_AreBounded scripts what each run of the transaction
// meets. It is reread once, and runs again after a conflict a bounded number of
// times.
func TestRefreshAttempts_AreBounded(t *testing.T) {
	t.Parallel()
	const (
		settled = iota
		conflict
		moved
	)
	for name, tc := range map[string]struct {
		meets []int
		runs  int
		want  error
	}{
		"settled":                   {[]int{settled}, 1, nil},
		"conflict":                  {[]int{conflict, settled}, 2, nil},
		"three conflicts":           {[]int{conflict, conflict, conflict, settled}, 4, nil},
		"only conflicts":            {slices.Repeat([]int{conflict}, commitretry.MaxAttempts), commitretry.MaxAttempts, store.ErrConflict},
		"unread chain":              {[]int{moved, settled}, 2, nil},
		"unread chain, then others": {[]int{moved, moved, settled}, 2, errChainMoved},
		"conflict, then unread":     {[]int{conflict, moved, settled}, 3, nil},
		"unread, then conflict":     {[]int{moved, conflict, settled}, 3, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runs, reread, last := 0, false, settled
			staged, err := runRefreshAttempts(t.Context(), func() (*httpx.BufferedWriter, error) {
				last = tc.meets[runs]
				runs++
				if last == conflict {
					return nil, store.ErrConflict
				}
				return httpx.NewBufferedWriter(200), nil
			}, func() (bool, error) {
				if last != moved {
					return false, nil
				}
				if reread {
					return false, errChainMoved
				}
				reread = true
				return true, nil
			})
			if !errors.Is(err, tc.want) || (err == nil) != (staged != nil) {
				t.Errorf("err = %v with an answer: %v, want %v", err, staged != nil, tc.want)
			}
			if runs != tc.runs {
				t.Errorf("runs = %d, want %d", runs, tc.runs)
			}
		})
	}
}
