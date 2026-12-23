package authorizeendpoint

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestUnrecovered pins that no refusal survives a fault met beside it, while
// the fault and a lost race stay matchable.
func TestUnrecovered(t *testing.T) {
	t.Parallel()

	fault := fmt.Errorf("find: %w", context.DeadlineExceeded)
	for _, refusal := range []error{errRequestURISpent, errGrantNotOwned, errGrantDetailsTooLarge, errGrantClaimsTooLarge} {
		for name, cause := range map[string]error{
			"alone":         refusal,
			"with conflict": errors.Join(refusal, store.ErrConflict),
		} {
			err := unrecovered(cause, fault)
			if _, _, ok := commitRefusal(err); ok {
				t.Errorf("%v, %s: answered as the client's mistake", refusal, name)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("%v, %s: the fault does not match", refusal, name)
			}
			if got, want := errors.Is(err, store.ErrConflict), name == "with conflict"; got != want {
				t.Errorf("%v, %s: matches ErrConflict = %v, want %v", refusal, name, got, want)
			}
		}
	}
}
