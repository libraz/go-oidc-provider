package timex_test

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/timex"
)

func TestDetach_OutlivesItsParentAndEnds(t *testing.T) {
	t.Parallel()
	type key struct{}
	parent, leave := context.WithCancel(context.WithValue(t.Context(), key{}, "request-1"))
	leave()
	ctx, cancel := timex.Detach(parent)
	if err := ctx.Err(); err != nil {
		t.Errorf("Err = %v after the parent ended, want nil", err)
	}
	if got := ctx.Value(key{}); got != "request-1" {
		t.Errorf("Value = %v, want the parent's", got)
	}
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > timex.DetachTimeout {
		t.Errorf("Deadline = %v, %v, want one within %v", end, ok, timex.DetachTimeout)
	}
	cancel()
	if ctx.Err() == nil {
		t.Error("cancel did not end the context")
	}
}
