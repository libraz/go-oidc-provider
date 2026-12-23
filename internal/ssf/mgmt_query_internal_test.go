package ssf

import (
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestStreamIDQueryRefusesAmbiguousInput pins that a stream_id the handler
// cannot read is an error on every verb that takes one from the query, not
// a request that named no stream.
func TestStreamIDQueryRefusesAmbiguousInput(t *testing.T) {
	t.Parallel()

	f := newMgmtFixture(t)
	s := seedStream(t, f.st, mgmtClientA, store.SSFStreamEnabled, store.SSFDeliveryPoll)
	for name, query := range map[string]string{
		"bad escape":          "?stream_id=%zz",
		"semicolon separator": "?stream_id=" + s.ID + ";x=1",
		"repeated":            "?stream_id=" + s.ID + "&stream_id=other",
	} {
		for _, req := range []struct {
			scope        []string
			method, path string
		}{
			{mgmtScopeRead, http.MethodGet, mgmtStreamsPath},
			{mgmtScopeRead, http.MethodGet, mgmtStatusPath},
			{mgmtScopeManage, http.MethodDelete, mgmtStreamsPath},
		} {
			w := f.do(t, req.scope, req.method, req.path+query, "")
			if w.Code != http.StatusBadRequest {
				t.Errorf("%s %s with %s: status=%d, want 400", req.method, req.path, name, w.Code)
			}
		}
	}
}
