package authorize_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/authorize"
)

// TestPersistedRequest_KeepsLargeIntegers pins that authorization_details
// survive the interaction and PAR round-trips exactly, so they still match
// the same element on a stored grant.
func TestPersistedRequest_KeepsLargeIntegers(t *testing.T) {
	t.Parallel()

	const big = json.Number("9007199254740993") // 2^53+1
	detail := map[string]any{"type": "payment", "amount": big}
	snap := authorize.SnapshotFrom(&authorize.Request{
		ClientID:             "rp",
		AuthorizationDetails: []map[string]any{detail},
	}, time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC))

	rawState, err := authorize.MarshalState(authorize.RequestState{Library: snap})
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	state, err := authorize.UnmarshalState(rawState)
	if err != nil {
		t.Fatalf("UnmarshalState: %v", err)
	}
	rawSnap, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	pushed, err := authorize.UnmarshalSnapshot(rawSnap)
	if err != nil {
		t.Fatalf("UnmarshalSnapshot: %v", err)
	}
	for name, got := range map[string]*authorize.Request{
		"interaction": state.Library.ToRequest(),
		"pushed":      pushed.ToRequest(),
	} {
		if len(got.AuthorizationDetails) != 1 {
			t.Fatalf("%s: details=%v", name, got.AuthorizationDetails)
		}
		if n := got.AuthorizationDetails[0]["amount"]; n != big {
			t.Errorf("%s: amount=%v (%T) want %s", name, n, n, big)
		}
		if !authorizationdetails.NewSet([]map[string]any{detail}).Has(got.AuthorizationDetails[0]) {
			t.Errorf("%s: detail no longer matches the granted one", name)
		}
	}
	if _, err := authorize.UnmarshalState(append(rawState, "{}"...)); err == nil {
		t.Error("UnmarshalState accepted trailing data")
	}
}
