package authorize_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
)

// The stored form keeps "<", ">" and "&" at one byte, and a record written
// with their \u escapes decodes to the same state.
func TestStoredState_IsCompactAndReadsAnEscapedRecord(t *testing.T) {
	t.Parallel()

	const size = 10_000
	state := authorize.RequestState{
		Library: authorize.SnapshotFrom(&authorize.Request{
			ClientID:             "client-1",
			State:                strings.Repeat("<", size),
			LoginHint:            "a&b>c\\u003c",
			AuthorizationDetails: []map[string]any{{"type": "payment", "note": "<&>"}},
		}, fixedNow),
		Authn: json.RawMessage(`{"login_hint":"<&>"}`),
	}
	raw, err := authorize.MarshalState(state)
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if len(raw) > size+1000 {
		t.Errorf("%d bytes for a state of %d", len(raw), size)
	}

	escaped, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if len(escaped) < 6*size {
		t.Fatalf("the reference record is not escaped: %d bytes", len(escaped))
	}
	fromNew, err := authorize.UnmarshalState(raw)
	if err != nil {
		t.Fatalf("UnmarshalState: %v", err)
	}
	fromOld, err := authorize.UnmarshalState(escaped)
	if err != nil {
		t.Fatalf("UnmarshalState of the escaped record: %v", err)
	}
	if fromOld.Library.State != state.Library.State || fromOld.Library.LoginHint != state.Library.LoginHint {
		t.Error("the escaped record lost its values")
	}
	if !reflect.DeepEqual(fromOld.Library, fromNew.Library) {
		t.Errorf("escaped record = %+v, compact record = %+v", fromOld.Library, fromNew.Library)
	}
	for name, authn := range map[string]json.RawMessage{"old": fromOld.Authn, "new": fromNew.Authn} {
		var got map[string]string
		if err := json.Unmarshal(authn, &got); err != nil || got["login_hint"] != "<&>" {
			t.Errorf("%s authn blob = %s, %v", name, authn, err)
		}
	}

	snapshot, err := json.Marshal(state.Library)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	pushed, err := authorize.UnmarshalSnapshot(snapshot)
	if err != nil || !reflect.DeepEqual(pushed, fromNew.Library) {
		t.Errorf("escaped pushed request = %+v, %v", pushed, err)
	}
}
