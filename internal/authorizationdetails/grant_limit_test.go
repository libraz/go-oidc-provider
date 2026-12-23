package authorizationdetails_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
)

// The limit is the length of the list as compact JSON without HTML escaping,
// to the byte.
func TestTrimToGrantLimit_CountsTheEncodedList(t *testing.T) {
	t.Parallel()
	encoded := func(elems []map[string]any) int {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(elems); err != nil {
			t.Fatalf("Encode: %v", err)
		}
		return b.Len() - 1
	}
	list := func(extra int) []map[string]any {
		elems := []map[string]any{{"id": 0.0}, {"id": 1.0}, {"id": 2.0, "note": ""}}
		fill := authorizationdetails.MaxGrantBytes - encoded(elems) + extra
		elems[2]["note"] = strings.Repeat("<", fill)
		return elems
	}
	none := func(map[string]any) bool { return false }

	if got, dropped := authorizationdetails.TrimToGrantLimit(list(0), 0, none); dropped != 0 || len(got) != 3 {
		t.Errorf("at the limit: dropped = %d, want 0", dropped)
	}
	got, dropped := authorizationdetails.TrimToGrantLimit(list(1), 0, none)
	if dropped != 1 || got[0]["id"] != 1.0 {
		t.Errorf("one byte over: dropped = %d, left %v; want the first alone dropped", dropped, got[0]["id"])
	}
	if authorizationdetails.WithinGrantLimit(list(1), 0) || !authorizationdetails.WithinGrantLimit(list(0), 0) ||
		authorizationdetails.WithinGrantLimit(list(0), 1) {
		t.Error("WithinGrantLimit disagrees with the limit")
	}
}
