package tokenendpoint

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A token request may repeat a granted element in the client's own spelling of
// its numbers; another value is never granted, however close.
func TestReduceAuthorizationDetails_ComparesNumbersByValue(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		granted, requested string
		want               bool
	}{
		{"10.5", "10.50", true},
		{"100.0", "1e2", true},
		{"9007199254740992", "9007199254740993", false}, // one float64
	} {
		details := func(v string) []map[string]any {
			return []map[string]any{{"type": "payment", "lines": []any{map[string]any{"amount": json.Number(v)}}}}
		}
		w := httptest.NewRecorder()
		_, ok := reduceAuthorizationDetails(w, details(tc.requested), details(tc.granted))
		if ok != tc.want || (w.Code == http.StatusBadRequest) == tc.want {
			t.Errorf("%s of a granted %s: ok = %t, status = %d", tc.requested, tc.granted, ok, w.Code)
		}
	}
}
