package rs_test

import (
	"net/http"
	"testing"
	"time"
)

// TestVerifier_NotBeforeIsANumericDate: nbf may carry a fraction (RFC 7519
// §2), is compared at full precision with no leeway, and is refused when it
// is not a number.
func TestVerifier_NotBeforeIsANumericDate(t *testing.T) {
	t.Parallel()

	half := float64(testNow.Unix()) + 0.5
	for _, tc := range []struct {
		name string
		nbf  any
		at   time.Duration
		ok   bool
	}{
		{"null is absent", nil, 0, true},
		{"fraction ahead", half, 0, false},
		{"fraction ahead within the second", half, 400 * time.Millisecond, false},
		{"fraction reached", half, 500 * time.Millisecond, true},
		{"fraction passed within the second", half, 700 * time.Millisecond, true},
		{"string", "1", 0, false},
		{"boolean", true, 0, false},
		{"negative", -1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.clock.Set(testNow.Add(tc.at))
			raw := f.token(t, func(c map[string]any) { c["nbf"] = tc.nbf })
			_, err := f.verifier(t).Verify(newRequest(t, "Bearer", raw))
			if tc.ok {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			wantError(t, err, http.StatusUnauthorized, "invalid_token")
		})
	}
}
