package jar_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/jar"
)

// TestVerify_IATExpiresAtMaxAge pins that a request object is refused at the
// instant its age reaches the maximum, when its replay marker may lapse.
func TestVerify_IATExpiresAtMaxAge(t *testing.T) {
	t.Parallel()

	iat := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	claims := happyClaims(iat)
	claims["iat"] = iat.Unix()
	claims["exp"] = iat.Add(time.Hour).Unix()
	raw, keys := makeRequestObject(t, claims)
	end := iat.Add(jar.DefaultMaxAge)
	if _, err := newTestVerifier(t, end.Add(-time.Nanosecond), keys).Verify(context.Background(), raw, testClientID, newClient()); err != nil {
		t.Errorf("just before the maximum age: %v", err)
	}
	if _, err := newTestVerifier(t, end, keys).Verify(context.Background(), raw, testClientID, newClient()); !errors.Is(err, jar.ErrExpired) {
		t.Errorf("at the maximum age: err=%v want ErrExpired", err)
	}
}
