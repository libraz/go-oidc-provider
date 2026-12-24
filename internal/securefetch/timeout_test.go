package securefetch_test

import (
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/securefetch"
)

// TestNewClient_AlwaysHasATimeout checks that no policy yields a client without
// a limit: internal/remotecache and op/rs fetch on contexts that have none.
func TestNewClient_AlwaysHasATimeout(t *testing.T) {
	t.Parallel()

	for set, want := range map[time.Duration]time.Duration{
		0:               securefetch.DefaultTimeout,
		-time.Second:    securefetch.DefaultTimeout,
		2 * time.Second: 2 * time.Second,
	} {
		if got := securefetch.NewClient(securefetch.Policy{Timeout: set}).HTTPClient().Timeout; got != want {
			t.Errorf("Policy.Timeout %v gives a client with Timeout %v, want %v", set, got, want)
		}
	}
}
