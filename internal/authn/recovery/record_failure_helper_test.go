package recovery_test

import (
	"context"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
)

// recordFailure counts one wrong guess against subject, as a factor does.
func recordFailure(ctx context.Context, c *lockout.Counter, subject string) (lockout.Outcome, error) {
	attempt, err := c.Reserve(ctx, subject)
	if err != nil {
		return lockout.Outcome{}, err
	}
	return attempt.Fail(ctx), nil
}
