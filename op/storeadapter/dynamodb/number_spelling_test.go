//go:build testcontainers

package oidcdynamo_test

import (
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/testutil/storednumbers"
)

func TestDynamoDB_ReturnsOneSpellingPerNumber(t *testing.T) {
	t.Parallel()
	storednumbers.RunRelease(t, newIsolatedStore(t, "numbers_"), time.Now().UTC().Truncate(time.Second))
}
