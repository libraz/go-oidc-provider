package storednumbers_test

import (
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/testutil/storednumbers"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

func TestInMemory_ReturnsOneSpellingPerNumber(t *testing.T) {
	t.Parallel()
	storednumbers.RunRelease(t, inmem.New(), time.Now().UTC().Truncate(time.Second))
}
