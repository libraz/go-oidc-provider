// Package container decides what a container-backed test does when its
// container cannot start.
package container

import (
	"os"
	"testing"
)

// RequiredEnv names the variable that, set to "1", makes a container that
// cannot start a failure.
// CI sets it: a skipped engine test would otherwise read as a passing one.
const RequiredEnv = "RELEASE_CONTRACT_REQUIRED"

// Require ends the test when err reports that the named container did not
// start: a skip on a machine without Docker, a failure under [RequiredEnv].
func Require(tb testing.TB, name string, err error) {
	tb.Helper()
	if err == nil {
		return
	}
	if os.Getenv(RequiredEnv) == "1" {
		tb.Fatalf("%s container is required (%s=1): %v", name, RequiredEnv, err)
	}
	tb.Skipf("%s container unavailable (Docker not running?): %v", name, err)
}
