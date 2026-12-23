package oidcredis //nolint:testpackage // reads the package's own sources.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// plainScripts names the scripts that run without a receipt, each with the
// reason a second attempt of the same call is harmless.
var plainScripts = map[string]string{
	"markJTILua":          "the marker carries the call's own id",
	"touchSessionLua":     "a refused write is read again and applied to what is stored",
	"syncDPoPNonceLua":    "it returns the shared state, which a second run does not advance",
	"ssfClaimDueLua":      "events claimed by the lost attempt are offered again after the lease",
	"ssfRescheduleLua":    "it writes the same values again",
	"ssfAckLua":           "an event already removed is skipped",
	"ssfPendingLua":       "it only reads",
	"ssfDeleteExpiredLua": "it removes whatever is still expired",
}

// TestPlainScripts_AreSafeToRunTwice fails on a script created outside
// newOnceScript that plainScripts does not account for: the client runs a
// script again when the reply is lost, and one that consumes or claims
// would then refuse its own caller.
func TestPlainScripts_AreSafeToRunTwice(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	call := regexp.MustCompile(`redis\.NewScript\((\w*)`)
	seen := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "once_script.go" {
			continue
		}
		src, err := os.ReadFile(name) //nolint:gosec // a source file of this package
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, m := range call.FindAllStringSubmatch(string(src), -1) {
			seen[m[1]] = true
			if plainScripts[m[1]] == "" {
				t.Errorf("%s runs %q without a receipt; use newOnceScript or state why a second run is harmless", name, m[1])
			}
		}
	}
	for script := range plainScripts {
		if !seen[script] {
			t.Errorf("plainScripts names %s, which no source creates", script)
		}
	}
}
