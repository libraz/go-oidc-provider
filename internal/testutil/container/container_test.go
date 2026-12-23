package container_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/testutil/container"
)

// outcomeTB records how Require ends a test instead of ending this one.
type outcomeTB struct {
	testing.TB
	outcome string
}

func (o *outcomeTB) Helper()               {}
func (o *outcomeTB) Fatalf(string, ...any) { o.end("fail") }
func (o *outcomeTB) Skipf(string, ...any)  { o.end("skip") }

func (o *outcomeTB) end(outcome string) {
	if o.outcome == "" {
		o.outcome = outcome
	}
}

func TestRequire(t *testing.T) {
	down := errors.New("no docker")
	for _, tc := range []struct {
		name, env string
		err       error
		want      string
	}{
		{"started", "1", nil, ""},
		{"optional", "", down, "skip"},
		{"required", "1", down, "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(container.RequiredEnv, tc.env)
			tb := &outcomeTB{TB: t}
			container.Require(tb, "redis", tc.err)
			if tb.outcome != tc.want {
				t.Errorf("Require ended the test with %q, want %q", tb.outcome, tc.want)
			}
		})
	}
}

// TestAdapterContainersGoThroughRequire fails when an adapter test starts a
// container without handing the error to Require, which is how a test comes
// to skip silently in CI.
func TestAdapterContainersGoThroughRequire(t *testing.T) {
	t.Parallel()

	start := regexp.MustCompile(`\w+mod\.Run\(|testcontainers\.(Run|GenericContainer)\(`)
	started := 0
	err := filepath.WalkDir("../../../op/storeadapter", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path) //nolint:gosec // a test source of this repository
		if err != nil {
			return err
		}
		starts := len(start.FindAll(src, -1))
		started += starts
		if required := strings.Count(string(src), "container.Require("); required != starts {
			t.Errorf("%s starts %d containers and calls container.Require %d times", path, starts, required)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the adapters: %v", err)
	}
	if started == 0 {
		t.Fatal("found no container start; the pattern no longer matches")
	}
}
