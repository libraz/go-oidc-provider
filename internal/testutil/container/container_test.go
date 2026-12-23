package container_test

import (
	"errors"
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
