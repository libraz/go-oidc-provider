package tokenendpoint

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// expectDroppedWriteLine runs write against a store that answers err, and wants
// one line for a store fault and none for an answer that means the record is
// already gone or used.
func expectDroppedWriteLine(t *testing.T, stage, secret string, quiet []error, write func(context.Context, Deps)) {
	t.Helper()
	const cause = "dial tcp 10.1.2.3:5432: connection refused"
	for _, err := range append([]error{nil, errors.New(cause)}, quiet...) {
		var log bytes.Buffer
		deps := (&cleanupCalls{err: err}).deps(&log)
		deps.faults = &faultSink{clientID: "client-1"}
		write(t.Context(), deps)
		wrote := log.String()
		if err == nil || err.Error() != cause {
			if wrote != "" {
				t.Errorf("answer %v wrote %q, want no line", err, wrote)
			}
			continue
		}
		if got := strings.Count(wrote, "\n"); got != 1 {
			t.Errorf("%d log lines, want 1: %s", got, wrote)
		}
		for _, want := range []string{"level=ERROR", "endpoint=token", "client_id=client-1", "failure_stage=" + stage, cause} {
			if !strings.Contains(wrote, want) {
				t.Errorf("log = %q, want %q in it", wrote, want)
			}
		}
		if secret != "" && strings.Contains(wrote, secret) {
			t.Errorf("log = %q names %q", wrote, secret)
		}
	}
}
