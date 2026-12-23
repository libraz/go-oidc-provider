//go:build example

package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestPollTokenOnceRaisesIntervalOnSlowDown pins CIBA Core §11: every
// slow_down adds five seconds, and authorization_pending keeps the pace.
func TestPollTokenOnceRaisesIntervalOnSlowDown(t *testing.T) {
	t.Parallel()

	for wire, want := range map[string]time.Duration{
		"slow_down":             7 * time.Second,
		"authorization_pending": 2 * time.Second,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"`+wire+`"}`)
		}))
		t.Cleanup(srv.Close)

		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		_, retry, next, err := pollTokenOnce(context.Background(), logger, srv.URL, "", 1, 2*time.Second)
		if err != nil || !retry || next != want {
			t.Errorf("%s: retry=%t next=%s err=%v, want retry with %s", wire, retry, next, err, want)
		}
	}
}
