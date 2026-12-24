package authorizeendpoint

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// flightClock panics on the goroutine of a shared fetch and nowhere else.
type flightClock struct{}

func (flightClock) Now() time.Time {
	if strings.Contains(string(debug.Stack()), "singleflight.(*Group).doCall") {
		panic("directory row 4711")
	}
	return time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
}

// TestFetchJARRequestURI_PanicIsAServerFault pins that a panic during the
// shared fetch of a request_uri is not answered as a fault of the client.
func TestFetchJARRequestURI_PanicIsAServerFault(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	deps := resolveDeps(Deps{Clock: flightClock{}, Logger: slog.New(slog.NewTextHandler(&log, nil))})
	const uri = "https://rp.example.com/request.jwt"

	rec := httptest.NewRecorder()
	if _, ok := fetchJARRequestURI(rec, jarFetchRequest(), deps, fakeClient(uri), uri, ""); ok || rec.Code != http.StatusServiceUnavailable {
		t.Errorf("ok = %v, status = %d; want a refusal with 503", ok, rec.Code)
	}
	if line := log.String(); strings.Count(line, "\n") != 1 || !strings.Contains(line, "remote document") || strings.Contains(line, "4711") {
		t.Errorf("log = %q, want one line about the fetch without the panic text", line)
	}
}
