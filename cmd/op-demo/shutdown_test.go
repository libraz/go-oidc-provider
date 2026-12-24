package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestServeAndDrain_ClosesTheBackendOnlyAfterACleanShutdown covers the ends a
// run can have. The backend is closed after the drain, and stays open when the
// drain did not finish.
func TestServeAndDrain_ClosesTheBackendOnlyAfterACleanShutdown(t *testing.T) {
	t.Parallel()
	taken, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // held for the whole test, nothing to cancel.
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = taken.Close() })
	errDrain := errors.New("work still running")

	for _, tc := range []struct {
		name       string
		addr       string
		drainErr   error
		wantErrs   []error
		wantClosed bool
	}{
		{name: "signal", addr: "127.0.0.1:0", wantClosed: true},
		{name: "signal, drain unfinished", addr: "127.0.0.1:0", drainErr: errDrain, wantErrs: []error{errDrain}},
		{name: "listener failure", addr: taken.Addr().String(), wantErrs: []error{syscall.EADDRINUSE}, wantClosed: true},
		{
			name: "listener failure, drain unfinished", addr: taken.Addr().String(), drainErr: errDrain,
			wantErrs: []error{syscall.EADDRINUSE, errDrain},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if len(tc.wantErrs) == 0 || !errors.Is(tc.wantErrs[0], syscall.EADDRINUSE) {
				cancel()
			}
			var drained, closed atomic.Bool
			drain := func(context.Context) error {
				time.Sleep(20 * time.Millisecond)
				drained.Store(true)
				return tc.drainErr
			}
			closeBackend := func() {
				if !drained.Load() {
					t.Error("the backend was closed before the drain ended")
				}
				closed.Store(true)
			}
			servers := []*http.Server{{Addr: tc.addr, ReadHeaderTimeout: time.Second}}

			err := serveAndDrain(ctx, runConfig{}, servers, drain, closeBackend, slog.New(slog.DiscardHandler))

			if len(tc.wantErrs) == 0 && err != nil {
				t.Errorf("err = %v, want nil", err)
			}
			for _, want := range tc.wantErrs {
				if !errors.Is(err, want) {
					t.Errorf("err = %v, want it to carry %v", err, want)
				}
			}
			if !drained.Load() {
				t.Error("returned before the drain ran")
			}
			if closed.Load() != tc.wantClosed {
				t.Errorf("backend closed = %v, want %v", closed.Load(), tc.wantClosed)
			}
		})
	}
}

// TestShutdownAll_DrainHasABudgetOfItsOwn holds a request open past the
// server's budget. The drain still has to start with time left.
func TestShutdownAll_DrainHasABudgetOfItsOwn(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // closed by the server.
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	srv := &http.Server{
		ReadHeaderTimeout: time.Second,
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			close(entered)
			<-release
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { close(release); _ = srv.Close() })
	conn, err := net.Dial("tcp", ln.Addr().String()) //nolint:noctx // loopback, bounded by the test.
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: op\r\n\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	<-entered

	drainCtxErr := errors.New("drain not called")
	drain := func(ctx context.Context) error {
		drainCtxErr = ctx.Err()
		return nil
	}
	err = shutdownAll(200*time.Millisecond, []*http.Server{srv}, drain, slog.New(slog.DiscardHandler))

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the server's deadline", err)
	}
	if drainCtxErr != nil {
		t.Errorf("the drain began with %v", drainCtxErr)
	}
}
