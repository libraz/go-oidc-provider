//go:build example

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestListen_WaitsForTheRequestInFlight pins that the backend, closed once
// listen returned nil, has no request left on it.
func TestListen_WaitsForTheRequestInFlight(t *testing.T) {
	t.Parallel()

	ctx, stop := context.WithCancel(t.Context())
	entered, release := make(chan struct{}), make(chan struct{})
	addr := freeAddr(t)
	returned := make(chan error, 1)
	go func() {
		returned <- listen(ctx, addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(entered)
			<-release
			_, _ = io.WriteString(w, "done")
		}), nil)
	}()

	body := make(chan string, 1)
	go func() { body <- fetch(t, "http://"+addr+"/") }()
	<-entered
	stop()
	select {
	case err := <-returned:
		t.Fatalf("listen returned %v with a request in flight", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-returned; err != nil {
		t.Errorf("listen = %v, want nil", err)
	}
	if got := <-body; got != "done" {
		t.Errorf("the request in flight got %q", got)
	}
}

// TestListen_ReportsAListenerThatFails covers the end no signal announces.
func TestListen_ReportsAListenerThatFails(t *testing.T) {
	t.Parallel()

	taken, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	if err := listen(t.Context(), taken.Addr().String(), http.NotFoundHandler(), nil); err == nil {
		t.Error("listen = nil on an address in use")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// fetch retries until the listener is up and returns the body.
func fetch(t *testing.T, url string) string {
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for range 200 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			return err.Error()
		}
		resp, err := client.Do(req)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(b)
	}
	return "the listener never answered"
}
