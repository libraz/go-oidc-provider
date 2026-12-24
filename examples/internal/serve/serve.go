//go:build example

// Package serve hosts the listener boilerplate every example main.go
// would otherwise duplicate. It exists so each example focuses on the
// op.Option surface it is meant to demonstrate, and so the timeout /
// shutdown policy is set in exactly one place.
//
// Production embedders MUST NOT use this package. Real deployments
// own their HTTP server lifecycle (TLS termination, reverse proxy
// integration, graceful shutdown, observability hooks); the helper
// here picks defaults that are safe for a localhost demo and
// documented through the operator log line, not a deployment surface.
// The package is gated behind the "example" build tag so it cannot
// be imported into production binaries by accident.
package serve

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// Listen binds addr with a hardened *http.Server and serves h until
// SIGINT / SIGTERM. The timeout policy:
//
//   - ReadHeaderTimeout: 10 s — bounds Slowloris-style stalls on the
//     request line + headers without truncating legitimate large
//     bodies (PAR / DCR / token).
//   - IdleTimeout: 60 s — caps idle keep-alive sockets, which Go leaves
//     open without a limit by default.
//   - ReadTimeout / WriteTimeout: unset on purpose. Per-request
//     deadlines belong to the handler / client, not the listener;
//     setting them at this layer would cap legitimate slow consumers
//     of /jwks or /.well-known and produce noisy 408s in the demo.
//
// On signal, Listen shuts the server down, then calls Shutdown on each
// drain value (typically the *op.Provider, so queued back-channel Logout
// Tokens and owed revocations finish after the listener stops), each with
// the 90 s op.Provider.Shutdown asks for. Both return at once when
// nothing is in flight, and a second signal ends the process. The errors
// are logged and returned: after a non-nil one the store may still be in
// use. A listener failure drains the same way.
// Every Listen that runs on a signal waits for the drains of the
// others to finish, so a main that returns when the first listener
// does cannot cut a drain short.
func Listen(addr string, h http.Handler, drain ...Drainer) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if len(drain) > 0 {
		draining.Add(1)
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		err := srv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case <-stop:
		signal.Stop(stop)
		shutErr := within(shutdownTimeout, srv.Shutdown)
		if shutErr != nil {
			log.Printf("%s: server shutdown: %v", addr, shutErr)
		}
		drainErr := runDrains(addr, drain)
		draining.Wait()
		if err := errors.Join(shutErr, drainErr); err != nil {
			return err
		}
		return <-errCh
	case err := <-errCh:
		return errors.Join(err, runDrains(addr, drain))
	}
}

// shutdownTimeout bounds each shutdown call.
const shutdownTimeout = 90 * time.Second

// within calls shutdown with a deadline of its own.
func within(limit time.Duration, shutdown func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return shutdown(ctx)
}

// Drainer is the lifecycle seam Listen calls after the listener has
// stopped accepting; *op.Provider satisfies it through its Shutdown
// method.
type Drainer interface {
	Shutdown(ctx context.Context) error
}

// draining counts the Listen calls that own a drain and have not
// finished it.
var draining sync.WaitGroup

// runDrains calls Shutdown on each drain value and releases the
// drain-owning Listen's slot in [draining]. It logs each error, since
// main may return on another Listen, and returns them joined.
func runDrains(addr string, drain []Drainer) error {
	if len(drain) == 0 {
		return nil
	}
	defer draining.Done()
	var errs error
	for _, d := range drain {
		if err := within(shutdownTimeout, d.Shutdown); err != nil {
			log.Printf("%s: drain: %v", addr, err)
			errs = errors.Join(errs, err)
		}
	}
	return errs
}

// Demo logs a uniform "<name> listening on <addr> (issuer <issuer>)"
// banner followed by any operator-facing curl probes the example
// documents. The banner gives every example a consistent first log
// line so an embedder skimming the output can spot the bound port
// and issuer without grepping for the example's literal string.
func Demo(name, addr, issuer string, probes ...string) {
	log.Printf("%s listening on %s (issuer %s)", name, addr, issuer)
	for _, p := range probes {
		log.Printf("try: %s", p)
	}
}

// WaitForIssuer polls iss + "/.well-known/openid-configuration" until
// it answers 200 or ctx is cancelled.
//
// Every example that pairs an OP with a client in the same process
// needs this gate: [Listen] returns only when the server stops, so the
// client half has no other signal that the listener is accepting. The
// discovery document is the probe because it is the first thing the
// client fetches anyway — a 200 there means the OP is not merely bound
// but able to answer.
//
// The 50 ms cadence is chosen for a localhost demo, where the wait is
// a few ticks. Callers bound the total wait with ctx.
func WaitForIssuer(ctx context.Context, iss string) error {
	endpoint := iss + "/.well-known/openid-configuration"
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return err
		}
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("serve.WaitForIssuer: timeout polling %s", endpoint)
		case <-tick.C:
		}
	}
}
