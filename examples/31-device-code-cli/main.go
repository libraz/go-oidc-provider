//go:build example

// Example 31-device-code-cli demonstrates the RFC 8628
// device-authorization grant: an OP with [op.WithDeviceCodeGrant]
// enabled and an in-process simulated CLI client that drives the
// terminal-side ceremony — POST /device_authorization, render the
// user_code on stdout, poll /token honouring authorization_pending
// and slow_down, and decode the resulting id_token. The realistic
// use case is a TV / IoT / CLI tool that needs OAuth tokens but
// cannot host an HTTP listener for redirect-URI delivery, so the
// user authorises the device on a secondary device (phone /
// laptop) by typing a short user_code into a verification page.
//
// Run with the example build tag:
//
//	(cd examples/31-device-code-cli && GOWORK=off go run -tags example .)
//
// The example is self-contained: a single binary stands up the OP
// on :8089, runs an in-process self-verify probe against an
// httptest server first, then drives the user-facing CLI flow
// against the listener. End-to-end runtime is under five seconds.
//
// The codebase is split by role across this directory:
//
//   - main.go   — entrypoint, package godoc, two-phase run().
//   - op.go     — OP-side wiring: buildProvider seeds the user,
//     enables [op.WithDeviceCodeGrant], and registers the public
//     CLI client. Both the probe and the CLI flow call the same
//     helper.
//   - cli.go    — terminal-side simulated CLI: device_authorization
//     POST, polling loop with §3.5 retry classification, user_code
//     panel render, id_token decode, plus the discovery readiness
//     poll the CLI uses before its first request.
//   - verification.go — the verification page the embedder serves at
//     verification_uri: sign-in, code entry, and the approval POST.
//   - device.go — the user's browser, driving that page over HTTP.
//   - probe.go  — self-verify probe: httptest server + happy-path
//     wire round-trip, plus the approvals the page must refuse; the
//     example exits 1 if either regresses.
//
// What the run prints, in order:
//
//  1. An audit="true" record for
//     event=device_code.verification.approved, then
//     "self-verify: device-code round-trip OK" — the in-process
//     probe asserted POST /device_authorization → approval on the
//     page → POST /token (grant_type=device_code) yields an
//     access_token.
//     The verification helpers write that record to the logger the
//     example passes as devicecodekit.Deps.AuditLogger; a deployment
//     points the field at whatever sink receives the OP's own audit
//     stream.
//  2. "[op] listening on 127.0.0.1:8089" — the OP banner.
//  3. The boxed user_code panel the CLI would render on a TV
//     screen; alongside, the verification_uri_complete shortcut.
//  4. "[cli] poll #N -> authorization_pending" or
//     "[cli] poll #N -> 200 OK" — the polling loop. The first poll
//     observes the pending record while a goroutine simulates the
//     user approving the request on a second device; that approval
//     writes a second device_code.verification.approved audit record.
//  5. "[cli] id_token sub=user-alice aud=cli-tool acr=… amr=…" — the
//     decoded claims, including how the user signed in on the page.
//
// PRODUCTION CAVEATS:
//   - Keys: ephemeral; load from a vault / KMS in production.
//   - Store: in-memory; use op/storeadapter/sql or composite.
//   - Listener: plain HTTP; front behind TLS-terminating ingress.
//   - Verification page: replace the demo password and one-time code
//     with your application's login, keep the session server-side in a
//     shared store, and serve its cookie Secure with a __Host- prefix.
//     Which scopes or clients need a second factor is your policy; the
//     device grant enforces no acr.
//   - Brute-force lockout: user_code guesses are charged to the login
//     session through devicecodekit.VerifyUserCodeByAttemptKey. Signing
//     in again starts a new budget, so rate-limit the login itself; the
//     embedder also owns per-IP limits.
package main

import (
	"fmt"
	"log/slog"
	"os"
	"time"
)

const (
	opAddr   = "127.0.0.1:8089"
	issuer   = "http://" + opAddr
	clientID = "cli-tool"

	// demoSubject is the OP-internal stable identifier the approval
	// stamps on the device-code record. The id_token
	// "sub" claim mirrors this value.
	demoSubject = "user-alice"

	// deviceCodeGrantURN is the RFC 8628 §3.4 grant_type wire form.
	deviceCodeGrantURN = "urn:ietf:params:oauth:grant-type:device_code"

	// Default endpoint paths relative to the library default mount
	// prefix ("/oidc"). The CLI side uses these absolute paths to
	// build wire requests.
	deviceAuthPath = "/oidc/device_authorization"
	tokenPath      = "/oidc/token"

	// Demo cadence values. The CLI honours the OP's advertised
	// `interval` (5s by default per RFC 8628 §3.5),
	// so the approval is scheduled to land between the first and
	// second poll and the timeout sits comfortably above one full
	// poll cycle. A real CLI MUST observe the advertised interval
	// or the OP escalates to slow_down and doubles its expectation
	// for every subsequent offence.
	demoApprovalDelay = 1500 * time.Millisecond
	demoPollTimeout   = 30 * time.Second

	// fallbackPollInterval is the cadence the CLI uses if the OP's
	// /device_authorization response carried a zero or missing
	// interval. The library default is 5s; mirroring it keeps a
	// demo that hits an unusual configuration from busy-spinning.
	fallbackPollInterval = 5 * time.Second

	// slowDownIncrement is what RFC 8628 §3.5 tells the client to add
	// to its polling interval on each slow_down response. It is an
	// addition, not a multiplication: a client that backs off faster
	// than instructed still works, but one that backs off slower is
	// the case the OP's abuse counter is watching for.
	slowDownIncrement = 5 * time.Second
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("device-code example failed", slog.String("err", err.Error()))
		fmt.Fprintf(os.Stderr, "✗ %s\n", err.Error())
		os.Exit(1)
	}
}

// run owns the example's two-phase shape: a self-verify probe
// against an httptest server (so a regression in the public API
// surfaces before any listener binds) followed by the user-facing
// CLI flow against a real :8089 listener. Errors propagate to
// main() which prints a single-line "✗ <reason>" and exits 1.
func run(logger *slog.Logger) error {
	if err := selfVerify(logger); err != nil {
		return fmt.Errorf("self-verify: %w", err)
	}
	fmt.Println("✓ self-verify: device-code round-trip OK")
	return runCLIFlow(logger)
}
