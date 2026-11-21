// Module github.com/libraz/go-oidc-provider/examples/internal/browserverify
// is an examples-only test harness that boots a browser-driven example
// (e.g. examples/01-minimal) under the "example" build tag and drives
// its happy-path login round-trip with a headless Chrome via chromedp.
//
// It is its own sub-module so chromedp and its transitive dependencies
// stay out of every tutorial example's go.sum. Nothing in the published
// library imports it; it exists to give CI an automated equivalent of
// the manual example walkthroughs.
module github.com/libraz/go-oidc-provider/examples/internal/browserverify

go 1.26.0

toolchain go1.27.4

require (
	// Held at v0.16.0: v0.17+ makes Run/Evaluate generic and drops ByQuery,
	// so every harness call site has to move together; cdproto moves with it.
	github.com/chromedp/cdproto v0.160.7
	github.com/chromedp/chromedp v0.24.0
)

require github.com/go-json-experiment/json v1.27.2 // indirect
