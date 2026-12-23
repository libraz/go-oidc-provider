package op

import (
	"context"

	"github.com/libraz/go-oidc-provider/op/interaction"
)

// StepRedirect is the built-in [Step] that sends the browser to an external
// URL, typically an upstream OpenID Provider, and completes when the browser
// returns to the OP. The [Redirector] holds the upstream protocol (building
// the authorization URL, the token exchange, ID Token checks, mapping the
// upstream identity to a subject); the OP guarantees that the same browser
// returns to the same interaction and step, once.
//
// The OP mounts [Endpoints.Callback] + "/" + KindLabel, only when a
// StepRedirect is configured, and passes that absolute URL as
// [RedirectInput.CallbackURL]. Register it with the upstream as the
// redirect_uri.
//
// The OP enforces on every redirect:
//
//   - the URL names a host in AllowedHosts, carries the OP's state exactly
//     once, and carries its PKCE challenge with code_challenge_method=S256;
//   - the upstream is https and not on the OP's own host (the OP's
//     __Host- cookie would be overwritten);
//   - the response comes back as response_mode=query; upstreams that need
//     PAR or JAR are not supported.
//
// Placement follows [ExternalStep]: a StepRedirect may be the Primary step,
// inside a [StepOneOf], or in a [Rule], but not in [LoginFlow.Registration].
// At Primary, CountFailures MUST be false. A callback request line carries
// the upstream code, which therefore appears in the embedder's access logs.
//
// A Redirector can also bridge an embedder's own login: the Result it
// returns is recorded like any other factor's, and [New] rejects a
// StepRedirect that lacks AllowedHosts.
//
// The subject it returns MUST exist in the user store by the time the
// login chain ends; one the store answers with [store.ErrNotFound] is
// refused with 400 and gets no session. Creating the account inside
// Callback signs a first-time user in.
//
// Stable since v1.6.
type StepRedirect struct {
	// Redirector is the upstream protocol implementation. MUST be non-nil.
	Redirector Redirector

	// KindLabel is the [StepKind] the step reports through [Step.Kind]. It
	// MUST satisfy [StepKind.IsUserDefined] and, because it becomes the last
	// path segment of the callback URL, contain only [A-Za-z0-9._-] and be at
	// most 64 characters.
	KindLabel StepKind

	// AllowedHosts lists the host[:port] values, matched exactly, the
	// authorization URL may name. It MUST be non-empty; each entry is a bare
	// host with an optional port, with no scheme or path. A URL naming any
	// other host is refused, so a bug that builds the URL from request input
	// cannot become an open redirect.
	AllowedHosts []string

	// CountFailures puts the step under the cross-factor lockout counter, as
	// [ExternalStep.CountFailures] does. The gate runs before AuthorizeURL;
	// a Callback that returns [ErrFactorRetry] counts one failure. At
	// Primary it MUST be false.
	CountFailures bool
}

// Begin implements [Step]. StepRedirect is a configuration descriptor the
// [LoginFlow] compiler resolves; direct dispatch returns
// [errStepBuiltinNotCompiled].
func (StepRedirect) Begin(_ context.Context, _ BeginInput) (interaction.Step, error) {
	return interaction.Step{}, errStepBuiltinNotCompiled
}

// Continue implements [Step]. See [StepRedirect.Begin].
func (StepRedirect) Continue(_ context.Context, _ ContinueInput) (interaction.Step, error) {
	return interaction.Step{}, errStepBuiltinNotCompiled
}

// Kind implements [Step]. Returns [StepRedirect.KindLabel] verbatim.
func (s StepRedirect) Kind() StepKind { return s.KindLabel }
