// Package endsession implements the OpenID Connect RP-Initiated Logout 1.0
// endpoint mounted at /end_session. The handler accepts GET or POST,
// validates the request, terminates every browser session in the active
// chooser group by default (or only the active session for
// logout_scope=current), and either redirects the browser to a
// preregistered post_logout_redirect_uri or renders a minimal
// logout-confirmation page.
// # Spec reference
// OpenID Connect RP-Initiated Logout 1.0 (final). Section 2 enumerates
// the request parameters; Section 3 covers redirection back to the RP.
// The OP-side validation rules below mirror that text.
// # Request parameters
//   - id_token_hint (RECOMMENDED): an id_token previously issued by
//     the OP. Signature is verified; the "aud" claim identifies the
//     requesting client and the "sub" claim identifies the session the
//     RP is asking to end.
//   - client_id (OPTIONAL): the requesting client. When both
//     id_token_hint and client_id are present they MUST agree (the
//     "aud" of the id_token contains the client_id).
//   - post_logout_redirect_uri (OPTIONAL): the URI the browser is
//     redirected to after logout. MUST match a URI preregistered for
//     the resolved client through [op/store.Client.PostLogoutRedirectURIs]:
//     exact match, except that a registered loopback URI also matches
//     any port (RFC 8252 section 7.3).
//   - state (OPTIONAL): opaque string echoed in the redirect query
//     string when post_logout_redirect_uri is present.
//   - logout_scope (OPTIONAL): the only accepted explicit value is
//     "current", which removes only the active account session. When absent,
//     logout is group-wide and removes every browser account in the chooser
//     group. Empty, unknown, duplicate, or other values are rejected.
//   - logout_hint (OPTIONAL, IGNORED): a hint about the user the spec
//     allows the OP to consume to render a chooser. The OP has no
//     chooser UX surface here, so the parameter is parsed and
//     discarded.
//   - ui_locales (OPTIONAL): space-delimited locale preference for the
//     confirmation prompt. It is one link of the chain the page
//     resolves its strings through and reaches nothing else, so it is
//     never logged or echoed.
//
// # Validation policy
// The handler short-circuits to a 400 page (NOT a redirect) on any
// failure that prevents the OP from identifying a registered client:
//   - id_token_hint that does not parse, carries an unknown kid, or
//     fails signature verification.
//   - client_id parameter that disagrees with the id_token_hint's
//     "aud" claim.
//   - post_logout_redirect_uri that is not in the resolved client's
//     [op/store.Client.PostLogoutRedirectURIs] allowlist.
//   - post_logout_redirect_uri without a resolvable client (no
//     id_token_hint, no client_id).
//   - logout_scope that is empty, unknown, duplicated, or not "current".
//
// A GET whose query does not decode is a 400 as well, and a query or a
// state value over its size cap is a 414.
//
// The error response is a small static text/html body with a strict
// Content-Security-Policy header. The OP never redirects to an
// unvetted URI on the error path.
//
// # Requests without the session cookie
// The session cookie is SameSite=Lax, so a browser leaves it out of a
// cross-site POST and of a load inside a frame. Its absence there does not
// prove that no session exists, and such a request is never answered as a
// completed sign-out:
//
//   - A cross-site or framed POST answers 303 to the same endpoint with the
//     same parameters. The browser follows with a GET that carries the
//     cookie. When the parameters do not fit a query, id_token_hint is
//     dropped and the GET asks the user to confirm.
//   - A framed GET, or a cross-site one that is not a top-level navigation,
//     answers 400.
//
// # User-visible policy choices
// The implementation makes five choices that diverge from a purely
// permissive reading of the spec; each is intentional and documented
// here so future regressions surface in code review.
//   - Expired id_tokens are accepted. The user wants to log out from
//     a stale tab; the spec does not require freshness for
//     id_token_hint and enforcing exp would degrade the UX without
//     improving security (signature plus aud is sufficient to
//     identify the requesting client and prevent cross-OP forgery).
//   - The error path does NOT clear the session cookie. A malformed
//     /end_session request is hostile or buggy; rewarding it with a
//     side-effect on the active session would let an attacker who
//     can trigger a malformed GET (CSRF-style) terminate the user's
//     session by accident. The success and "no redirect URI" paths
//     do clear the cookie because the request validated.
//   - A session store that cannot answer is not the same as a session
//     that is absent. A missing or unusable cookie, and a session the
//     store reports as gone or expired, both establish that there is
//     nothing to terminate. A transport failure establishes nothing:
//     the OP responds 503 with the static error page, records
//     session.destroy_failed (which feeds the logout-failure counter),
//     terminates nothing, and leaves the session cookie in place so a
//     retry can still name the session. It deliberately does not
//     redirect to post_logout_redirect_uri or render the signed-out
//     page, because the session and the subject's tokens may still be
//     live.
//   - A deletion that fails is answered the same way. The OP reports a
//     successful sign-out only when every session row in the requested
//     scope was actually deleted, or was already absent; a store that
//     could not remove one produces the same 503, the same
//     session.destroy_failed record, and the same retained cookie. The
//     token and back-channel cascades stay non-blocking — they are
//     recorded as their own audit events and do not change the response
//     — because they retire credentials derived from a session the OP
//     did destroy.
//   - An interactive confirmation prompt is rendered unless the
//     request proves intent for the session at hand. The spec says
//     the OP SHOULD ask the user to confirm; the OP skips the prompt
//     only when id_token_hint carries the subject the session cookie
//     authenticates (or when the cookie proved no session resolves, so
//     there is nothing to terminate). Every other shape — no hint, or a
//     hint minted for a different subject — gets the interstitial on
//     GET and a double-submit CSRF check on POST, because a bare hint
//     proves possession of someone's token, not the identity of the
//     browser presenting it. Embedders that need a richer prompt
//     mount their own handler in front of /end_session; the library
//     exposes the /end_session URL through discovery either way so
//     the wire posture stays uniform.
//   - Logout confirmation defaults to all browser accounts in the chooser
//     group. The confirmation form binds that group-wide decision and the
//     optional "current" decision across its GET → POST round-trip, so a
//     forged or stale form cannot silently widen or narrow the destructive
//     scope. Group-wide logout snapshots the group before deletion, dedupes
//     subjects for JWT / opaque access-token and refresh-chain revocation,
//     and sends one back-channel logout fan-out per distinct subject in the
//     snapshot — the logout token this OP issues names a subject and no sid,
//     so a second browser session of the same account describes the same
//     logout to every relying party. Explicit
//     "current" logout removes only the active session and rebinds the
//     cookie to a surviving sibling when one remains.
//   - post_logout_redirect_uri is rejected when no client can be
//     resolved. Validating the URI without a client would require
//     either trusting the parameter (a redirect oracle) or accepting
//     the URL but refusing to redirect (a CSRF gadget); the chosen
//     behaviour is the only safe option.
//
// # Layering
// The handler depends on:
//   - internal/sessions.Manager — Resolve the active session; snapshot and
//     delete a chooser group for default logout; or remove one current
//     session and report a surviving sibling for the "current" scope.
//   - internal/cookie.Profile / internal/cookie.Build /
//     internal/cookie.Clear — produce the Set-Cookie headers that
//     install internal/cookie.LogoutCSRFProfile and retire
//     internal/cookie.SessionProfile.
//   - internal/csrf — mint the double-submit token, compare its two
//     halves, and decide whether the confirmation POST's provenance
//     headers admit it. The decision logic is shared with the
//     /interaction endpoint so both HTML-facing gates admit the same
//     request shapes.
//   - internal/keys.Set — verify the id_token_hint's signature
//     against the OP's active and retiring keys.
//   - [op/store.ClientStore] — resolve the requesting client when
//     only client_id is supplied.
//
// The package never imports op/, never reads the wall clock directly
// (it ferries an [op.Clock]-shaped interface through [Deps]), and
// never mutates its inputs.
package endsession
