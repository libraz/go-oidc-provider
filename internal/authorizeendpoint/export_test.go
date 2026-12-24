package authorizeendpoint

// SessionCookieRefreshInterval exposes how long a session cookie's
// browser lifetime must have run before a read-only authorization
// request re-seals it. Tests use it so the boundary they drive is the
// production one rather than a transcribed duration.
const SessionCookieRefreshInterval = sessionCookieRefreshInterval
