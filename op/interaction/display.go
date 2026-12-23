package interaction

import "github.com/libraz/go-oidc-provider/internal/displaytext"

// DisplayText returns s as the built-in pages show it: each explicit
// direction control (U+202A to U+202E and U+2066 to U+2069) becomes U+FFFD,
// so that text from a client or a request cannot reorder what the user
// reads. The marks U+200E, U+200F and U+061C stay, because right-to-left
// names need them.
//
// Use it for every such text a custom page shows: the strings of a
// [ClientView], a username hint, an [ErrorPrompt], or a user_code taken from
// the URL. The result is for display only; compare and submit the original
// value. It is not escaped for HTML, which stays the caller's job.
//
// Stable since v1.6.
func DisplayText(s string) string { return displaytext.Plain(s) }
