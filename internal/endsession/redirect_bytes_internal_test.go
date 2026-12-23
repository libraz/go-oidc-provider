package endsession

import "testing"

// The client gets the URL it registered: state joins the query, and only what
// a URI cannot carry is escaped.
func TestBuildPostLogoutRedirect_KeepsRegisteredBytes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ registered, state, want string }{
		{"https://rp.example.com/%e6?z=1&a;b=2", "", "https://rp.example.com/%e6?z=1&a;b=2"},
		{"https://rp.example.com/%e6?z=1&a;b=2", "s 1", "https://rp.example.com/%e6?z=1&a;b=2&state=s+1"},
		{`https://rp.example.com/a\b/日`, "", "https://rp.example.com/a%5Cb/%E6%97%A5"},
		{`https://rp.example.com/a\b/日`, "s", "https://rp.example.com/a%5Cb/%E6%97%A5?state=s"},
	} {
		got, ok := buildPostLogoutRedirect(tc.registered, tc.state)
		if !ok || got != tc.want {
			t.Errorf("%s, state %q: got %s, %t want %s", tc.registered, tc.state, got, ok, tc.want)
		}
	}
}
