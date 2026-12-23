package endsession

import "testing"

// The client gets the URL it registered: state joins the query, nothing else
// is rewritten.
func TestBuildPostLogoutRedirect_KeepsRegisteredBytes(t *testing.T) {
	t.Parallel()
	const registered = `https://rp.example.com/a"b/日本?z=1&a;b=2`
	for state, want := range map[string]string{"": registered, "s 1": registered + "&state=s+1"} {
		got, ok := buildPostLogoutRedirect(registered, state)
		if !ok || got != want {
			t.Errorf("state %q: got %s, %t want %s", state, got, ok, want)
		}
	}
}
