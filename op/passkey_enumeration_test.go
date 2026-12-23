package op_test

import (
	"context"
	"maps"
	"net/url"
	"reflect"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn/passkey/passkeytest"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestPasskeyPrompt_DoesNotTellWhoIsEnrolled pins that a passwordless
// ceremony answers the same way whoever is named, by login_hint or by the
// user handle of an assertion: an account with a passkey, an account
// without one, and no account at all.
//
// Tracks: GHSA-pm4w-cq4x-rv8q — a passkey ceremony told accounts with a
// passkey from accounts without one.
func TestPasskeyPrompt_DoesNotTellWhoIsEnrolled(t *testing.T) {
	t.Parallel()
	const unenrolled = "user-without-passkey"
	f := newPasskeyFixture(t)
	f.enrollPasskey(ucSubject)
	f.st.PutUser(context.Background(), &store.User{Subject: unenrolled})
	stranger := passkeytest.New(t, ucRPID)

	type answer struct{ prompt, refusal map[string]any }
	probe := func(subject string) answer {
		f.newBrowser()
		p := f.openAt(f.authorize(ucClient, url.Values{"login_hint": {subject}}))
		refused := f.page(f.assertPasskey(p, stranger, subject), p.target, p.csrf) //nolint:bodyclose // page closes the body.
		return answer{prompt: withoutPerAttemptValues(p), refusal: withoutPerAttemptValues(refused)}
	}

	enrolled := probe(ucSubject)
	for _, subject := range []string{unenrolled, "user-nobody"} {
		if got := probe(subject); !reflect.DeepEqual(got, enrolled) {
			t.Errorf("%s answered %+v, an enrolled account %+v; want identical", subject, got, enrolled)
		}
	}
}

// withoutPerAttemptValues returns p's envelope without the values that are
// random on every attempt.
func withoutPerAttemptValues(p ucPage) map[string]any {
	out, data := maps.Clone(p.env), maps.Clone(p.data())
	delete(data, "challenge")
	out["data"] = data
	delete(out, "state_ref")
	delete(out, "csrf_token")
	return out
}
