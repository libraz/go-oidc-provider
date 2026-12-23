package scenarios_test

// Spec:
//   - OIDC Core 1.0 §5.3.2 (UserInfo sub matches the ID Token sub)
//   - OIDC Core 1.0 §8 (subject types)

import (
	"context"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/subject"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// countingGenerator is a passthrough [op.SubjectGenerator] that records
// how many times the library asked it to project a subject.
type countingGenerator struct {
	calls atomic.Int64
}

func (g *countingGenerator) Generate(_ context.Context, in subject.GeneratorInput) (subject.Subject, error) {
	g.calls.Add(1)
	if in.InternalUserID == "" {
		return "", subject.ErrInputEmpty
	}
	return subject.Subject(in.InternalUserID), nil
}

// TestSubjectGeneratorRunsOnEveryIssuance pins when the library invokes a
// SubjectGenerator, because its godoc is all an embedder has to price the
// call by.
//
// A grant records the OP-internal subject only, so each token issuance
// projects it again: once per (user, client) is the wrong rate. UserInfo
// answers with the sub the presented token carries (OIDC Core §5.3.2) and
// adds no call. How many calls one exchange makes is not pinned.
func TestSubjectGeneratorRunsOnEveryIssuance(t *testing.T) {
	t.Parallel()

	gen := &countingGenerator{}
	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithSubjectGenerator(gen)))

	const redirectURI = "https://rp.projection.test/cb"
	client := tk.RegisterClient(t, testkit.ClientFixture{
		ID:           "projection-client",
		RedirectURIs: []string{redirectURI},
		GrantTypes:   []string{"authorization_code"},
		Scopes:       []string{"openid"},
		PublicClient: true,
	})
	tk.Store.PutUser(context.Background(), &store.User{
		Subject: scenariokit.DefaultSubject,
		Claims:  map[string]any{"email": "alice@example.com"},
	})

	// issue returns an access token and the calls its exchange made.
	issue := func() (string, int64) {
		t.Helper()
		pkce := scenariokit.NewPKCEPair("")
		flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
			ClientID:    client.ID,
			RedirectURI: redirectURI,
			Scope:       "openid",
			PKCE:        pkce,
		})
		if flow.Code == "" {
			t.Fatalf("authorize callback carried no code: %+v", flow)
		}
		before := gen.calls.Load()
		tok := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
			Code:        flow.Code,
			RedirectURI: redirectURI,
			Verifier:    pkce.Verifier,
			ClientID:    client.ID,
			Extra:       url.Values{"client_id": {client.ID}},
		})
		if tok.StatusCode != http.StatusOK || tok.AccessToken == "" {
			t.Fatalf("/token status=%d body=%v", tok.StatusCode, tok.Raw)
		}
		return tok.AccessToken, gen.calls.Load() - before
	}

	_, first := issue()
	accessToken, second := issue()
	if first == 0 || second == 0 {
		t.Errorf("generator calls = %d in the first exchange, %d in the second; want both to project the recorded subject", first, second)
	}

	before := gen.calls.Load()
	status, claims, challenge := getUserInfo(t, tk, accessToken)
	if status != http.StatusOK {
		t.Fatalf("GET /userinfo status=%d challenge=%q", status, challenge)
	}
	if sub, _ := claims["sub"].(string); sub != scenariokit.DefaultSubject {
		t.Errorf("userinfo sub=%q want %q", sub, scenariokit.DefaultSubject)
	}
	if got := gen.calls.Load() - before; got != 0 {
		t.Errorf("/userinfo made %d generator calls; want 0, the token names its own sub", got)
	}
}
