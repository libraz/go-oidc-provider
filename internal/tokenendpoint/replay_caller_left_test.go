package tokenendpoint_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/internal/tokenendpoint"
	"github.com/libraz/go-oidc-provider/op/store"
)

// hangUp ends the request when the store call named at starts, and refuses
// every call whose context has ended, as a database driver does.
type hangUp struct {
	at    string
	leave context.CancelFunc
}

func (h *hangUp) enter(ctx context.Context, name string) error {
	if name == h.at {
		h.leave()
		// A context that follows the caller's may end a moment after it, so a
		// store that answers at once would not notice.
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	return ctx.Err()
}

type hangUpCodes struct {
	store.AuthorizationCodeStore
	*hangUp
}

func (s hangUpCodes) Find(ctx context.Context, id string) (*store.AuthorizationCode, error) {
	if err := s.enter(ctx, "find"); err != nil {
		return nil, err
	}
	return s.AuthorizationCodeStore.Find(ctx, id)
}

func (s hangUpCodes) Consume(ctx context.Context, id string) (*store.AuthorizationCode, error) {
	if err := s.enter(ctx, "consume"); err != nil {
		return nil, err
	}
	return s.AuthorizationCodeStore.Consume(ctx, id)
}

type hangUpRefreshes struct {
	store.RefreshTokenStore
	*hangUp
}

func (s hangUpRefreshes) Find(ctx context.Context, id string) (*store.RefreshToken, error) {
	if err := s.enter(ctx, "find"); err != nil {
		return nil, err
	}
	return s.RefreshTokenStore.Find(ctx, id)
}

func (s hangUpRefreshes) Consume(ctx context.Context, id string) (*store.RefreshToken, error) {
	if err := s.enter(ctx, "consume"); err != nil {
		return nil, err
	}
	return s.RefreshTokenStore.Consume(ctx, id)
}

func (s hangUpRefreshes) RevokeByGrant(ctx context.Context, grantID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.RefreshTokenStore.RevokeByGrant(ctx, grantID)
}

func (s hangUpRefreshes) RevokeChain(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.RefreshTokenStore.RevokeChain(ctx, id)
}

// postAndLeave posts form for a caller that hangs up when the named store call
// starts.
func (h *scopeClaimsHarness) postAndLeave(t *testing.T, form url.Values, at string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	leaving := &hangUp{at: at, leave: cancel}
	deps := h.deps
	if form.Get("grant_type") == "refresh_token" {
		deps.RefreshTokens = hangUpRefreshes{h.store.RefreshTokens(), leaving}
	} else {
		deps.Codes = hangUpCodes{h.store.AuthorizationCodes(), leaving}
		deps.RefreshTokens = hangUpRefreshes{h.store.RefreshTokens(), &hangUp{}}
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(scopeClaimsClientID, scopeClaimsSecret)
	tokenendpoint.Handler(deps).ServeHTTP(httptest.NewRecorder(), req)
	if ctx.Err() == nil {
		t.Fatalf("the request made no %q call", at)
	}
}

// hangUpFixture seeds a grant with an unspent credential of grantType and a
// second refresh token, and returns the form that redeems the credential.
func hangUpFixture(t *testing.T, grantType string) (*scopeClaimsHarness, url.Values) {
	t.Helper()
	h := newScopeClaimsHarness(t, nil, true)
	h.deps.RefreshTokenGraceTTL = -1 // a reuse is a replay at once
	scope := []string{"openid"}
	saveScopeClaimsGrant(t, h, scope)
	saveRefresh := func(id string) {
		if err := h.store.RefreshTokens().Save(t.Context(), &store.RefreshToken{
			ID: id, ClientID: scopeClaimsClientID, Subject: scopeClaimsSubject, GrantID: "grant-sc", ChainID: id,
			Scope: scope, ExpiresAt: h.clock.now.Add(time.Hour), CreatedAt: h.clock.now, AuthorizationRecorded: true,
		}); err != nil {
			t.Fatalf("RefreshTokens.Save: %v", err)
		}
	}
	if grantType == "refresh_token" {
		saveRefresh("rt-presented")
		return h, refreshForm("rt-presented", "")
	}
	saveRefresh("rt-live")
	verifier, challenge := pkcePair()
	if err := h.store.AuthorizationCodes().Save(t.Context(), &store.AuthorizationCode{
		ID: "code-presented", ClientID: scopeClaimsClientID, Subject: scopeClaimsSubject, GrantID: "grant-sc",
		RedirectURI: scopeClaimsRedirect, Scope: scope, CodeChallenge: challenge, CodeChallengeMethod: "S256",
		ExpiresAt: h.clock.now.Add(time.Minute), CreatedAt: h.clock.now, AuthorizationRecorded: true,
	}); err != nil {
		t.Fatalf("AuthorizationCodes.Save: %v", err)
	}
	return h, authCodeForm("code-presented", scopeClaimsRedirect, verifier)
}

// writtenEvents keeps the names of the events a handler that writes to a
// database would store: one whose context has ended is lost.
type writtenEvents []string

func (w *writtenEvents) Emit(ctx context.Context, ev audit.Event) {
	if ctx.Err() == nil {
		*w = append(*w, ev.Name)
	}
}

// TestReplay_FoundWhenTheCallerLeaves replays a spent code and a spent refresh
// token for a caller that hangs up inside the exchange. The tokens issued from
// the first use are revoked all the same, and the replay is on record.
func TestReplay_FoundWhenTheCallerLeaves(t *testing.T) {
	t.Parallel()
	for grantType, event := range map[string]string{
		"authorization_code": "code.replay_detected",
		"refresh_token":      "refresh.replay_detected",
	} {
		for _, at := range []string{"find", "consume"} {
			t.Run(grantType+"/"+at, func(t *testing.T) {
				t.Parallel()
				h, form := hangUpFixture(t, grantType)
				first := h.post(t, form)
				if first.Code != http.StatusOK {
					t.Fatalf("first use = %d %s", first.Code, first.Body)
				}
				live := "rt-live"
				if grantType == "refresh_token" {
					live, _ = decodeRecorderJSON(t, first)["refresh_token"].(string)
				}
				var events writtenEvents
				h.deps.Audit = &events
				h.postAndLeave(t, form, at)
				if !slices.Contains(events, event) {
					t.Errorf("events = %v, want %s among them", events, event)
				}
				rec, err := h.store.RefreshTokens().Find(t.Context(), live)
				if err != nil {
					t.Fatalf("RefreshTokens.Find: %v", err)
				}
				if !rec.Revoked {
					t.Error("the refresh token issued before the replay is still valid")
				}
			})
		}
	}
}

// lostRace has another request use up the token between the read and the use of
// this one, whose caller hangs up as the store answers.
type lostRace struct {
	store.RefreshTokenStore

	leave context.CancelFunc
}

func (s lostRace) Consume(ctx context.Context, id string) (*store.RefreshToken, error) {
	if _, err := s.RefreshTokenStore.Consume(ctx, id); err != nil {
		return nil, err
	}
	defer s.leave()
	return s.RefreshTokenStore.Consume(ctx, id)
}

// TestReplay_LostRaceIsOnRecord presents a token that was unspent when it was
// read, so the exchange is bound to its caller. The replay is on record though
// the caller has left.
func TestReplay_LostRaceIsOnRecord(t *testing.T) {
	t.Parallel()
	h, form := hangUpFixture(t, "refresh_token")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var events writtenEvents
	h.deps.Audit = &events
	h.deps.RefreshTokens = lostRace{h.store.RefreshTokens(), cancel}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(scopeClaimsClientID, scopeClaimsSecret)
	tokenendpoint.Handler(h.deps).ServeHTTP(httptest.NewRecorder(), req)
	if ctx.Err() == nil {
		t.Fatal("the request did not lose the race")
	}
	if !slices.Contains(events, "refresh.replay_detected") {
		t.Errorf("events = %v, want refresh.replay_detected among them", events)
	}
}

// TestFirstUse_CallerLeaves hangs up before an unspent credential is consumed.
// It stays redeemable.
func TestFirstUse_CallerLeaves(t *testing.T) {
	t.Parallel()
	for _, grantType := range []string{"authorization_code", "refresh_token"} {
		for _, at := range []string{"find", "consume"} {
			t.Run(grantType+"/"+at, func(t *testing.T) {
				t.Parallel()
				h, form := hangUpFixture(t, grantType)
				h.postAndLeave(t, form, at)
				if again := h.post(t, form); again.Code != http.StatusOK {
					t.Errorf("second try = %d %s, want 200", again.Code, again.Body)
				}
			})
		}
	}
}

// sectionProbe records the steps at which a shutdown would always wait.
type sectionProbe struct {
	work    *timex.Detached
	counted map[string]bool
}

func (p *sectionProbe) ask(step string) {
	now, cancel := context.WithCancel(context.Background())
	cancel()
	before, asked := p.counted[step]
	p.counted[step] = p.work.Wait(now) != nil && (before || !asked)
}

func (p *sectionProbe) Emit(_ context.Context, ev audit.Event) { p.ask(ev.Name) }

// TestReplay_IsCounted replays a credential. A shutdown that asks while the
// credential is read, or while the event of the replay is raised, waits.
func TestReplay_IsCounted(t *testing.T) {
	t.Parallel()
	for grantType, event := range map[string]string{
		"authorization_code": "code.replay_detected",
		"refresh_token":      "refresh.replay_detected",
	} {
		t.Run(grantType, func(t *testing.T) {
			t.Parallel()
			h, form := hangUpFixture(t, grantType)
			if first := h.post(t, form); first.Code != http.StatusOK {
				t.Fatalf("first use = %d %s", first.Code, first.Body)
			}
			var work timex.Detached
			probe := &sectionProbe{&work, map[string]bool{}}
			h.deps.Audit = probe
			reading := &hangUp{at: "find", leave: func() { probe.ask("find") }}
			h.deps.RefreshTokens = hangUpRefreshes{h.store.RefreshTokens(), reading}
			h.deps.Codes = hangUpCodes{h.store.AuthorizationCodes(), reading}
			req := httptest.NewRequestWithContext(work.Track(t.Context()), http.MethodPost, "/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(scopeClaimsClientID, scopeClaimsSecret)
			tokenendpoint.Handler(h.deps).ServeHTTP(httptest.NewRecorder(), req)
			for _, step := range []string{"find", event} {
				if !probe.counted[step] {
					t.Errorf("counted = %v, want %s reached inside a section", probe.counted, step)
				}
			}
			if err := work.Wait(t.Context()); err != nil {
				t.Errorf("Wait after the request = %v", err)
			}
		})
	}
}
