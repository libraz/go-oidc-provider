package authorizeendpoint_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/authorizeendpoint"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// unfilteredInteractions stands in for a backend whose Find does not filter
// on expiry: it reports the row with expiresAt once that is set.
type unfilteredInteractions struct {
	store.InteractionStoreCAS
	expiresAt *time.Time
}

func (s *unfilteredInteractions) Find(ctx context.Context, id string) (*store.Interaction, error) {
	rec, err := s.InteractionStoreCAS.Find(ctx, id)
	if rec == nil || s.expiresAt == nil {
		return rec, err
	}
	out := *rec
	out.ExpiresAt = *s.expiresAt
	return &out, err
}

// unfilteredPARs does the same for pushed authorization requests.
type unfilteredPARs struct {
	store.PushedAuthRequestStore
	expiresAt time.Time
}

func (s unfilteredPARs) Find(ctx context.Context, uri string) (*store.PushedAuthRequest, error) {
	rec, err := s.PushedAuthRequestStore.Find(ctx, uri)
	if rec == nil {
		return nil, err
	}
	out := *rec
	out.ExpiresAt = s.expiresAt
	return &out, err
}

type storedExpiry struct {
	name      string
	expiresAt time.Time
	refused   bool
}

func storedExpiries() []storedExpiry {
	now := fixedNow()
	return []storedExpiry{
		{"zero", time.Time{}, true},
		{"past", now.Add(-time.Second), true},
		{"at the instant", now, true},
		{"future", now.Add(time.Second), false},
	}
}

// TestInteraction_JudgesStoredExpiryItself pins that an interaction past its
// lifetime, or without one, is absent even when the store returns it.
func TestInteraction_JudgesStoredExpiryItself(t *testing.T) {
	t.Parallel()

	for _, tc := range storedExpiries() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backing := &unfilteredInteractions{}
			h := newHarness(t, func(d *authorizeendpoint.Deps) {
				backing.InteractionStoreCAS = d.Interactions.(store.InteractionStoreCAS)
				d.Interactions = backing
			})
			start := startInteractionFlow(t, h)
			getResp := doInteractionGet(t, h, start)
			stateRef, csrfCookie := readPromptStateRef(t, getResp)
			getResp.Body.Close()
			backing.expiresAt = &tc.expiresAt

			post := postSubmission(t, h, start, csrfCookie, interaction.FormSubmission{
				StateRef: stateRef,
				Values:   map[string]string{"subject": "user-1"},
			})
			wantPost := http.StatusFound
			if tc.refused {
				wantPost = http.StatusNotFound
			}
			if post.Code != wantPost {
				t.Errorf("POST status=%d body=%s, want %d", post.Code, post.Body.String(), wantPost)
			}
			if !tc.refused {
				return
			}
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
				h.interactionPth+"/"+start.uid, http.NoBody)
			req.AddCookie(start.interactionCk)
			get := httptest.NewRecorder()
			h.handler.ServeHTTP(get, req)
			if get.Code != http.StatusNotFound {
				t.Errorf("GET status=%d, want 404", get.Code)
			}
		})
	}
}

// TestCallback_JudgesStoredExpiryItself pins the same for the upstream
// callback: the factor is not run for an interaction that is over.
func TestCallback_JudgesStoredExpiryItself(t *testing.T) {
	t.Parallel()

	for _, tc := range storedExpiries() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backing := &unfilteredInteractions{}
			h := newCallbackHarness(t, func(d *authorizeendpoint.Deps) {
				backing.InteractionStoreCAS = d.Interactions.(store.InteractionStoreCAS)
				d.Interactions = backing
			})
			start := startInteractionFlow(t, h.testHarness)
			state := beginRedirect(t, h, start)
			backing.expiresAt = &tc.expiresAt

			rr := doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(state), start.interactionCk)
			if got := rr.Code == http.StatusBadRequest; got != tc.refused {
				t.Errorf("status=%d, want refused=%v", rr.Code, tc.refused)
			}
			if got := h.redirector.callbacks.Load() == 0; got != tc.refused {
				t.Errorf("Callback calls=%d, want refused=%v", h.redirector.callbacks.Load(), tc.refused)
			}
		})
	}
}

// TestPAR_JudgesStoredExpiryItself pins that a request_uri past its
// lifetime, or without one, is refused even when the store returns it.
func TestPAR_JudgesStoredExpiryItself(t *testing.T) {
	t.Parallel()

	for _, tc := range storedExpiries() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			raw, err := json.Marshal(authorize.SnapshotFrom(&authorize.Request{
				ClientID:            "client-1",
				ResponseType:        "code",
				RedirectURI:         "https://rp.example.com/cb",
				Scope:               []string{"openid"},
				State:               "state-abc",
				Nonce:               "n-0S6_WzA2Mj",
				CodeChallenge:       canonicalChallenge(),
				CodeChallengeMethod: "S256",
			}, h.clock.now))
			if err != nil {
				t.Fatalf("marshal PAR snapshot: %v", err)
			}
			pars := h.store.PushedAuthRequests()
			uri := authorize.PARRequestURIPrefix + "stored-expiry"
			if err := pars.Save(context.Background(), &store.PushedAuthRequest{
				URI:       uri,
				ClientID:  "client-1",
				RawParams: raw,
				ExpiresAt: h.clock.now.Add(time.Minute),
				CreatedAt: h.clock.now,
			}); err != nil {
				t.Fatalf("Save PAR: %v", err)
			}
			h.deps.PARs = unfilteredPARs{PushedAuthRequestStore: pars, expiresAt: tc.expiresAt}

			query := url.Values{"client_id": {"client-1"}, "request_uri": {uri}}
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
				h.authorizePath+"?"+query.Encode(), http.NoBody)
			rr := httptest.NewRecorder()
			authorizeendpoint.Handler(h.deps).ServeHTTP(rr, req)

			if tc.refused {
				if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid_request_uri") {
					t.Fatalf("status=%d body=%s, want 400 invalid_request_uri", rr.Code, rr.Body.String())
				}
				return
			}
			if rr.Code != http.StatusFound {
				t.Fatalf("status=%d body=%s, want 302 to the interaction", rr.Code, rr.Body.String())
			}
		})
	}
}
