package authorizeendpoint_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizeendpoint"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// respellingInteractions stands in for a backend whose collation ignores case
// or trailing spaces: Find answers with a record whose ID respell has changed.
type respellingInteractions struct {
	store.InteractionStoreCAS
	respell func(string) string
}

func (s *respellingInteractions) Find(ctx context.Context, id string) (*store.Interaction, error) {
	rec, err := s.InteractionStoreCAS.Find(ctx, id)
	if rec == nil || s.respell == nil {
		return rec, err
	}
	out := *rec
	out.ID = s.respell(rec.ID)
	return &out, err
}

var otherSpellings = map[string]func(string) string{
	"another case":   strings.ToUpper,
	"trailing space": func(id string) string { return id + " " },
	"no id":          func(string) string { return "" },
}

// TestInteraction_RecordOfAnotherIDIsAbsent pins that no method of the
// interaction endpoint acts on a record the store holds under another ID.
func TestInteraction_RecordOfAnotherIDIsAbsent(t *testing.T) {
	t.Parallel()

	for name, respell := range otherSpellings {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			backing := &respellingInteractions{}
			h := newHarness(t, func(d *authorizeendpoint.Deps) {
				backing.InteractionStoreCAS = d.Interactions.(store.InteractionStoreCAS)
				d.Interactions = backing
			})
			start := startInteractionFlow(t, h)
			getResp := doInteractionGet(t, h, start)
			stateRef, csrfCookie := readPromptStateRef(t, getResp)
			getResp.Body.Close()
			submission := interaction.FormSubmission{
				StateRef: stateRef,
				Values:   map[string]string{"subject": "user-1"},
			}
			backing.respell = respell

			if post := postSubmission(t, h, start, csrfCookie, submission); post.Code != http.StatusNotFound {
				t.Errorf("POST status=%d body=%s, want 404", post.Code, post.Body.String())
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, h.interactionPth+"/"+start.uid, http.NoBody)
			req.AddCookie(start.interactionCk)
			get := httptest.NewRecorder()
			h.handler.ServeHTTP(get, req)
			if get.Code != http.StatusNotFound {
				t.Errorf("GET status=%d, want 404", get.Code)
			}

			backing.respell = nil
			if post := postSubmission(t, h, start, csrfCookie, submission); post.Code != http.StatusFound {
				t.Errorf("POST with the record asked for: status=%d body=%s, want 302", post.Code, post.Body.String())
			}
		})
	}
}

// TestCallback_RecordOfAnotherIDIsAbsent pins the same for the upstream
// callback: the factor is not run for another interaction.
func TestCallback_RecordOfAnotherIDIsAbsent(t *testing.T) {
	t.Parallel()

	for name, respell := range otherSpellings {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			backing := &respellingInteractions{}
			h := newCallbackHarness(t, func(d *authorizeendpoint.Deps) {
				backing.InteractionStoreCAS = d.Interactions.(store.InteractionStoreCAS)
				d.Interactions = backing
			})
			start := startInteractionFlow(t, h.testHarness)
			state := beginRedirect(t, h, start)
			backing.respell = respell

			rr := doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(state), start.interactionCk)
			if rr.Code != http.StatusBadRequest {
				t.Errorf("status=%d, want 400", rr.Code)
			}
			if n := h.redirector.callbacks.Load(); n != 0 {
				t.Errorf("Callback calls=%d, want 0", n)
			}
		})
	}
}
