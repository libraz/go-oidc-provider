package ssf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// The receiver chooses the status reason and the description; both are cut to
// the same length before they are stored.
func TestMgmtStatusReasonIsCutLikeADescription(t *testing.T) {
	t.Parallel()
	f := newMgmtFixture(t)
	s := f.mgmtCreate(t, fmt.Sprintf(`{"description":%q}`, strings.Repeat("説", 300)))
	w := f.do(t, mgmtScopeManage, http.MethodPost, mgmtStatusPath,
		fmt.Sprintf(`{"stream_id":%q,"status":"paused","reason":%q}`, s.ID, strings.Repeat("理", 300)))
	mgmtWantStatus(t, w, http.StatusOK)
	got := f.stream(t, s.ID)
	if got.Description != strings.Repeat("説", 256) || got.StatusReason != strings.Repeat("理", 256) {
		t.Errorf("stored %d and %d bytes, want 256 characters each", len(got.Description), len(got.StatusReason))
	}
	if reason := mgmtDecode(t, w)["reason"]; reason != got.StatusReason {
		t.Errorf("response reason = %v, want the stored one", reason)
	}
}

// A NUL byte is valid in JSON and in no PostgreSQL text column.
func TestMgmtRefusesNUL(t *testing.T) {
	t.Parallel()
	f := newMgmtFixture(t)
	s := f.mgmtCreate(t, `{"description":"kept"}`)
	for name, tc := range map[string]struct{ method, target, body string }{
		"reason":           {http.MethodPost, mgmtStatusPath, fmt.Sprintf(`{"stream_id":%q,"status":"paused","reason":"a\u0000b"}`, s.ID)},
		"description":      {http.MethodPatch, mgmtStreamsPath, fmt.Sprintf(`{"stream_id":%q,"description":"a\u0000b"}`, s.ID)},
		"events_requested": {http.MethodPatch, mgmtStreamsPath, fmt.Sprintf(`{"stream_id":%q,"events_requested":["a\u0000b"]}`, s.ID)},
		"stream_id":        {http.MethodPost, mgmtStatusPath, `{"stream_id":"a\u0000b","status":"paused"}`},
	} {
		w := f.do(t, mgmtScopeManage, tc.method, tc.target, tc.body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (%s)", name, w.Code, w.Body.String())
		}
	}
	if got := f.stream(t, s.ID); got.Description != "kept" || got.Status != store.SSFStreamEnabled {
		t.Errorf("stream changed: %+v", got)
	}
	for name, body := range map[string]string{"ack": `{"ack":["a\u0000b"]}`, "setErrs": `{"setErrs":{"a\u0000b":{"err":"x"}}}`} {
		var obj mgmtObject
		if err := json.Unmarshal([]byte(body), &obj); err != nil {
			t.Fatal(err)
		}
		var re *mgmtRequestError
		if _, err := pollDecode(obj); !errors.As(err, &re) {
			t.Errorf("%s: err = %v, want a request error", name, err)
		}
	}
}

// A byte that is not UTF-8 or half a surrogate pair would be stored as a
// replacement character, so the receiver would read back another text than it
// sent.
func TestMgmtRefusesNonUnicode(t *testing.T) {
	t.Parallel()
	f := newMgmtFixture(t)
	s := f.mgmtCreate(t, `{"description":"kept"}`)
	for name, tc := range map[string]struct{ method, target, body string }{
		"state":       {http.MethodPost, mgmtVerifyPath, fmt.Sprintf(`{"stream_id":%q,"state":"a`+"\xff"+`b"}`, s.ID)},
		"description": {http.MethodPatch, mgmtStreamsPath, fmt.Sprintf(`{"stream_id":%q,"description":"a`+"\xff"+`b"}`, s.ID)},
		"escape":      {http.MethodPost, mgmtVerifyPath, fmt.Sprintf(`{"stream_id":%q,"state":"a\ud800b"}`, s.ID)},
		"poll ack":    {http.MethodPost, pollTarget(s.ID), `{"ack":["a\ud800"]}`},
		"poll byte":   {http.MethodPost, pollTarget(s.ID), "{\"setErrs\":{\"\xff\":{\"err\":\"x\"}}}"},
		"unknown":     {http.MethodPatch, mgmtStreamsPath, fmt.Sprintf(`{"stream_id":%q,"other":"a`+"\xff"+`b"}`, s.ID)},
	} {
		w := f.do(t, append(slices.Clone(mgmtScopeManage), mgmtScopeRead...), tc.method, tc.target, tc.body)
		if w.Code != http.StatusBadRequest || mgmtDecode(t, w)["error"] != "invalid_request" ||
			!strings.Contains(w.Body.String(), "UTF-8") {
			t.Errorf("%s: status %d, want 400 invalid_request for the body's text (%s)", name, w.Code, w.Body.String())
		}
	}
	if got := f.stream(t, s.ID); got.Description != "kept" {
		t.Errorf("stream changed: %+v", got)
	}
}

// rejectingStreams answers like a database that refuses the ID as a value.
type rejectingStreams struct{ store.SSFStreamStore }

func (rejectingStreams) Get(context.Context, string) (*store.SSFStream, error) {
	return nil, errors.New("invalid byte sequence")
}

func TestMgmtUnstorableStreamIDIsNotFound(t *testing.T) {
	t.Parallel()
	f := newMgmtFixture(t)
	f.h.streams = rejectingStreams{f.h.streams}
	for _, id := range []string{"a%00b", "a%ffb", strings.Repeat("s", 256)} {
		w := f.do(t, mgmtScopeRead, http.MethodGet, mgmtStatusPath+"?stream_id="+id, "")
		if w.Code != http.StatusNotFound {
			t.Errorf("stream_id %.10q: status %d, want 404", id, w.Code)
		}
	}
}
