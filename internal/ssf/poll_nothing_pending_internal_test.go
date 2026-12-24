package ssf

import (
	"fmt"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestPollAnswersEmptyWhenNothingIsPending: a queue with nothing for the
// receiver is no fault, whatever else the store holds (RFC 8936 §2.4).
func TestPollAnswersEmptyWhenNothingIsPending(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(*testing.T, *mgmtFixture, *store.SSFStream){
		"never queued": func(*testing.T, *mgmtFixture, *store.SSFStream) {},
		"all acknowledged": func(t *testing.T, f *mgmtFixture, s *store.SSFStream) {
			t.Helper()
			jtis := pollEnqueue(t, f, s, 2)
			f.poll(t, s.ID, fmt.Sprintf(`{"ack":[%q,%q],"maxEvents":0}`, jtis[0], jtis[1]))
		},
		"only another stream has SETs": func(t *testing.T, f *mgmtFixture, _ *store.SSFStream) {
			t.Helper()
			pollEnqueue(t, f, seedStream(t, f.st, mgmtClientB, store.SSFStreamEnabled, store.SSFDeliveryPoll), 2)
		},
		"paused with a held SET": func(t *testing.T, f *mgmtFixture, s *store.SSFStream) {
			t.Helper()
			pollEnqueue(t, f, s, 1)
			s.Status = store.SSFStreamPaused
			if err := f.st.SSFStreams().Update(t.Context(), s, nil); err != nil {
				t.Fatalf("Update: %v", err)
			}
		},
	} {
		for _, body := range []string{`{"returnImmediately":true}`, `{"maxEvents":0}`, `{"maxEvents":1,"returnImmediately":true}`, `{}`} {
			t.Run(name+"/"+body, func(t *testing.T) {
				t.Parallel()
				f := newMgmtFixture(t)
				f.h.pollInterval, f.h.pollWait = 5*time.Millisecond, 30*time.Millisecond
				s := seedStream(t, f.st, mgmtClientA, store.SSFStreamEnabled, store.SSFDeliveryPoll)
				prepare(t, f, s)
				if res := f.poll(t, s.ID, body); len(res.Sets) != 0 || res.MoreAvailable {
					t.Errorf("answer = %+v, want no SETs and none available", res)
				}
			})
		}
	}
}
