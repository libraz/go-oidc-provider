package ssf

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/securefetch"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestWorker_StreamChangeMidShareStopsPushes changes the stream while the
// first of two claimed SETs is being pushed: the second must not reach a
// receiver that has just asked for no more, or for its SETs elsewhere.
func TestWorker_StreamChangeMidShareStopsPushes(t *testing.T) {
	t.Parallel()
	const movedPath = "/moved"
	setStatus := func(status store.SSFStreamStatus) func(context.Context, *workerEnv, *store.SSFStream) error {
		return func(ctx context.Context, e *workerEnv, s *store.SSFStream) error {
			next := *s
			next.Status = status
			return e.st.SSFStreams().Update(ctx, &next, nil)
		}
	}
	cases := []struct {
		name   string
		change func(context.Context, *workerEnv, *store.SSFStream) error
	}{
		{"paused", setStatus(store.SSFStreamPaused)},
		{"disabled", setStatus(store.SSFStreamDisabled)},
		{"deleted", func(ctx context.Context, e *workerEnv, s *store.SSFStream) error {
			return e.st.SSFStreams().Delete(ctx, s.ID)
		}},
		{"switched to poll", func(ctx context.Context, e *workerEnv, s *store.SSFStream) error {
			next := *s
			next.Delivery = store.SSFDelivery{Method: store.SSFDeliveryPoll}
			return e.st.SSFStreams().Update(ctx, &next, nil)
		}},
		{"re-pointed", func(ctx context.Context, e *workerEnv, s *store.SSFStream) error {
			next := *s
			next.Delivery.EndpointURL += movedPath
			return e.st.SSFStreams().Update(ctx, &next, nil)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newWorkerEnv(t)
			var stream *store.SSFStream
			pushes := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == movedPath {
					w.WriteHeader(http.StatusAccepted)
					return
				}
				pushes++
				if pushes == 1 {
					if err := tc.change(r.Context(), e, stream); err != nil {
						t.Errorf("change stream: %v", err)
					}
				}
				w.WriteHeader(http.StatusAccepted)
			}))
			defer srv.Close()
			stream = e.pushStream(t, "rp-a", srv.URL, "")
			e.enqueue(t, stream.ID, "rp-a", "jti-1", 0, testNow)
			e.enqueue(t, stream.ID, "rp-a", "jti-2", 0, testNow)

			e.runOnce(t, testNow)
			if pushes != 1 {
				t.Fatalf("receiver saw %d pushes, want 1", pushes)
			}
		})
	}
}

type workerRoundTrip func(*http.Request) (*http.Response, error)

func (f workerRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestWorker_PushDeadlineCoversResolution checks that time spent resolving
// the endpoint host is taken out of the push budget, not added to it.
func TestWorker_PushDeadlineCoversResolution(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	if got := e.w.fetch.Policy().Timeout; got != workerPushTimeout {
		t.Fatalf("push client timeout = %v, want %v: nothing else bounds a stalled receiver", got, workerPushTimeout)
	}
	var limit, deadline time.Time
	e.w.fetch = securefetch.NewClient(securefetch.Policy{
		AllowedSchemes: []string{"https"},
		Timeout:        workerPushTimeout,
		LookupHook: func(context.Context, string) ([]net.IPAddr, error) {
			limit = timex.SystemClock.Now().Add(workerPushTimeout)
			time.Sleep(20 * time.Millisecond)
			return []net.IPAddr{{IP: net.IPv4(203, 0, 113, 10)}}, nil
		},
		BaseTransport: workerRoundTrip(func(r *http.Request) (*http.Response, error) {
			deadline, _ = r.Context().Deadline()
			return nil, errors.New("not sent")
		}),
	})

	e.w.post(context.Background(), "https://rp.example.com/events", "", "set")
	if limit.IsZero() || deadline.IsZero() {
		t.Fatalf("limit = %v, deadline = %v; want both observed", limit, deadline)
	}
	if deadline.After(limit) {
		t.Fatalf("send deadline is %v past the push budget", deadline.Sub(limit))
	}
}
