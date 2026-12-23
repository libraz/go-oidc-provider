package securefetch_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/securefetch"
)

// stallTransport holds every request until its context ends.
type stallTransport struct{}

func (stallTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// TestClient_OneDeadlineCoversResolutionAndRequest confirms the time spent
// resolving the host counts against the fetch budget on every entry point.
func TestClient_OneDeadlineCoversResolutionAndRequest(t *testing.T) {
	t.Parallel()

	const budget = time.Second
	for name, fetch := range map[string]func(*securefetch.Client, *http.Request) error{
		"Do": func(c *securefetch.Client, r *http.Request) error {
			_, _, err := c.Do(r) //nolint:bodyclose // Do closes the body internally.
			return err
		},
		"DoRaw": func(c *securefetch.Client, r *http.Request) error {
			resp, err := c.DoRaw(r)
			if err == nil {
				_ = resp.Body.Close()
			}
			return err
		},
		"DoAndDiscard": func(c *securefetch.Client, r *http.Request) error {
			_, err := c.DoAndDiscard(r) //nolint:bodyclose // DoAndDiscard closes the body internally.
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := mustClient(t, securefetch.Policy{
				Timeout: budget, BaseTransport: stallTransport{},
				LookupHook: func(ctx context.Context, _ string) ([]net.IPAddr, error) {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(budget * 8 / 10):
						return []net.IPAddr{{IP: net.IPv4(93, 184, 216, 34)}}, nil
					}
				},
			})
			start := time.Now()
			req, err := c.NewRequest(context.Background(), http.MethodGet, "https://rp.example.com/doc", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			err = fetch(c, req)
			if took := time.Since(start); took > budget*3/2 {
				t.Errorf("fetch took %v against a budget of %v", took, budget)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err=%v want context.DeadlineExceeded", err)
			}
		})
	}
}

// TestClient_DoRawBodyStaysReadable confirms the deadline is not released
// before the caller has read the body it owns.
func TestClient_DoRawBodyStaysReadable(t *testing.T) {
	t.Parallel()

	want := strings.Repeat("x", 512<<10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, want)
	}))
	defer srv.Close()

	c := mustClient(t, securefetch.Policy{AllowPrivateNetwork: true})
	req, err := c.NewRequest(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := c.DoRaw(req)
	if err != nil {
		t.Fatalf("DoRaw: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil || string(got) != want {
		t.Fatalf("read %d bytes, err=%v; want %d", len(got), err, len(want))
	}
}
