package backchannel_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/backchannel"
)

// TestDeliveryStage_NamesWhatTheReceiverDid runs the shipped deliverer
// against each kind of failing receiver, so the stage is read from the
// errors it really returns.
func TestDeliveryStage_NamesWhatTheReceiverDid(t *testing.T) {
	t.Parallel()

	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(refusing.Close)
	release := make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(func() { close(release); hanging.Close() })
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	for _, tc := range []struct {
		name, url string
		loopback  bool
		want      string
	}{
		{"answers 500", refusing.URL, true, "delivery_status"},
		{"never answers", hanging.URL, true, "delivery_timeout"},
		{"does not listen", gone.URL, true, "delivery"},
		{"deny-listed", refusing.URL, false, "delivery_blocked"},
		{"scheme not allowed", "ftp://rp.example/logout", true, "delivery_blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := backchannel.NewHTTPDeliverer(200 * time.Millisecond)
			d.AllowLoopbackNetwork = tc.loopback
			err := d.Deliver(context.Background(), backchannel.Target{ClientID: "rp", URL: tc.url}, "token")
			if err == nil {
				t.Fatal("delivery succeeded")
			}
			if got := backchannel.DeliveryStage(err); string(got) != tc.want {
				t.Errorf("DeliveryStage(%v) = %q, want %q", err, got, tc.want)
			}
		})
	}
	for _, err := range []error{errors.New("boom"), fmt.Errorf("wrapped: %w", net.ErrClosed)} {
		if got := backchannel.DeliveryStage(err); got != "delivery" {
			t.Errorf("DeliveryStage(%v) = %q, want delivery", err, got)
		}
	}
}
