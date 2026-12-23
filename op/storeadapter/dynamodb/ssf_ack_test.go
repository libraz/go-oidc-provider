//go:build testcontainers

package oidcdynamo_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
)

// A receiver may acknowledge any string. One longer than a DynamoDB key names
// no queued event, and must not keep the event listed beside it queued.
func TestSSFAck_IgnoresAnOverlongJTI(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newPasswordUpdaterStore(t, "ssfack_")
	at := contract.Reference
	if err := s.SSFEvents().Enqueue(ctx, &store.SSFEvent{
		JTI: "queued", StreamID: "stream", Kind: store.SSFEventKindEvent, Delivery: store.SSFDeliveryPoll,
		Claims: []byte(`{}`), NextAttemptAt: at, ExpiresAt: at.AddDate(1, 0, 0),
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	jtis := []string{strings.Repeat("j", 1022), strings.Repeat("j", 3000), "queued"}
	if err := s.SSFEvents().Ack(ctx, "stream", jtis); err != nil {
		t.Fatalf("Ack: %v", err)
	}
	if left, _, err := s.SSFEvents().Pending(ctx, "stream", 10); err != nil || len(left) != 0 {
		t.Errorf("Pending = %d events, %v, want the acknowledged one gone", len(left), err)
	}
}
