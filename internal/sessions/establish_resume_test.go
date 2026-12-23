package sessions_test

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestManager_EstablishResumesAfterTouch pins that a resumed establishment
// converges on its session after a later request slid the idle expiry.
func TestManager_EstablishResumesAfterTouch(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	cur := now
	clock := func() time.Time { return cur }
	manager, err := sessions.NewManager(sessions.Config{
		Codec: newSessionCodec(t),
		Store: newSessionStore(t, inmem.WithClock(clockFunc(clock))),
		Clock: clock,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ctx := context.Background()
	plan, err := manager.PlanEstablishment(ctx, sessions.EstablishPlan{
		Login:                sessions.Login{Subject: "user-1", AuthTime: now, AMR: []string{"pwd"}},
		StableSessionID:      "stable-session",
		StableChooserGroupID: "stable-group",
		Now:                  now,
	})
	if err != nil {
		t.Fatalf("PlanEstablishment: %v", err)
	}
	if _, err := manager.Establish(ctx, plan); err != nil {
		t.Fatalf("Establish: %v", err)
	}
	cur = now.Add(time.Minute)
	if err := manager.Touch(ctx, "stable-session"); err != nil {
		t.Fatalf("Touch: %v", err)
	}
	if _, err := manager.Establish(ctx, plan); err != nil {
		t.Fatalf("resumed Establish: %v", err)
	}

	plan.Record.Subject = "user-2"
	if _, err := manager.Establish(ctx, plan); err == nil {
		t.Fatal("Establish accepted another subject under the same session ID")
	}
}
