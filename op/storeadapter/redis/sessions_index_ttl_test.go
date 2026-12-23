//go:build testcontainers

//nolint:testpackage // reads the expiry of the unexported index keys.
package oidcredis

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	redismod "github.com/testcontainers/testcontainers-go/modules/redis"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestSessionStore_Save_IndexesOutliveTheSession compares absolute expiry
// times on the server: an index that expires a moment before a session it
// lists hides that session from DeleteBySubject and ListByChooserGroup.
func TestSessionStore_Save_IndexesOutliveTheSession(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	const authPassword = "ofcs-test-pw" //nolint:gosec // ephemeral test container.
	ctr, err := redismod.Run(ctx, chooserGroupTTLRedisImage,
		testcontainers.WithCmdArgs("--requirepass", authPassword),
		testcontainers.WithWaitStrategy(
			wait.ForLog("Ready to accept connections").WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		if os.Getenv("RELEASE_CONTRACT_REQUIRED") == "1" {
			t.Fatalf("redis container unavailable: %v", err)
		}
		t.Skipf("redis container unavailable (Docker not running?): %v", err)
	}
	t.Cleanup(func() { _ = ctr.Terminate(context.Background()) })
	endpoint, err := ctr.Endpoint(ctx, "")
	if err != nil {
		t.Fatalf("Endpoint: %v", err)
	}
	s, err := New(ctx,
		WithDSN(fmt.Sprintf("redis://:%s@%s/0", authPassword, endpoint)),
		WithRedisAuth("", authPassword),
		WithDevModeAllowPlaintext(func(string) {}),
		WithKeyPrefix("index-ttl-test:"),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	expiry := func(key string) time.Duration {
		t.Helper()
		at, err := s.client.PExpireTime(ctx, key).Result()
		if err != nil || at <= 0 {
			t.Fatalf("PEXPIRETIME %s = %v, %v", key, at, err)
		}
		return at
	}
	// The second session extends indexes that already have a TTL.
	for i, ttl := range []time.Duration{90*time.Second + 900*time.Millisecond, 150*time.Second + 900*time.Millisecond} {
		now := s.clock.Now()
		sess := &store.Session{
			ID: fmt.Sprintf("s-%d", i), Subject: "sub", ChooserGroupID: "cg",
			AuthTime: now, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(ttl),
		}
		if err := s.Sessions().Save(ctx, sess); err != nil {
			t.Fatalf("Save %s: %v", sess.ID, err)
		}
		session := expiry(s.sessionsImpl.sessionKey(sess.ID))
		for name, key := range map[string]string{
			"subject index":       s.sessionsImpl.subjectKey("sub"),
			"chooser-group index": s.sessionsImpl.chooserGroupKey("cg"),
		} {
			if index := expiry(key); index < session {
				t.Errorf("%s expires %v before session %s", name, session-index, sess.ID)
			}
		}
	}
}
