//go:build testcontainers

package oidcredis_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcredis "github.com/libraz/go-oidc-provider/op/storeadapter/redis"
)

// lossyProxy forwards to a Redis server. Once armed it closes the client's
// connection in place of the next script reply, after the script ran.
type lossyProxy struct {
	addr  string
	armed atomic.Bool
}

func newLossyProxy(t *testing.T, target string) *lossyProxy {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &lossyProxy{addr: ln.Addr().String()}
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(client, target)
		}
	}()
	return p
}

func (p *lossyProxy) serve(client net.Conn, target string) {
	defer func() { _ = client.Close() }()
	server, err := new(net.Dialer).DialContext(context.Background(), "tcp", target)
	if err != nil {
		return
	}
	defer func() { _ = server.Close() }()

	var script atomic.Bool
	go func() {
		defer func() { _ = server.Close() }()
		_ = relay(client, server, func(chunk []byte) bool {
			if bytes.Contains(bytes.ToLower(chunk), []byte("\r\neval")) {
				script.Store(true)
			}
			return true
		})
	}()
	_ = relay(server, client, func(chunk []byte) bool {
		if !script.Swap(false) || bytes.HasPrefix(chunk, []byte("-NOSCRIPT")) {
			return true
		}
		return !p.armed.CompareAndSwap(true, false)
	})
}

// relay copies from src to dst until either fails or forward returns false.
func relay(src io.Reader, dst io.Writer, forward func([]byte) bool) error {
	buf := make([]byte, 64*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if !forward(buf[:n]) {
				return nil
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			return err
		}
	}
}

// TestLostReply_IsNotReadAsAnotherCallersWrite drops the reply to a script
// that already ran. The client sends it again, and the caller must see its
// own success while a separate call is still refused.
func TestLostReply_IsNotReadAsAnotherCallersWrite(t *testing.T) {
	t.Parallel()
	rig := newNonceRig(t)

	for name, build := range lostReplyCases(rig.clock.Now()) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, proxy := newLossyStore(t, rig, name)
			tc := build(st)
			ctx := t.Context()
			if tc.seed != nil {
				if err := tc.seed(ctx); err != nil {
					t.Fatalf("seed: %v", err)
				}
			}
			proxy.armed.Store(true)
			if err := tc.write(ctx); err != nil {
				t.Errorf("write whose reply was lost = %v, want nil", err)
			}
			if proxy.armed.Swap(false) {
				t.Fatal("no reply was dropped")
			}
			if err := tc.write(ctx); !errors.Is(err, tc.again) {
				t.Errorf("second call = %v, want %v", err, tc.again)
			}
		})
	}
}

// newLossyStore returns a store of its own key prefix behind its own proxy.
func newLossyStore(t *testing.T, rig *nonceRig, prefix string) (*oidcredis.Store, *lossyProxy) {
	t.Helper()
	dsn, err := url.Parse(rig.dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	proxy := newLossyProxy(t, dsn.Host)
	dsn.Host = proxy.addr
	st, err := oidcredis.New(t.Context(),
		oidcredis.WithDSN(dsn.String()),
		oidcredis.WithRedisAuth("", rig.pw),
		oidcredis.WithDevModeAllowPlaintext(func(string) {}),
		oidcredis.WithKeyPrefix(prefix+":"),
		oidcredis.WithClock(rig.clock),
	)
	if err != nil {
		t.Fatalf("oidcredis.New: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, proxy
}

type lostReplyCase struct {
	seed  func(context.Context) error
	write func(context.Context) error
	again error
}

// lostReplyCases maps a case name to the writes it makes through a store.
func lostReplyCases(now time.Time) map[string]func(*oidcredis.Store) lostReplyCase {
	later := now.Add(time.Hour)
	interaction := func(id, state string) *store.Interaction {
		return &store.Interaction{ID: id, Step: "login", RawState: []byte(state), ExpiresAt: later}
	}
	saveInteraction := func(st *oidcredis.Store, id string) func(context.Context) error {
		return func(ctx context.Context) error {
			return st.Interactions().Save(ctx, interaction(id, "one"))
		}
	}
	stream := func(id, description string) *store.SSFStream {
		return &store.SSFStream{
			ID: id, ClientID: "client-" + id, Description: description,
			Delivery: store.SSFDelivery{Method: store.SSFDeliveryPoll},
			Status:   store.SSFStreamEnabled, CreatedAt: now, UpdatedAt: now,
		}
	}
	createStream := func(st *oidcredis.Store, id string) func(context.Context) error {
		return func(ctx context.Context) error {
			return st.SSFStreams().Create(ctx, stream(id, ""))
		}
	}
	event := func(jti, streamID string, kind store.SSFEventKind) *store.SSFEvent {
		return &store.SSFEvent{
			JTI: jti, StreamID: streamID, Kind: kind, Delivery: store.SSFDeliveryPoll,
			Claims: []byte(`{}`), NextAttemptAt: now, ExpiresAt: later,
		}
	}
	cas := func(st *oidcredis.Store) store.InteractionStoreCAS {
		c, _ := st.Interactions().(store.InteractionStoreCAS)
		return c
	}
	streamCAS := func(st *oidcredis.Store) store.SSFStreamStoreCAS {
		c, _ := st.SSFStreams().(store.SSFStreamStoreCAS)
		return c
	}
	return map[string]func(*oidcredis.Store) lostReplyCase{
		"ExpiringJTI": func(st *oidcredis.Store) lostReplyCase {
			return lostReplyCase{
				write: func(ctx context.Context) error { return st.ConsumedJTIs().Mark(ctx, "expiring", later) },
				again: store.ErrAlreadyConsumed,
			}
		},
		"PermanentJTI": func(st *oidcredis.Store) lostReplyCase {
			return lostReplyCase{
				write: func(ctx context.Context) error { return st.ConsumedJTIs().Mark(ctx, "permanent", time.Time{}) },
				again: store.ErrAlreadyConsumed,
			}
		},
		"InteractionSwap": func(st *oidcredis.Store) lostReplyCase {
			return lostReplyCase{
				seed: saveInteraction(st, "swap"),
				write: func(ctx context.Context) error {
					return cas(st).CompareAndSwap(ctx, interaction("swap", "one"), interaction("swap", "two"))
				},
				again: store.ErrConflict,
			}
		},
		"InteractionDelete": func(st *oidcredis.Store) lostReplyCase {
			return lostReplyCase{
				seed: saveInteraction(st, "delete"),
				write: func(ctx context.Context) error {
					return cas(st).DeleteIfUnchanged(ctx, interaction("delete", "one"))
				},
				again: store.ErrNotFound,
			}
		},
		"SSFStreamCreate": func(st *oidcredis.Store) lostReplyCase {
			return lostReplyCase{
				write: createStream(st, "create"),
				again: store.ErrConflict,
			}
		},
		"SSFStreamUpdateWithNotice": func(st *oidcredis.Store) lostReplyCase {
			return lostReplyCase{
				seed: createStream(st, "update"),
				write: func(ctx context.Context) error {
					return st.SSFStreams().Update(ctx, stream("update", "changed"),
						event("notice", "update", store.SSFEventKindStreamUpdated))
				},
				again: store.ErrAlreadyExists,
			}
		},
		"SSFStreamSwap": func(st *oidcredis.Store) lostReplyCase {
			return lostReplyCase{
				seed: createStream(st, "stream-swap"),
				write: func(ctx context.Context) error {
					next := stream("stream-swap", "changed")
					next.UpdatedAt = now.Add(time.Second)
					return streamCAS(st).CompareAndSwap(ctx, stream("stream-swap", ""), next, nil)
				},
				again: store.ErrConflict,
			}
		},
		"SSFStreamDelete": func(st *oidcredis.Store) lostReplyCase {
			return lostReplyCase{
				seed:  createStream(st, "remove"),
				write: func(ctx context.Context) error { return st.SSFStreams().Delete(ctx, "remove") },
				again: store.ErrNotFound,
			}
		},
		"SSFEnqueue": func(st *oidcredis.Store) lostReplyCase {
			return lostReplyCase{
				seed: createStream(st, "queue"),
				write: func(ctx context.Context) error {
					return st.SSFEvents().Enqueue(ctx, event("queued", "queue", store.SSFEventKindEvent))
				},
				again: store.ErrAlreadyExists,
			}
		},
	}
}
