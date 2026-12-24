package backchannel_test

import (
	"bytes"
	"context"
	"crypto"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// panicText is what the callbacks below panic with. No record may repeat it.
const panicText = "directory row 4711"

// panickingSigner panics on its first call only.
type panickingSigner struct {
	crypto.Signer
	calls atomic.Int32
}

func (s *panickingSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.calls.Add(1) == 1 {
		panic(panicText)
	}
	return s.Signer.Sign(rand, digest, opts)
}

// panickingError is a transport error that panics when it is asked about.
type panickingError struct{ error }

func (panickingError) Timeout() bool   { panic(panicText) }
func (panickingError) Temporary() bool { return false }

type panickingClock struct{}

func (panickingClock) Now() time.Time { panic(panicText) }

type panickingClients struct {
	store.ClientStore
	id string
}

func (s panickingClients) GetClient(ctx context.Context, id string) (*store.Client, error) {
	if id == s.id {
		panic(panicText)
	}
	return s.ClientStore.GetClient(ctx, id)
}

type panickingAudience struct{ store.GrantClientLister }

func (panickingAudience) ListClientIDsBySubject(context.Context, string, string, int) (store.GrantClientPage, error) {
	panic(panicText)
}

// TestCoordinator_PanicCostsOneTarget panics in each callback a detached
// fan-out runs. The other relying party still gets its token, and the one that
// does not is recorded like one lost to an error.
func TestCoordinator_PanicCostsOneTarget(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		change func(*backchannel.Config)
		told   int
		stage  string
	}{
		"subject projector": {func(c *backchannel.Config) {
			c.SubjectProjector = func(_ context.Context, raw string, client *store.Client) (string, error) {
				if client.ID == "rp-a" {
					panic(panicText)
				}
				return raw, nil
			}
		}, 1, "subject_projection"},
		"client store": {func(c *backchannel.Config) {
			c.Clients = panickingClients{c.Clients, "rp-a"}
		}, 1, "client_lookup"},
		"signer": {func(c *backchannel.Config) {
			c.Signing.Signer = &panickingSigner{Signer: c.Signing.Signer}
		}, 1, "logout_token_sign"},
		"delivery": {func(c *backchannel.Config) {
			next := c.Deliverer
			c.Deliverer = backchannel.DelivererFunc(func(ctx context.Context, target backchannel.Target, token string) error {
				if target.ClientID == "rp-a" {
					panic(panicText)
				}
				return next.Deliver(ctx, target, token)
			})
		}, 1, "delivery"},
		"error of the delivery": {func(c *backchannel.Config) {
			next := c.Deliverer
			c.Deliverer = backchannel.DelivererFunc(func(ctx context.Context, target backchannel.Target, token string) error {
				if target.ClientID == "rp-a" {
					return panickingError{io.ErrUnexpectedEOF}
				}
				return next.Deliver(ctx, target, token)
			})
		}, 1, "delivery"},
		"clock": {func(c *backchannel.Config) {
			c.Clock = panickingClock{}
		}, 0, "target_resolution"},
		"grant store": {func(c *backchannel.Config) {
			c.Grants = panickingAudience{c.Grants}
		}, 0, "grant_lookup"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var told atomic.Int32
			var log bytes.Buffer
			rec := &recordingEmitter{}
			coord := newPanicFixture(t, rec, &told, func(c *backchannel.Config) {
				c.Logger = slog.New(slog.NewTextHandler(&log, nil))
				tc.change(c)
			})
			coord.NotifyDetached(context.Background(), backchannel.Notice{Subject: "user", SessionID: "sid"})
			drain(t, coord)

			if got := int(told.Load()); got != tc.told {
				t.Errorf("%d relying parties were told, want %d", got, tc.told)
			}
			recorded := false
			for _, ev := range rec.snapshot() {
				if ev.Cause == nil {
					continue
				}
				if ev.Extras["failure_stage"] == tc.stage {
					recorded = true
					assertFailedStage(t, ev.Extras, tc.stage)
				}
				if text := ev.Cause.Error(); strings.Contains(text, "4711") || !strings.Contains(text, "string") {
					t.Errorf("cause = %q, want the type of the panic value and not its text", text)
				}
			}
			if !recorded {
				t.Errorf("no failure of stage %q is recorded: %+v", tc.stage, rec.snapshot())
			}
			if line := log.String(); strings.Count(line, "\n") != 1 || strings.Contains(line, "4711") {
				t.Errorf("log = %q, want one line without the panic text", line)
			}
		})
	}
}

// TestNotifyClientDeleted_PanicCostsOneSubject panics in the projection of one
// subject of a deleted client.
func TestNotifyClientDeleted_PanicCostsOneSubject(t *testing.T) {
	t.Parallel()

	var told atomic.Int32
	rec := &recordingEmitter{}
	coord := newPanicFixture(t, rec, &told, func(c *backchannel.Config) {
		c.SubjectProjector = func(_ context.Context, raw string, _ *store.Client) (string, error) {
			if raw == "a" {
				panic(panicText)
			}
			return raw, nil
		}
	})
	sent, err := coord.NotifyClientDeleted(context.Background(), backchannel.ClientDeletionSnapshot{
		Client:   &store.Client{ID: "rp-a", BackchannelLogoutURI: "https://rp-a.example/logout"},
		Subjects: []string{"a", "b", "c"},
	})
	if err != nil || sent != 2 || told.Load() != 2 {
		t.Errorf("sent = %d, delivered = %d, err = %v; want 2 tokens", sent, told.Load(), err)
	}
	if ev := findEvent(rec.snapshot(), "logout.back_channel.failed"); ev == nil {
		t.Error("the subject that was not projected is not recorded")
	} else {
		assertFailedStage(t, ev.Extras, "subject_projection")
	}
}

// newPanicFixture returns a coordinator with two relying parties, whose
// deliveries told counts.
func newPanicFixture(t *testing.T, emitter audit.Emitter, told *atomic.Int32, change func(*backchannel.Config)) *backchannel.Coordinator {
	t.Helper()
	_, sk := mustKey(t)
	st := inmem.New()
	seedTarget(t, st, "rp-a", "https://rp-a.example/logout")
	seedTarget(t, st, "rp-b", "https://rp-b.example/logout")
	cfg := backchannel.Config{
		Issuer:  "https://op.example.com",
		Signing: sk,
		Clients: st.Clients(),
		Grants:  st.Grants().(store.GrantClientLister),
		Deliverer: backchannel.DelivererFunc(func(context.Context, backchannel.Target, string) error {
			told.Add(1)
			return nil
		}),
		Emitter:                 emitter,
		Clock:                   fixedClock(time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)),
		MaxConcurrentDeliveries: 1,
	}
	change(&cfg)
	coord, err := backchannel.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	return coord
}
