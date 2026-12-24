package scenarios_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// armedGenerator panics for one client once armed.
type armedGenerator struct {
	armed    *atomic.Bool
	clientID string
}

func (g armedGenerator) Generate(_ context.Context, in op.SubjectGeneratorInput) (op.Subject, error) {
	if g.armed.Load() && in.Client != nil && in.Client.ID == g.clientID {
		panic("directory row 4711")
	}
	return op.Subject(in.InternalUserID), nil
}

// armedHandler is an audit log handler that panics once armed.
type armedHandler struct {
	slog.Handler
	armed *atomic.Bool
}

func (h armedHandler) Handle(ctx context.Context, r slog.Record) error {
	if h.armed.Load() {
		panic("directory row 4711")
	}
	return h.Handler.Handle(ctx, r)
}

// TestBackchannelLogout_PanickingGeneratorCostsOneClient ends a session two
// clients share while the embedder's generator panics for one of them, with a
// working audit log and with one that panics too. The other client still gets
// its Logout Token, and the OP's logger names the panic.
func TestBackchannelLogout_PanickingGeneratorCostsOneClient(t *testing.T) {
	t.Parallel()

	for name, auditPanics := range map[string]bool{"audit log works": false, "audit log panics": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			const brokenID, healthyID = "rp-bcl-panic-a", "rp-bcl-panic-b"
			var generator, auditLog atomic.Bool
			var log bytes.Buffer
			tk := testkit.NewProvider(t, testkit.WithOptions(
				op.WithAllowInsecureOutboundForDev(op.OutboundBackchannel),
				op.WithSubjectGenerator(armedGenerator{&generator, brokenID}),
				op.WithAuditLogger(slog.New(armedHandler{slog.NewTextHandler(io.Discard, nil), &auditLog})),
				op.WithLogger(slog.New(slog.NewTextHandler(&log, nil))),
			))
			broken, healthy := newBCLStubRP(t, http.StatusOK), newBCLStubRP(t, http.StatusOK)
			browser := newBCLBrowser(t, tk)
			var hint string
			for id, rp := range map[string]*bclStubRP{brokenID: broken, healthyID: healthy} {
				redirectURI := "https://" + id + ".testkit.invalid/callback"
				registerBCLClient(t, tk, id, redirectURI, rp.uri())
				if token := establishBCLGrant(t, tk, browser, id, redirectURI); id == healthyID {
					hint = token
				}
			}
			generator.Store(true)
			auditLog.Store(auditPanics)
			endSessionAndDrain(t, tk, browser, hint)

			if b, h := len(broken.received()), len(healthy.received()); b != 0 || h != 1 {
				t.Errorf("logout tokens = %d and %d, want none for the client whose sub panics and one for the other", b, h)
			}
			if out := log.String(); !strings.Contains(out, `unit="back-channel logout: subject projection" panic_type=string`) || strings.Contains(out, "4711") {
				t.Errorf("log = %q, want the line of the panic without its text", out)
			}
			if n := strings.Count(log.String(), "level=ERROR"); !auditPanics && n != 1 {
				t.Errorf("%d ERROR lines for one panic, want 1: %s", n, log.String())
			}
		})
	}
}
