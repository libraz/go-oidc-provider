package op

import (
	"bytes"
	"context"
	"log/slog"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// flightClock panics on the goroutine of a shared fetch and nowhere else.
type flightClock struct{}

func (flightClock) Now() time.Time {
	if strings.Contains(string(debug.Stack()), "singleflight.(*Group).doCall") {
		panic("directory row 4711")
	}
	return time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
}

// TestOutboundFetch_PanicReachesTheLogger pins that the logger of the OP gets
// the line of a panic during each shared fetch. The caller gets an error.
func TestOutboundFetch_PanicReachesTheLogger(t *testing.T) {
	t.Parallel()

	const document = "https://rp.example.com/document.json"
	for name, fetch := range map[string]func(context.Context, *config) error{
		"sector document": func(ctx context.Context, cfg *config) error {
			_, err := buildSectorResolver(cfg).Resolve(ctx, document, nil)
			return err
		},
		"client keys": func(ctx context.Context, cfg *config) error {
			_, err := cfg.relyingPartyJWKS().ForConfigured().Fetch(ctx, document)
			return err
		},
		"client metadata document": func(ctx context.Context, cfg *config) error {
			buildClientStore(cfg, scoperegistry.New(nil))
			_, err := cfg.clients.GetClient(ctx, document)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			err := fetch(context.Background(), &config{
				store:  inmem.New(),
				cimd:   &ClientIDMetadataDocuments{},
				clock:  flightClock{},
				logger: slog.New(slog.NewTextHandler(&log, nil)),
			})
			if err == nil {
				t.Error("the fetch succeeded")
			}
			if out := log.String(); strings.Count(out, `unit="remote document: `) != 1 || strings.Contains(out, "4711") {
				t.Errorf("log = %q, want one line about the fetch without the panic text", out)
			}
		})
	}
}
