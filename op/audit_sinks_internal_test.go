package op

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/metrics"
)

// TestAuditSinks_CounterPanicReachesTheOperationalLog: a failure of the
// counters is reported on the logger of [WithLogger].
func TestAuditSinks_CounterPanicReachesTheOperationalLog(t *testing.T) {
	t.Parallel()

	var operational bytes.Buffer
	cfg := &config{
		logger: slog.New(slog.NewTextHandler(&operational, nil)),
		// A collector without its counters fails on the first update.
		metricsCollector: &metrics.Collector{},
	}
	cfg.applyDefaults()
	cfg.auditSinks().Emit(t.Context(), audit.Event{Name: "token.refreshed"})

	if log := operational.String(); !strings.Contains(log, "panic_type=runtime.errorString") {
		t.Errorf("operational log = %q, want the report of the panic", log)
	}
}
