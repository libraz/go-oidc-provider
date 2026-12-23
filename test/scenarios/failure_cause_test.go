package scenarios_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
)

// TestFailureCause_ReachesNoAuditSink fails a store call and looks for its
// error in everything an embedder can receive an event through: the audit
// logger's records, read through their values and encoded, and the metrics.
func TestFailureCause_ReachesNoAuditSink(t *testing.T) {
	t.Parallel()

	registry := prometheus.NewRegistry()
	f := newServerErrorFixture(t, op.WithPrometheus(registry),
		op.WithFeature(feature.Revoke), op.WithAccessTokenFormat(op.AccessTokenFormatOpaque))
	f.faults.arm("opaque.find", errors.New(storeFaultText))
	resp := f.post(t, "/revoke", url.Values{"token": {"unknown-token"}}, nil)
	defer resp.Body.Close()

	if got := f.events.EventsByName(string(audit.EndpointServerError)); len(got) != 1 {
		t.Fatalf("%d %s events, want 1", len(got), audit.EndpointServerError)
	}
	for _, ev := range f.events.Events() {
		for _, attr := range ev.Attrs {
			requireNoCause(t, ev.Name, attr.Value)
		}
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, family := range families {
		if strings.Contains(family.String(), storeFaultText) {
			t.Errorf("metric %s repeats the store's error", family.GetName())
		}
	}
}

func requireNoCause(t *testing.T, event string, value slog.Value) {
	t.Helper()
	value = value.Resolve()
	if value.Kind() == slog.KindGroup {
		for _, attr := range value.Group() {
			requireNoCause(t, event, attr.Value)
		}
		return
	}
	raw := value.Any()
	if err, ok := raw.(error); ok {
		t.Errorf("%s carries an error value: %v", event, err)
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		t.Errorf("%s: encode %#v: %v", event, raw, err)
	}
	for _, text := range []string{fmt.Sprintf("%#v %+v", raw, raw), string(encoded)} {
		if strings.Contains(text, storeFaultText) {
			t.Errorf("%s repeats the store's error: %s", event, text)
		}
	}
}
