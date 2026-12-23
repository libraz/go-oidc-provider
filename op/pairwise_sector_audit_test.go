package op //nolint:testpackage // drives the package-private subject projector.

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestSubjectProjector_ReportsUnprovenSector names a stored pairwise client
// once when registration would refuse its redirect URIs as a sector, and
// leaves the sub it is issued alone.
func TestSubjectProjector_ReportsUnprovenSector(t *testing.T) {
	t.Parallel()

	const user = "user-internal-42"
	https := []string{"https://victim.example/cb"}
	for name, tc := range map[string]struct {
		client  store.Client
		reports bool
	}{
		"private-use scheme with an authority": {store.Client{RedirectURIs: []string{"com.example.app://victim.example/cb"}}, true},
		"private-use scheme beside https":      {store.Client{RedirectURIs: []string{"com.example.app:/cb", https[0]}}, true},
		"http":                                 {store.Client{RedirectURIs: []string{"http://victim.example/cb"}}, true},
		"https on one host":                    {store.Client{RedirectURIs: https}, false},
		"sector_identifier_uri": {store.Client{
			RedirectURIs: []string{"com.example.app:/cb"}, SectorIdentifierURI: "https://victim.example/sector.json",
		}, false},
		"public client": {store.Client{SubjectType: "public", RedirectURIs: []string{"http://127.0.0.1/cb"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			cfg := &config{
				pairwiseSalt:     projectorSalt(),
				subjectGenerator: newPairwiseGeneratorFromSalt(projectorSalt()),
				auditLogger:      slog.New(slog.NewJSONHandler(&log, nil)),
			}
			client := tc.client
			client.ID = "stored-client"
			if client.SubjectType == "" {
				client.SubjectType = store.SubjectModePairwise
			}
			var sub string
			// The endpoints hold separate projectors over one config.
			for range 2 {
				got, err := buildSubjectProjector(cfg)(context.Background(), user, &client)
				if err != nil {
					t.Fatalf("project: %v", err)
				}
				sub = got
			}

			lines := strings.Split(strings.TrimSpace(log.String()), "\n")
			if !tc.reports {
				if log.Len() != 0 {
					t.Errorf("unexpected event: %s", log.String())
				}
				return
			}
			if len(lines) != 1 {
				t.Fatalf("got %d events, want 1: %s", len(lines), log.String())
			}
			var record map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if record["level"] != "WARN" || !strings.Contains(lines[0], string(audit.TokenPairwiseSectorUnproven)) ||
				!strings.Contains(lines[0], client.ID) || !strings.Contains(lines[0], `"victim.example"`) {
				t.Errorf("event = %s", lines[0])
			}
			if strings.Contains(lines[0], sub) || strings.Contains(lines[0], user) {
				t.Errorf("event carries a subject: %s", lines[0])
			}
			if want, err := buildSubjectProjector(cfg)(context.Background(), user, &store.Client{
				ID: "site", SubjectType: store.SubjectModePairwise, RedirectURIs: https,
			}); err != nil || sub != want {
				t.Errorf("sub = %q, want %q unchanged (err %v)", sub, want, err)
			}
		})
	}
}
