package op

import (
	"context"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/sector"
	"github.com/libraz/go-oidc-provider/op/store"
)

// reportUnprovenSector emits audit.TokenPairwiseSectorUnproven the first time
// a "sub" is derived for a pairwise client whose stored metadata registration
// would refuse.
func (c *config) reportUnprovenSector(ctx context.Context, client *store.Client) {
	if client == nil || client.SubjectType != store.SubjectModePairwise ||
		sector.Proven(client.SectorIdentifierURI, client.RedirectURIs) == nil {
		return
	}
	if _, seen := c.unprovenSectorsReported.LoadOrStore(client.ID, struct{}{}); seen {
		return
	}
	extras := map[string]any{}
	if host, err := sector.Of(client.SectorIdentifierURI, client.RedirectURIs); err == nil {
		extras["sector"] = host
	}
	c.baseAuditEmitter().Emit(ctx, audit.Event{
		Name:     string(auditevent.AuditTokenPairwiseSectorUnproven),
		Level:    audit.LevelWarn,
		Message:  "pairwise sector rests on a redirect_uri that proves no control of its host",
		ClientID: client.ID,
		Extras:   extras,
	})
}
