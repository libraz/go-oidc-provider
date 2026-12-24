package refresh_test

import (
	"context"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/grants/refresh"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// nilRefreshTokens answers every lookup with neither a record nor an error.
type nilRefreshTokens struct{ store.RefreshTokenStore }

func (nilRefreshTokens) Find(context.Context, string) (*store.RefreshToken, error) {
	return nil, nil //nolint:nilnil // the contract breach under test.
}

// TestRevokeReplayedChain_NilRecordIsAbsent runs the cascade of a replay whose
// record the store answers with nil. It is reported like one of a record that
// is gone.
func TestRevokeReplayedChain_NilRecordIsAbsent(t *testing.T) {
	t.Parallel()

	run := func(tokens store.RefreshTokenStore) []string {
		events := &recordingEmitter{}
		exchanger, err := refresh.NewExchanger(refresh.ExchangerConfig{Store: tokens, Audit: events, DeferReplayCascade: true})
		if err != nil {
			t.Fatalf("NewExchanger: %v", err)
		}
		if chain := exchanger.RevokeReplayedChain(t.Context(), "replayed"); chain != (refresh.ReplayedChain{}) {
			t.Errorf("chain = %+v, want none", chain)
		}
		raised := events.snapshot()
		names := make([]string, 0, len(raised))
		for _, ev := range raised {
			names = append(names, ev.Name)
		}
		return names
	}
	absent := inmem.New().RefreshTokens()
	want, got := run(absent), run(nilRefreshTokens{absent})
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}
