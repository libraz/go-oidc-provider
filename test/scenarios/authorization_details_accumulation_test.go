package scenarios_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// rarPayment is one authorization_details element; note pads it.
func rarPayment(n int, note string) map[string]any {
	return map[string]any{"type": rarType, "actions": []any{"pay"}, "id": fmt.Sprintf("p-%d", n), "note": note}
}

// TestAuthorizationDetails_LaterAuthorizationsAndAnEarlierToken: requests with
// other details leave the details of an earlier authorization alone, however
// many there are, until the grant would hold more than 256 KiB of them. The
// oldest go then, and an audit event says so.
func TestAuthorizationDetails_LaterAuthorizationsAndAnEarlierToken(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		others, noteBytes int
		dropped           bool
	}{
		"33 payments":              {others: 32, noteBytes: 1},
		"several hundred payments": {others: 500, noteBytes: 1},
		"more than the grant fits": {others: 270, noteBytes: 1000, dropped: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			note := strings.Repeat("x", tc.noteBytes)
			payment := func(n int) string {
				b, err := json.Marshal([]any{rarPayment(n, note)})
				if err != nil {
					t.Fatalf("Marshal: %v", err)
				}
				return string(b)
			}
			capture := scenariokit.NewAuditCapture()
			tk := rarProvider(t, op.WithAuditLogger(capture.Logger()))
			flow, pkce := rarAuthorize(t, tk, payment(0))
			tok := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
				Code: flow.Code, RedirectURI: rarCallback, Verifier: pkce.Verifier,
				ClientID: rarClientID, ClientSecret: rarSecret,
			})
			if tok.StatusCode != http.StatusOK {
				t.Fatalf("/token status = %d, body = %v", tok.StatusCode, tok.Raw)
			}

			ctx := context.Background()
			findGrant := func() *store.Grant {
				g, err := tk.Store.Grants().FindBySubjectClient(ctx, scenariokit.DefaultSubject, rarClientID)
				if err != nil {
					t.Fatalf("FindBySubjectClient: %v", err)
				}
				return g
			}
			// All but the last go straight to the store; the last is a request.
			seeded := findGrant()
			for n := 1; n < tc.others; n++ {
				seeded.AuthorizationDetails = append(seeded.AuthorizationDetails, rarPayment(n, note))
			}
			if err := tk.Store.Grants().Save(ctx, seeded); err != nil {
				t.Fatalf("Save: %v", err)
			}
			if later, _ := rarAuthorize(t, tk, payment(tc.others)); later.Code == "" {
				t.Fatalf("payment %d was refused: %+v", tc.others, later)
			}

			grant := findGrant()
			lost := tc.others + 1 - len(grant.AuthorizationDetails)
			if (lost > 0) != tc.dropped {
				t.Errorf("the grant lost %d elements, want any lost = %t", lost, tc.dropped)
			}
			events := capture.EventsByName("consent.details_dropped")
			if tc.dropped {
				if len(events) != 1 {
					t.Fatalf("%d consent.details_dropped events, want 1", len(events))
				}
				if got := fmt.Sprint(events[0].Attrs); !strings.Contains(got, fmt.Sprintf("dropped=%d", lost)) ||
					!strings.Contains(got, "grant_id="+grant.ID) {
					t.Errorf("event carries %s, want dropped=%d and grant_id=%s", got, lost, grant.ID)
				}
			} else if len(events) != 0 {
				t.Errorf("consent.details_dropped fired %d times with nothing dropped", len(events))
			}

			want := []string{"p-0"}
			if tc.dropped {
				want = []string{}
			}
			if got := rarIDs(rarRefresh(t, tk, tok.RefreshToken)["authorization_details"]); !slices.Equal(got, want) {
				t.Errorf("the first authorization's refresh carries %v, want %v", got, want)
			}
		})
	}
}
