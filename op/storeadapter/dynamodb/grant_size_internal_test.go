package oidcdynamo

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/claimsconsent"
	"github.com/libraz/go-oidc-provider/op/store"
)

// LargestGrants returns the largest grants the limits of the authorization
// endpoint admit, by the kind of text in them: the approved names
// and the authorization_details share one limit, beside a claims request and a
// scope list as long as one request carries.
func LargestGrants(tb testing.TB) map[string]*store.Grant {
	tb.Helper()
	const claimsBytes, scopeBytes, detailsBytes = 16 << 10, 64 << 10, 1 << 10
	out := map[string]*store.Grant{}
	for kind, unit := range map[string]string{
		"plain": "x", "quote": `"`, "angle bracket": "<", "multi-byte": "認", "line separator": "\u2028",
	} {
		written, err := json.Marshal(unit)
		if err != nil {
			tb.Fatal(err)
		}
		details := make([]map[string]any, 300)
		for i := range details {
			value := strings.Repeat(unit, detailsBytes/(len(written)-len(`""`)))
			details[i] = map[string]any{"type": "t", "n": json.Number(strconv.Itoa(i)), "v": value}
		}
		for _, perName := range []int{1, 1024, claimsBytes - 100} {
			var approved []string
			var request *authorize.ClaimsRequest
			for round := range 4 {
				request = largestClaimsRequest(tb, unit, perName, round, claimsBytes)
				rule := claimsconsent.Rule{}
				approved, _ = rule.Amend(approved, nil, nil, rule.Named(request, nil))
			}
			kept, _ := authorizationdetails.TrimToGrantLimit(details, claimsconsent.Size(approved),
				func(map[string]any) bool { return false })
			out[fmt.Sprintf("%s, %d bytes a name", kind, perName)] = &store.Grant{
				ID: strings.Repeat("g", 43), Subject: strings.Repeat("s", 255), ClientID: strings.Repeat("c", 255),
				Scope:                strings.Split(strings.Repeat("s ", scopeBytes/4), " "),
				Claims:               authorize.EncodeGrantClaims(nil, request, approved),
				AuthorizationDetails: kept,
				CreatedAt:            time.Unix(1, 0).UTC(), UpdatedAt: time.Unix(1, 0).UTC(),
			}
		}
	}
	return out
}

// largestClaimsRequest fills a claims parameter with names of about perName
// bytes that differ between rounds.
func largestClaimsRequest(tb testing.TB, unit string, perName, round, limit int) *authorize.ClaimsRequest {
	tb.Helper()
	written, err := json.Marshal(unit)
	if err != nil {
		tb.Fatal(err)
	}
	// Raw text is the shortest spelling of all but the quote.
	spelled := unit
	if unit == `"` {
		spelled = strings.Trim(string(written), " ")
		spelled = spelled[1 : len(spelled)-1]
	}
	body := strings.Repeat(spelled, max(1, perName/len(spelled)))
	var b strings.Builder
	b.WriteString(`{"userinfo":{`)
	for i := 0; ; i++ {
		entry := fmt.Sprintf(`"%d_%d%s":null`, round, i, body)
		if b.Len()+len(entry)+len(`,}}`) > limit {
			break
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(entry)
	}
	b.WriteString(`}}`)
	req, err := authorize.ParseClaimsRequest(b.String())
	if err != nil || len(req.UserInfo) == 0 {
		tb.Fatalf("ParseClaimsRequest(%d bytes) = %v names, %v", b.Len(), len(req.UserInfo), err)
	}
	return req
}

// The limits of the authorization endpoint together leave room in one item.
func TestGrantItem_LargestGrantsFit(t *testing.T) {
	t.Parallel()
	const margin = 16 << 10
	for name, grant := range LargestGrants(t) {
		entry, err := grantItem(grant)
		if err != nil {
			t.Fatalf("%s: grantItem: %v", name, err)
		}
		got := itemBytes(t, entry)
		t.Logf("%s: item %d bytes, margin %d", name, got, maxItemBytes-got)
		if got > maxItemBytes-margin {
			t.Errorf("%s: item is %d bytes, want %d below the limit of %d", name, got, margin, maxItemBytes)
		}
	}
}
