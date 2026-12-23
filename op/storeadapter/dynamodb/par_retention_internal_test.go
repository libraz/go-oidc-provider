package oidcdynamo

import (
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestParItem_TTLOutlivesTheRequestURI pins that DynamoDB may reclaim a
// pushed request only once every login that presented it in time is over,
// while the expiry Find reads stays the record's own.
func TestParItem_TTLOutlivesTheRequestURI(t *testing.T) {
	t.Parallel()
	expires := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)
	entry, err := parItem(&store.PushedAuthRequest{URI: "urn:x", ClientID: "c", ExpiresAt: expires})
	if err != nil {
		t.Fatalf("parItem: %v", err)
	}
	if got := readN(entry, attrTTL); got != expires.Add(24*time.Hour).Unix() {
		t.Errorf("TTL = %d, want a day past the expiry %d", got, expires.Unix())
	}
	if got := readN(entry, attrExpiresAt); got == 0 || got == readN(entry, attrTTL) {
		t.Errorf("stored expiry = %d, want the record's own", got)
	}

	unexpiring, err := parItem(&store.PushedAuthRequest{URI: "urn:y", ClientID: "c"})
	if err != nil {
		t.Fatalf("parItem: %v", err)
	}
	if _, ok := unexpiring[attrTTL]; ok {
		t.Error("a request without an expiry carries a TTL")
	}
}
