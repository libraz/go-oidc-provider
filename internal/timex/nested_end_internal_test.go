package timex

import (
	"testing"
	"time"
)

// The two ends of a tie are told apart by their location.
func TestNestedEnd(t *testing.T) {
	t.Parallel()
	outer := SystemClock.Now()
	own := time.FixedZone("own", 3600)
	for name, tc := range map[string]struct{ own, want time.Time }{
		"own ends first":   {outer.Add(-1).In(own), outer.Add(-1).In(own)},
		"both end at once": {outer.In(own), outer},
		"outer ends first": {outer.Add(1).In(own), outer},
	} {
		if got := nestedEnd(outer, tc.own); got != tc.want { //nolint:revive // the location counts, which Equal ignores.
			t.Errorf("%s: end = %v, want %v", name, got, tc.want)
		}
	}
}
