package ssf

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A receiver chooses the state of a verification event, and the event is
// queued in stores that limit the size of a record, so the claims take about
// the bytes the receiver sent.
func TestSET_BuildClaimsDoesNotEscapeHTML(t *testing.T) {
	t.Parallel()
	state := strings.Repeat("<>&", 1000)
	b, err := BuildClaims(Claims{
		Issuer: "https://op.example.com", Audience: "rx", IssuedAt: time.Unix(1, 0), JTI: "j",
		SubjectID: StreamSubject("s"), Event: EventVerification, Payload: map[string]any{"state": state},
	})
	if err != nil {
		t.Fatalf("BuildClaims: %v", err)
	}
	if len(b) > len(state)+500 {
		t.Errorf("claims are %d bytes for a state of %d", len(b), len(state))
	}
	if b[len(b)-1] != '}' {
		t.Errorf("claims end in %q, want the closing brace", b[len(b)-1])
	}
	var got struct {
		Events map[EventType]struct {
			State string `json:"state"`
		} `json:"events"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Events[EventVerification].State != state {
		t.Error("the state does not survive the encoding")
	}
}
