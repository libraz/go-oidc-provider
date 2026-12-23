package idtokenhint_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/idtokenhint"
)

// TestVerify_ReadsClaimsByExactName: the hint names the user and client a
// logout or authorization acts on, so its members are neither case-folded
// nor taken from a repeated one.
func TestVerify_ReadsClaimsByExactName(t *testing.T) {
	t.Parallel()
	set, entry := hintKeys(t)

	folded := signRawPayload(t, entry, hintKID, []byte(
		`{"iss":"`+hintIssuer+`","sub":"`+hintSubject+`","aud":"`+hintClientID+`","SUB":"victim","AZP":"victim"}`,
	))
	got, err := idtokenhint.Verify(context.Background(), set, hintIssuer, folded)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Subject != hintSubject || got.AZP != "" {
		t.Errorf("sub=%q azp=%q want %q and none", got.Subject, got.AZP, hintSubject)
	}

	repeated := signRawPayload(t, entry, hintKID, []byte(
		`{"iss":"`+hintIssuer+`","sub":"`+hintSubject+`","aud":"`+hintClientID+`","sub":"victim"}`,
	))
	if _, err := idtokenhint.Verify(context.Background(), set, hintIssuer, repeated); !errors.Is(err, idtokenhint.ErrMalformed) {
		t.Errorf("repeated sub: err=%v want %v", err, idtokenhint.ErrMalformed)
	}
}
