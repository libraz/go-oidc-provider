package authn_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// completeFactors runs a chain of one factor per result, each completing
// with that result, and returns the state after the last submission.
func completeFactors(t *testing.T, st authn.State, results ...interaction.Result) (authn.State, error) {
	t.Helper()
	types := []op.FactorType{op.FactorPassword, op.FactorTOTP}
	auths := make([]op.Authenticator, len(results))
	for i, res := range results {
		a := successAuth(types[i], op.AAL1, "pwd", "")
		a.continueFn = func(context.Context, op.ContinueInput) (interaction.Step, error) {
			return interaction.Step{Result: &res}, nil
		}
		auths[i] = a
	}
	o, err := authn.New(authn.Config{LoginFlow: chainFlow(t, auths...), StateRefSigner: newSigner(t)})
	if err != nil {
		t.Fatal(err)
	}
	st, step, err := o.Tick(context.Background(), st, authn.Input{Now: fakeNow()})
	for range results {
		if err != nil || step.Prompt == nil {
			t.Fatalf("no prompt to answer: %+v %v", step, err)
		}
		if st, step, err = submitValues(o, st, step.Prompt, map[string]string{"password": "x"}); err != nil {
			return st, err
		}
	}
	return st, nil
}

// TestFactorResult_PrimaryMustNameTheUser pins that an identifying factor
// handed no subject has to name one: a session whose user must
// re-authenticate does not lend its subject to a result naming nobody.
func TestFactorResult_PrimaryMustNameTheUser(t *testing.T) {
	t.Parallel()
	picked := reauthState()
	picked.ChooserBoundSubject = true
	for name, tc := range map[string]struct {
		st      authn.State
		wantErr error
	}{
		"no session":              {initialState(), authn.ErrInvalidStep},
		"session must reauth":     {reauthState(), authn.ErrInvalidStep},
		"account already decided": {picked, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := completeFactors(t, tc.st, interaction.Result{AuthTime: fakeNow()})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil && len(got.Factors) != 0 {
				t.Errorf("Factors = %+v, want none credited to %q", got.Factors, got.Subject)
			}
		})
	}
}

// TestFactorResult_AuthTimeBounds pins the range a factor may report: never
// past now, and not before the attempt when the request demanded a fresh
// authentication. The attempt's start stays the lower bound of every factor,
// whatever an earlier one reported.
func TestFactorResult_AuthTimeBounds(t *testing.T) {
	t.Parallel()
	now := fakeNow()
	at := func(offsets ...time.Duration) []interaction.Result {
		out := make([]interaction.Result, len(offsets))
		for i, d := range offsets {
			out[i] = interaction.Result{Subject: "user-1", AuthTime: now.Add(d)}
		}
		return out
	}
	for name, tc := range map[string]struct {
		fresh   bool
		results []interaction.Result
		refused bool
	}{
		"within the leeway ahead":              {results: at(60 * time.Second)},
		"past the leeway ahead":                {results: at(61 * time.Second), refused: true},
		"old, nothing fresh demanded":          {results: at(-24 * time.Hour)},
		"fresh, within the leeway behind":      {fresh: true, results: at(-60 * time.Second)},
		"fresh, before the attempt":            {fresh: true, results: at(-61 * time.Second), refused: true},
		"fresh, second factor drifts back":     {fresh: true, results: at(-60*time.Second, -61*time.Second), refused: true},
		"fresh, second factor before first":    {fresh: true, results: at(60*time.Second, -30*time.Second)},
		"fresh, second factor past the leeway": {fresh: true, results: at(0, 61*time.Second), refused: true},
		"fresh, no time reported":              {fresh: true, results: []interaction.Result{{Subject: "user-1"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := initialState()
			st.ReauthRequired, st.FreshAuthDemanded = tc.fresh, tc.fresh
			got, err := completeFactors(t, st, tc.results...)
			if tc.refused {
				if !errors.Is(err, authn.ErrFactorAbort) {
					t.Fatalf("err = %v, want ErrFactorAbort", err)
				}
				if len(got.Factors) != len(tc.results)-1 {
					t.Errorf("Factors = %+v, want the refused one left out", got.Factors)
				}
				return
			}
			if err != nil || len(got.Factors) != len(tc.results) {
				t.Fatalf("Factors = %+v, err = %v, want every factor recorded", got.Factors, err)
			}
			want := now
			if last := tc.results[len(tc.results)-1].AuthTime; !last.IsZero() {
				want = last
			}
			if !got.AuthTime.Equal(want) {
				t.Errorf("AuthTime = %v, want %v", got.AuthTime, want)
			}
		})
	}
}

// TestFactorResult_UnusableSubject pins that no factor may name a subject
// with white space at either end, since a store that pads on comparison would
// find another user's rows under it, or one no shipped store can hold.
func TestFactorResult_UnusableSubject(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		results  []interaction.Result
		refused  bool
		recorded int
	}{
		"trailing space":      {results: []interaction.Result{{Subject: "user-1 "}}, refused: true},
		"leading space":       {results: []interaction.Result{{Subject: " user-1"}}, refused: true},
		"no-break space":      {results: []interaction.Result{{Subject: "user-1\u00A0"}}, refused: true},
		"too long":            {results: []interaction.Result{{Subject: strings.Repeat("s", 256)}}, refused: true},
		"NUL":                 {results: []interaction.Result{{Subject: "user\x00-1"}}, refused: true},
		"invalid UTF-8":       {results: []interaction.Result{{Subject: "user\xff-1"}}, refused: true},
		"longest":             {results: []interaction.Result{{Subject: strings.Repeat("s", 255)}}, recorded: 1},
		"inner space":         {results: []interaction.Result{{Subject: "user 1"}}, recorded: 1},
		"on a second factor":  {results: []interaction.Result{{Subject: "user-1"}, {Subject: "user-1 "}}, refused: true, recorded: 1},
		"second factor names": {results: []interaction.Result{{Subject: "user-1"}, {Subject: "user-1"}}, recorded: 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := completeFactors(t, initialState(), tc.results...)
			if errors.Is(err, authn.ErrFactorAbort) != tc.refused || (err != nil) != tc.refused {
				t.Fatalf("err = %v, want refused = %v with ErrFactorAbort", err, tc.refused)
			}
			if len(got.Factors) != tc.recorded {
				t.Errorf("Factors = %+v, want %d recorded", got.Factors, tc.recorded)
			}
		})
	}
}
