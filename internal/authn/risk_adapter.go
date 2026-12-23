package authn

import (
	"context"
	"log/slog"

	"github.com/libraz/go-oidc-provider/internal/authn/risk"
)

// riskAssessorAdapter wraps a public-API [RiskAssessor] so it can be
// driven by the risk sub-package. The adapter translates between the
// authn-package RiskInput / RiskOutcome and the risk sub-package's
// Input / Outcome shapes and logs the outcome's reason, which stays on
// this side.
type riskAssessorAdapter struct {
	wrapped RiskAssessor
	logger  *slog.Logger
}

// Assess implements risk.Assessor by routing to the wrapped
// authn.RiskAssessor.
func (a riskAssessorAdapter) Assess(ctx context.Context, in risk.Input) (risk.Outcome, error) {
	out, err := a.wrapped.Assess(ctx, RiskInput{
		Stage:      riskStageFromPkg(in.Stage),
		Subject:    in.Subject,
		ClientID:   in.ClientID,
		RemoteIP:   in.RemoteIP,
		UserAgent:  in.UserAgent,
		AMRSoFar:   in.AMRSoFar,
		ACRValues:  in.ACRValues,
		LastFactor: FactorType(in.LastFactor),
		AuthTime:   in.AuthTime,
	})
	if err != nil {
		return risk.Outcome{}, err
	}
	decision := riskDecisionToPkg(a.logger, out.Decision)
	switch decision {
	case risk.Deny:
		a.logger.Info("authn: risk assessor denied", slog.String("reason", out.Reason))
	case risk.Require:
		a.logger.Info("authn: risk assessor required a step-up", slog.String("reason", out.Reason))
	case risk.Allow:
	}
	return risk.Outcome{
		Decision:        decision,
		RequiredFactors: factorTypesToStrings(out.RequiredFactors),
		Score:           riskScoreToPkg(out.Score),
		NewDevice:       out.NewDevice,
	}, nil
}

// wrapRiskAssessor returns a risk.Assessor that delegates to a, or nil
// if a is nil. logger carries the attempt's subject and client.
//
//nolint:ireturn,nolintlint // adapter intentionally returns the package-internal interface.
func wrapRiskAssessor(a RiskAssessor, logger *slog.Logger) risk.Assessor {
	if a == nil {
		return nil
	}
	return riskAssessorAdapter{wrapped: a, logger: logger}
}

// riskStageFromPkg maps the risk sub-package's Stage onto the
// authn-package RiskStage enum.
func riskStageFromPkg(s risk.Stage) RiskStage {
	switch s {
	case risk.AuthorizeEntry:
		return RiskAuthorizeEntry
	case risk.PreFactor:
		return RiskPreFactor
	case risk.PostFactor:
		return RiskPostFactor
	case risk.TokenExchange:
		return RiskTokenExchange
	}
	return RiskAuthorizeEntry
}

// riskDecisionToPkg maps the authn-package RiskDecision onto the risk
// sub-package's Decision. An unknown value is no verdict, so it denies.
func riskDecisionToPkg(logger *slog.Logger, d RiskDecision) risk.Decision {
	switch d {
	case RiskAllow:
		return risk.Allow
	case RiskRequire:
		return risk.Require
	case RiskDeny:
		return risk.Deny
	}
	logger.Error("authn: risk assessor returned an unknown decision", slog.Int("decision", int(d)))
	return risk.Deny
}

// riskScoreToPkg maps RiskScore (authn) onto risk.Score.
func riskScoreToPkg(s RiskScore) risk.Score {
	switch s {
	case RiskScoreNone:
		return risk.ScoreNone
	case RiskScoreLow:
		return risk.ScoreLow
	case RiskScoreMedium:
		return risk.ScoreMedium
	case RiskScoreHigh:
		return risk.ScoreHigh
	}
	return risk.ScoreNone
}

// riskScoreFromPkg maps risk.Score onto authn.RiskScore.
func riskScoreFromPkg(s risk.Score) RiskScore {
	switch s {
	case risk.ScoreNone:
		return RiskScoreNone
	case risk.ScoreLow:
		return RiskScoreLow
	case risk.ScoreMedium:
		return RiskScoreMedium
	case risk.ScoreHigh:
		return RiskScoreHigh
	}
	return RiskScoreNone
}

// factorTypesToStrings copies a FactorType slice into a string slice
// for the risk sub-package.
func factorTypesToStrings(in []FactorType) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = string(v)
	}
	return out
}

// factorTypesFromStrings is the inverse of factorTypesToStrings.
func factorTypesFromStrings(in []string) []FactorType {
	if len(in) == 0 {
		return nil
	}
	out := make([]FactorType, len(in))
	for i, v := range in {
		out[i] = FactorType(v)
	}
	return out
}

// buildRiskInput composes the risk.Input for a per-tick consult. The
// orchestrator hands st + the per-call fields through; this helper
// keeps the snapshot/copy semantics centralised so a future change
// to the input shape lands in one place. AMRSoFar is the attempt's
// [AuthContext], so a chain standing on the entry session reports that
// session's methods too.
func (o *Orchestrator) buildRiskInput(st State, lastFactor FactorType) risk.Input {
	return risk.Input{
		Subject:    st.Subject,
		ClientID:   st.ClientID,
		RemoteIP:   st.RemoteIP,
		UserAgent:  st.UserAgent,
		AMRSoFar:   o.AuthContext(st).AMR,
		ACRValues:  append([]string(nil), st.ACRValues...),
		LastFactor: string(lastFactor),
	}
}
