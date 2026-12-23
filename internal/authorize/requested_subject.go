package authorize

import (
	"context"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/idtokenhint"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// NamesSubject reports whether the request asks for one particular
// End-User, through a verified id_token_hint or a value constraint on
// claims.id_token.sub. OIDC Core 1.0 §3.1.2.2 forbids answering such a
// request with an ID Token for anybody else.
func (r *Request) NamesSubject() bool {
	if r == nil {
		return false
	}
	spec, _ := r.Claims.IDTokenSpec("sub")
	return r.IDTokenHintSubject != "" || spec.Value != nil || len(spec.Values) > 0
}

// NamedSubject returns the sub of the one End-User who can answer the
// request, in the form the requesting client sees it, or "" when the
// request names nobody or leaves a choice between several.
func (r *Request) NamedSubject() string {
	if r == nil {
		return ""
	}
	if r.IDTokenHintSubject != "" {
		return r.IDTokenHintSubject
	}
	spec, _ := r.Claims.IDTokenSpec("sub")
	named := spec.Value
	if named == nil && len(spec.Values) == 1 {
		named = spec.Values[0]
	}
	sub, _ := named.(string)
	return sub
}

// AdmitsSubject reports whether an ID Token carrying sub answers the
// request. sub is the value the requesting client sees, so a pairwise
// subject is projected before it is compared.
func (r *Request) AdmitsSubject(sub string) bool {
	if !r.NamesSubject() {
		return true
	}
	spec, _ := r.Claims.IDTokenSpec("sub")
	return sub != "" && (r.IDTokenHintSubject == "" || r.IDTokenHintSubject == sub) && spec.Allows(sub)
}

// validateRequestedSubject verifies the id_token_hint and refuses a
// request no End-User could satisfy: a sub constraint that is not a
// string or contradicts itself, a hint naming somebody the constraint
// excludes, or prompt=create, which binds an account that does not exist
// yet. A pushed request arrives at the authorization endpoint with its
// hint already verified, so only the raw form is checked here.
func (r *Request) validateRequestedSubject(ctx context.Context, client *store.Client, policy ExtensionPolicy) *Error {
	if r.IDTokenHint != "" {
		if policy.IDTokenHintKeys == nil {
			return ErrIDTokenHintUnsupported
		}
		sub, ok := hintSubject(ctx, client, policy, r.IDTokenHint)
		if !ok {
			return ErrIDTokenHintInvalid
		}
		r.IDTokenHintSubject = sub
	}
	if !r.NamesSubject() {
		return nil
	}
	if slices.Contains(r.Prompt, interaction.PromptCreate) {
		return ErrRequestedSubjectWithCreate
	}
	spec, _ := r.Claims.IDTokenSpec("sub")
	if !satisfiableSubSpec(spec) {
		return ErrRequestedSubjectInvalid
	}
	if r.IDTokenHintSubject != "" && !spec.Allows(r.IDTokenHintSubject) {
		return ErrRequestedSubjectConflict
	}
	return nil
}

// satisfiableSubSpec reports whether some subject can meet spec: every
// named one is a non-empty string, and value is among values when both are
// given.
func satisfiableSubSpec(spec ClaimSpec) bool {
	named := slices.Clone(spec.Values)
	if spec.Value != nil {
		named = append(named, spec.Value)
	}
	for _, v := range named {
		if s, ok := v.(string); !ok || s == "" {
			return false
		}
	}
	return spec.Value == nil || spec.Allows(spec.Value)
}

// hintSubject returns the sub of an ID Token this OP issued to client. An
// expired one still names its End-User: the hint is read as an identifier,
// not as proof that anybody is signed in.
func hintSubject(ctx context.Context, client *store.Client, policy ExtensionPolicy, raw string) (string, bool) {
	claims, err := idtokenhint.Verify(ctx, policy.IDTokenHintKeys, policy.Issuer, raw)
	if err != nil || client == nil || !claims.IssuedTo(client.ID) {
		return "", false
	}
	return claims.Subject, claims.Subject != ""
}
