package authn

import (
	"fmt"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// ErrRequiredScopeDeclined is returned when an interaction's answer leaves
// out a requested scope that [RequiredScopes] holds. The submission is
// refused and the interaction stays open for another answer.
var ErrRequiredScopeDeclined = fmt.Errorf("authn: required scope was declined: %w", ErrFactorAbort)

// RequiredScopes is the set of scopes a user cannot refuse while granting
// the rest of the request. "openid" is always in it: without it the request
// is another one than the client made.
type RequiredScopes struct {
	names map[string]struct{}
}

// NewRequiredScopes returns the set for the entries of catalog marked
// Required.
func NewRequiredScopes(catalog []interaction.ConsentScope) RequiredScopes {
	names := make(map[string]struct{})
	for _, s := range catalog {
		if s.Required {
			names[s.Name] = struct{}{}
		}
	}
	return RequiredScopes{names: names}
}

// Has reports whether name is in the set.
func (r RequiredScopes) Has(name string) bool {
	_, ok := r.names[name]
	return ok || name == oidcscope.ScopeOpenID
}

// check refuses an approval that leaves out a requested scope of the set.
func (r RequiredScopes) check(approved, requested []string) error {
	for _, name := range requested {
		if r.Has(name) && !slices.Contains(approved, name) {
			return fmt.Errorf("%w: %q", ErrRequiredScopeDeclined, name)
		}
	}
	return nil
}
