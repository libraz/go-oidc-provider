package tokenendpoint

import (
	"errors"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// carriesAuthorizationDetails reports whether the request carries an
// authorization_details the OP recognises. Without a registered type the
// parameter is unknown and ignored (RFC 6749 §3.2), as is an empty value.
func carriesAuthorizationDetails(r *http.Request, deps Deps) bool {
	return len(deps.AuthorizationDetailTypes) > 0 && r.PostForm.Get("authorization_details") != ""
}

// rejectAuthorizationDetails is the gate for a grant that cannot carry
// authorization_details: it refuses the parameter instead of issuing a token
// that silently lacks them. Returns false when a response has been written.
func rejectAuthorizationDetails(w http.ResponseWriter, r *http.Request, deps Deps) bool {
	if !carriesAuthorizationDetails(r, deps) {
		return true
	}
	endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidRequest,
		"authorization_details is not supported for this grant_type")
	return false
}

func parseTokenAuthorizationDetails(w http.ResponseWriter, r *http.Request, deps Deps, client *store.Client) ([]map[string]any, bool) {
	if !carriesAuthorizationDetails(r, deps) {
		return nil, true
	}
	details, err := authorizationdetails.Check(r.Context(), r.PostForm.Get("authorization_details"), client, deps.AuthorizationDetailTypes)
	if err == nil && deps.RestrictDetailLocations {
		err = authorizationdetails.CheckLocations(details, client.Resources)
	}
	if err != nil {
		code := errInvalidAuthzDetails
		if errors.Is(err, authorizationdetails.ErrTooLarge) {
			code = errInvalidRequest
		}
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, code, "authorization_details is not acceptable")
		return nil, false
	}
	return details, true
}

// issuedAuthorizationDetails returns the elements of granted assigned to an
// access token with this audience. The token and the token response both
// report this set (RFC 9396 §7); the grant and the refresh token keep granted.
func issuedAuthorizationDetails(deps Deps, resource string, over accessTokenOverrides, granted []map[string]any) []map[string]any {
	return authorize.CloneAuthorizationDetails(
		authorizationdetails.ForAudience(granted, accessTokenAudience(deps, resource, over), deps.Issuer),
	)
}

func reduceAuthorizationDetails(w http.ResponseWriter, requested, granted []map[string]any) ([]map[string]any, bool) {
	if len(requested) == 0 {
		return granted, true
	}
	for _, want := range requested {
		if !tokens.ContainsAuthorizationDetail(granted, want) {
			endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidAuthzDetails, "authorization_details exceeds the granted authorization")
			return nil, false
		}
	}
	return requested, true
}
