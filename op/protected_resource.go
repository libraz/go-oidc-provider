package op

import (
	"strconv"

	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/protectedresource"
	"github.com/libraz/go-oidc-provider/internal/resourceindicator"
)

// ProtectedResource describes one resource server for which the OP hosts
// an OAuth 2.0 Protected Resource Metadata document (RFC 9728). The OP
// serves the document at /.well-known/oauth-protected-resource, appending
// the resource identifier's path component per RFC 9728 §3.1 when several
// resources are registered. The OP advertises itself as the resource's
// authorization server; it does not validate the resource's bearer
// tokens — that remains the resource server's responsibility.
//
// Stable since v1.0.
type ProtectedResource struct {
	// Resource is the resource identifier (RFC 8707 form: an absolute
	// URI with no fragment). It is validated at [New] time and also
	// determines the well-known path the document is served at.
	Resource string

	// ScopesSupported lists the OAuth scopes the resource recognises. An
	// entry that is not a scope-token of RFC 6749 §3.3 fails [New].
	ScopesSupported []string

	// BearerMethodsSupported lists the RFC 6750 methods the resource
	// accepts ("header", "body", "query"); [New] rejects any other
	// value. Empty omits the field.
	BearerMethodsSupported []string

	// ResourceSigningAlgValuesSupported lists the JWS alg values the
	// resource uses to sign resource responses, when it signs them.
	// RFC 9728 §2 forbids "none"; [New] rejects it and an empty value.
	ResourceSigningAlgValuesSupported []string

	// JWKSURI is the resource's JWK Set URL, when it publishes one. It must
	// be an absolute https URL without userinfo or fragment (RFC 9728 §2).
	JWKSURI string

	// ResourceDocumentation is a human-readable documentation URL: absolute,
	// http or https, without userinfo. In both URLs, percent-encode what a URI
	// cannot carry and write an international host name in its xn-- form.
	ResourceDocumentation string

	// IntrospectionClients lists the client_ids that authenticate at
	// /introspect on this resource server's behalf. A client named here
	// may introspect an access token issued to any client, provided the
	// token's audience is this resource — which is RFC 7662's canonical
	// deployment and the reason the endpoint exists. Without it the
	// endpoint answers {"active": false} to everyone but the token's own
	// client, so a resource server that follows this OP's own metadata
	// document to the introspection endpoint learns nothing about the
	// tokens presented to it.
	//
	// The delegation is scoped, not blanket. A listed client may read
	// only tokens addressed to this resource; tokens for another
	// resource, and tokens with no matching audience, stay invisible to
	// it. Refresh tokens are never covered: a refresh token is the
	// client's own credential rather than something presented to a
	// resource server, so it remains same-client-only regardless of this
	// field.
	//
	// A client listed here still authenticates normally, and being
	// listed does not otherwise change what it may do. Naming a
	// client_id that is not registered is not an error — the entry
	// simply never matches.
	//
	// Stable since v1.1.
	IntrospectionClients []string
}

// WithProtectedResources registers one or more resource-server metadata
// documents (RFC 9728). Each document is served read-only at
// /.well-known/oauth-protected-resource (plus the resource's path
// component per RFC 9728 §3.1) and names the OP's own issuer in
// authorization_servers.
//
// Validation:
//   - At least one [ProtectedResource] is required.
//   - Each Resource MUST be a valid resource indicator (absolute URI,
//     no fragment), validated like an RFC 8707 resource parameter.
//   - The resource's path MUST NOT contain an empty or dot segment: the
//     HTTP router redirects such a request path away from the document.
//     A trailing slash is accepted.
//   - JWKSURI and ResourceDocumentation, when present, MUST be URLs as
//     described on those fields.
//   - Duplicate Resource values (after canonicalisation) are rejected;
//     the cross-call check runs in [New] so repeated calls and a single
//     variadic call are equivalent.
//
// Repeated calls append, so embedders MAY layer a base set with a
// deployment-specific overlay.
//
// Stable since v1.0.
func WithProtectedResources(resources ...ProtectedResource) Option {
	return optionFunc(func(c *config) error {
		if len(resources) == 0 {
			return newConfigurationError("WithProtectedResources requires at least one ProtectedResource", nil)
		}
		for i, r := range resources {
			if err := checkProtectedResource("WithProtectedResources["+strconv.Itoa(i)+"]", r); err != nil {
				return err
			}
		}
		c.protectedResources = append(c.protectedResources, resources...)
		return nil
	})
}

// checkProtectedResource refuses an entry that is invalid on its own; at names
// it in the error.
func checkProtectedResource(at string, r ProtectedResource) error {
	if err := resourceindicator.Validate(r.Resource); err != nil {
		return newConfigurationError(at+": invalid resource "+strconv.Quote(r.Resource), err)
	}
	if _, err := protectedresource.MetadataPath(r.Resource); err != nil {
		return newConfigurationError(at+": resource "+strconv.Quote(r.Resource)+
			" must not have an empty or dot path segment; the metadata path derived from it could not be requested", err)
	}
	if err := checkResourceURLs(at, r); err != nil {
		return err
	}
	return checkResourceLists(at, r)
}

// checkResourceURLs refuses a URL the resource's metadata may not publish.
func checkResourceURLs(at string, r ProtectedResource) error {
	for _, member := range []struct {
		name, raw string
		rules     publishedURLRules
	}{
		{"JWKSURI", r.JWKSURI, publishedURLRules{}},
		{"ResourceDocumentation", r.ResourceDocumentation, publishedURLRules{anyHTTP: true, fragment: true}},
	} {
		if member.raw == "" {
			continue
		}
		if problem := publishedURLProblem(member.raw, member.rules); problem != "" {
			return newConfigurationError(at+"."+member.name+" "+problem, nil)
		}
	}
	return nil
}

// checkResourceLists refuses a value the resource's metadata may not list.
func checkResourceLists(at string, r ProtectedResource) error {
	for i, method := range r.BearerMethodsSupported {
		if method != "header" && method != "body" && method != "query" {
			return newConfigurationError(at+".BearerMethodsSupported["+strconv.Itoa(i)+"]: "+strconv.Quote(method)+
				" must be header, body or query (RFC 9728 section 2)", nil)
		}
	}
	for i, alg := range r.ResourceSigningAlgValuesSupported {
		if alg == "" || alg == "none" || !identifier.Text(alg) {
			return newConfigurationError(at+".ResourceSigningAlgValuesSupported["+strconv.Itoa(i)+"]: "+strconv.Quote(alg)+
				" must name a JWS algorithm other than none (RFC 9728 section 2)", nil)
		}
	}
	for i, scope := range r.ScopesSupported {
		if !oidcscope.IsToken(scope) {
			return newConfigurationError(at+".ScopesSupported["+strconv.Itoa(i)+"]: "+strconv.Quote(scope)+" must be "+oidcscope.TokenRule, nil)
		}
	}
	return nil
}

// validateProtectedResources rejects two registered resources that
// canonicalise to the same identifier, and — because the well-known mount
// path is derived from the resource's path component only (RFC 9728 §3.1,
// host-insensitive) — also rejects two distinct resources whose paths
// collide on the same mount pattern. Without the second check the router
// would call mux.Handle twice on one pattern and panic at [New].
func (c *config) validateProtectedResources() error {
	seen := make(map[string]struct{}, len(c.protectedResources))
	paths := make(map[string]string, len(c.protectedResources))
	for i, r := range c.protectedResources {
		canon, err := resourceindicator.Canonicalize(r.Resource)
		if err != nil {
			// Unreachable: the option site already validated every entry.
			return newConfigurationError("WithProtectedResources["+strconv.Itoa(i)+"]: invalid resource "+strconv.Quote(r.Resource), err)
		}
		if _, dup := seen[canon]; dup {
			return newConfigurationError("WithProtectedResources: duplicate resource "+strconv.Quote(r.Resource), nil)
		}
		seen[canon] = struct{}{}

		mount, err := protectedresource.MetadataPath(r.Resource)
		if err != nil {
			// Unreachable: the option site already derived every path.
			return newConfigurationError("WithProtectedResources["+strconv.Itoa(i)+"]: metadata path of "+strconv.Quote(r.Resource), err)
		}
		if prev, dup := paths[mount]; dup {
			return newConfigurationError("WithProtectedResources: resources "+strconv.Quote(prev)+" and "+
				strconv.Quote(r.Resource)+" map to the same metadata path "+strconv.Quote(mount)+
				" (RFC 9728 §3.1 derives the path from the resource path component, ignoring host)", nil)
		}
		paths[mount] = r.Resource
	}
	return nil
}

// introspectionDelegates projects the registered resources onto the
// lookup the introspection endpoint needs: client_id -> the set of
// canonicalised resource identifiers that client may introspect tokens
// for. The map is built once at [New] and read-only afterwards.
//
// Returning nil when nothing is configured is deliberate: the endpoint
// treats a nil map as "same-client-only", so a deployment that never
// names an introspection client keeps the stricter posture without the
// endpoint needing a separate flag to consult.
func (c *config) introspectionDelegates() map[string]map[string]struct{} {
	out := make(map[string]map[string]struct{})
	for _, r := range c.protectedResources {
		if len(r.IntrospectionClients) == 0 {
			continue
		}
		canon, err := resourceindicator.Canonicalize(r.Resource)
		if err != nil {
			// Unreachable: validateProtectedResources ran first.
			continue
		}
		grantIntrospection(out, r.IntrospectionClients, canon)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// grantIntrospection records that each named client may introspect
// tokens addressed to resource. An empty client_id is skipped rather
// than stored, so a stray entry cannot become a wildcard for the
// unauthenticated case.
func grantIntrospection(out map[string]map[string]struct{}, clientIDs []string, resource string) {
	for _, clientID := range clientIDs {
		if clientID == "" {
			continue
		}
		if out[clientID] == nil {
			out[clientID] = make(map[string]struct{}, 1)
		}
		out[clientID][resource] = struct{}{}
	}
}
