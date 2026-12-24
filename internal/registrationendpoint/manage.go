package registrationendpoint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/clone"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/patterns"
)

// handleRead implements GET /register/{client_id} (RFC 7592 §2.1). On
// success the handler returns the same body shape as POST /register
// minus the registration_access_token: per spec, the client retains
// the RAT issued at creation time and the OP does not re-issue it
// here.
func handleRead(w http.ResponseWriter, r *http.Request, deps Deps, clientID string) {
	ctx := r.Context()
	client, _, ok := verifyRAT(ctx, w, r, deps, clientID)
	if !ok {
		return
	}
	deps.audit().Emit(ctx, audit.Event{
		Name:     auditDCRClientMetadataRead,
		Level:    audit.LevelInfo,
		Message:  "client metadata read via RFC 7592",
		ClientID: clientID,
	})
	writeRegistrationResponse(w, http.StatusOK, clientToResponse(client, deps, "" /* no rotated RAT */, "" /* no secret */))
}

// updatePolicy is the validation policy for an update of existing: what the
// update leaves as stored is not judged again. A kept jwks also keeps its
// stored bytes, because what compares equal need not read the same: of a
// repeated member the comparison sees only the last.
func (d *Deps) updatePolicy(existing *store.Client, metadata *ClientMetadata) profilePolicy {
	policy := d.profilePolicy()
	stored := staticClientToMetadata(*existing)
	policy.stored = &stored
	policy.storedScopes = existing.Scopes
	policy.sectorKept = keepsPairwiseSector(existing, *metadata)
	if keepsJWKS(existing, *metadata) {
		policy.jwksKept = true
		policy.keyNeedsKept = jwksRequirements(stored)
		metadata.JWKs = slices.Clone(existing.JWKs)
	}
	return policy
}

// handleUpdate implements PUT /register/{client_id} (RFC 7592 §2.2).
// The handler accepts the same metadata shape as POST /register, runs
// the same validators, rotates the RAT (RFC 7592 leaves rotation
// undefined; this OP issues a fresh registration_access_token on every
// successful update and revokes the previous one), and updates the
// client.
//
// An update grants no scope the client did not name. The registration
// path's defaults exist to give a new client an initial authority; an
// already-registered client that omits the scope member is asking for
// the member to be deleted (RFC 7592 §2.2), so its scopes are cleared
// rather than replaced with whatever default a fresh registration would
// have received.
func handleUpdate(w http.ResponseWriter, r *http.Request, deps Deps, clientID string) {
	ctx := r.Context()
	existing, rat, ok := verifyRAT(ctx, w, r, deps, clientID)
	if !ok {
		return
	}
	if !endpointsupport.IsJSONContent(r.Header.Get("Content-Type")) {
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, endpointsupport.ErrInvalidRequest,
			"content-type must be application/json")
		return
	}
	// The cap matches the token and PAR endpoints so the DCR JSON body
	// shares the same posture as the OAuth form-encoded surfaces (RFC 7591
	// §2 metadata is small, kilobytes at most, so 64 KiB is well above any
	// legitimate payload).
	endpointsupport.LimitFormBody(w, r)
	metadata, extras, err := parseClientMetadataWithExtras(r.Body)
	if err != nil {
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, codeInvalidClientMetadata, "malformed JSON")
		return
	}
	if extras.SoftwareStatement != "" {
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, codeInvalidSoftwareStmt,
			"software_statement is not supported in v1.0")
		return
	}
	if err := validateManageUpdateRequest(existing, clientID, extras); err != nil {
		if _, ok := asValidationError(err); ok {
			writeMetadataValidationError(ctx, w, deps, err, clientID)
			return
		}
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, endpointsupport.ErrInvalidRequest, err.Error())
		return
	}
	policy := deps.updatePolicy(existing, &metadata)
	if err := validateUnpersistedMetadata(extras, policy); err != nil {
		writeMetadataValidationError(ctx, w, deps, err, clientID)
		return
	}
	canonical, err := validatePolicy(
		leaveOutUnasked(metadata, deps.JWEPolicy, policy),
		withStored(deps.AllowedGrantTypes, existing.GrantTypes),
		deps.AllowedResponseTypes,
		ratAllowedScopes(rat), // immutable IAT ceiling; empty legacy RAT means unrestricted.
		deps.Scopes,
		deps.PairwiseEnabled,
		deps.AllowLocalhostLoopback,
		deps.AllowInsecureBackchannelLogoutForDev,
		deps.JWEPolicy,
		policy,
	)
	if err != nil {
		writeMetadataValidationError(ctx, w, deps, err, clientID)
		return
	}
	if err := validateSubjectUnchanged(existing, canonical); err != nil {
		writeMetadataValidationError(ctx, w, deps, err, clientID)
		return
	}
	if err := validateSectorIdentifierURI(ctx, deps, serverFault(auditevent.StageSectorIdentifierFetch, clientID, nil), canonical); err != nil {
		writeMetadataValidationError(ctx, w, deps, err, clientID)
		return
	}
	if deps.ValidateMetadata != nil {
		if hookErr := deps.ValidateMetadata(ctx, canonical); hookErr != nil {
			writeMetadataValidationError(ctx, w, deps, hookErr, clientID)
			return
		}
	}
	rotated, ok := rotateAndUpdate(ctx, w, deps, existing, canonical, rat)
	if !ok {
		return
	}
	deps.audit().Emit(ctx, audit.Event{
		Name:     auditDCRClientMetadataUpdated,
		Level:    audit.LevelInfo,
		Message:  "client metadata updated via RFC 7592",
		ClientID: clientID,
	})
	writeRegistrationResponse(w, http.StatusOK, clientToResponse(rotated.client, deps, rotated.rawRAT, rotated.rawSecret))
}

// rotatedRegistration carries the outcome of a successful update: the
// persisted client plus the freshly minted credentials the caller
// includes in the response body.
type rotatedRegistration struct {
	client    *store.Client
	rawRAT    string
	rawSecret string
}

// rotateAndUpdate is the persistence path for PUT
// /register/{client_id}. It mints a fresh RAT and persists it with the
// updated client, carrying the presented token's allowed scopes onto the
// rotated one so the ceiling an operator bound to the original initial
// access token survives every rotation.
func rotateAndUpdate(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	existing *store.Client,
	m ClientMetadata,
	presented *store.RegistrationAccessToken,
) (rotatedRegistration, bool) {
	rawRAT, err := keys.RandomBase64URL(ratBytes)
	if err != nil {
		failRegistration(ctx, w, deps, serverFault(auditevent.StageRandomGenerate, existing.ID, err))
		return rotatedRegistration{}, false
	}
	confidential := isConfidentialAuthMethod(m.TokenEndpointAuthMethod)
	rawSecret, secretHash, err := secretMaterialForUpdate(existing, confidential, deps.HighEntropyClientSecrets)
	if err != nil {
		failRegistration(ctx, w, deps, serverFault(auditevent.StageRandomGenerate, existing.ID, err))
		return rotatedRegistration{}, false
	}
	updated := applyMetadataToClient(existing, m, secretHash)
	next := &store.RegistrationAccessToken{
		ClientID:      existing.ID,
		HashedValue:   patterns.Digest(rawRAT),
		AllowedScopes: slices.Clone(ratAllowedScopes(presented)),
		CreatedAt:     deps.now().UTC(),
	}
	switch err := persistUpdate(ctx, deps, existing, updated, presented, next); {
	case err == nil:
		return rotatedRegistration{client: updated, rawRAT: rawRAT, rawSecret: rawSecret}, true
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrConflict):
		// The client was deleted, or another update rotated the token, after
		// this request authenticated: the presented token is no longer valid.
		writeInvalidToken(w, deps.Issuer, "registration access token is invalid")
	default:
		// The token may have been rotated before the store failed.
		fault := serverFault(auditevent.StageClientSave, existing.ID, err)
		fault.Spent = true
		failRegistration(ctx, w, deps, fault)
	}
	return rotatedRegistration{}, false
}

// persistUpdate writes the updated client and its rotated token, as one
// compare-and-swap on the presented token when the registry offers
// [store.ClientRegistryCAS]. Otherwise the two writes follow each other and
// a failed second one restores the client.
func persistUpdate(
	ctx context.Context, deps Deps, existing, updated *store.Client, presented, next *store.RegistrationAccessToken,
) error {
	if cas, ok := deps.Clients.(store.ClientRegistryCAS); ok {
		return cas.CompareAndSwapClient(ctx, updated, presented, next)
	}
	if err := deps.Clients.UpdateClient(ctx, updated); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.ErrNotFound
		}
		return updateNotStored(err)
	}
	if err := deps.RegistrationAccessTokens.Put(ctx, next); err != nil {
		cleanup, cancel := timex.Detach(ctx, timex.DetachTimeout)
		defer cancel()
		if rollbackErr := deps.Clients.UpdateClient(cleanup, existing); rollbackErr != nil {
			endpointsupport.LogFault(cleanup, deps.audit(), "a client keeps an update whose new registration access token could not be saved",
				serverFault(auditevent.StageClientSave, existing.ID, rollbackErr))
		}
		return updateNotStored(err)
	}
	return nil
}

// errUpdateNotStored stands for a failure of the separate writes that says
// nothing about the presented token, such as a backend's own conflict.
var errUpdateNotStored = errors.New("registration: client update not stored")

// updateNotStored returns [errUpdateNotStored] with the text of err, which
// must not match by itself, or the cancellation of a request its caller gave
// up on.
func updateNotStored(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	return fmt.Errorf("%w: %s", errUpdateNotStored, err.Error())
}

// applyMetadataToClient returns the record PUT /register/{client_id}
// persists: a copy of the stored client with every field the RFC 7591
// §2 metadata document can express overwritten from the submitted
// values (an omitted member clears the field, per RFC 7592 §2.2).
//
// Copying first is load-bearing. [store.Client] carries persisted
// configuration the registration wire shape has no member for — the
// RFC 8707 resource-indicator allow-list — plus the identity and
// provenance the OP assigned at creation. Rebuilding the record from the
// metadata alone would silently discard all of it the first time the RP
// submits an update, so an operator's out-of-band configuration would
// survive exactly until the client next edited its own display name.
//
// The fields that deliberately do not come from the metadata are:
//
//   - ID / ClientIDIssuedAt are immutable identity the OP minted.
//   - Source records how the record reached the registry, which is a
//     property of its creation rather than of any later edit. Only a
//     self-registered record reaches this path at all ([verifyRAT]
//     refuses every other origin), so the copied value is the same one
//     a restamp would write.
//   - SecretHash comes from [secretMaterialForUpdate], which decides
//     whether the auth-method change requires minting, clearing, or
//     preserving the secret.
func applyMetadataToClient(existing *store.Client, m ClientMetadata, secretHash string) *store.Client {
	updated := *existing
	updated.IntrospectionSignedResponseAlg = m.IntrospectionSignedResponseAlg
	updated.UserInfoSignedResponseAlg = m.UserInfoSignedResponseAlg
	updated.RedirectURIs = slices.Clone(m.RedirectURIs)
	updated.GrantTypes = slices.Clone(m.GrantTypes)
	updated.ResponseTypes = slices.Clone(m.ResponseTypes)
	updated.Scopes = scopeNames(m.Scope, existing.Scopes)
	updated.TokenEndpointAuthMethod = m.TokenEndpointAuthMethod
	updated.TokenEndpointAuthSigningAlg = m.TokenEndpointAuthSigningAlg
	updated.TLSClientAuthSubjectDN = m.TLSClientAuthSubjectDN
	updated.TLSClientAuthSANDNS = m.TLSClientAuthSANDNS
	updated.TLSClientAuthSANURI = m.TLSClientAuthSANURI
	updated.TLSClientAuthSANIP = m.TLSClientAuthSANIP
	updated.TLSClientAuthSANEmail = m.TLSClientAuthSANEmail
	updated.SecretHash = secretHash
	if secretHash != existing.SecretHash {
		// The current secret was cleared or newly minted; a previous one
		// must not survive to be revived by a later switch back.
		updated.PreviousSecretHash = ""
		updated.PreviousSecretExpiresAt = time.Time{}
	}
	updated.PublicClient = isPublicAuthMethod(m.TokenEndpointAuthMethod)
	updated.ApplicationType = m.ApplicationType
	updated.SubjectType = m.SubjectType
	updated.IDTokenSignedResponseAlg = m.IDTokenSignedResponseAlg
	updated.SectorIdentifierURI = m.SectorIdentifierURI
	updated.ClientName = m.ClientName
	updated.ClientURI = m.ClientURI
	updated.LogoURI = m.LogoURI
	updated.PolicyURI = m.PolicyURI
	updated.TosURI = m.TosURI
	updated.JWKsURI = m.JWKsURI
	updated.JWKs = append(json.RawMessage(nil), m.JWKs...)
	updated.Contacts = slices.Clone(m.Contacts)
	updated.DefaultMaxAge = clone.Int64Ptr(m.DefaultMaxAge)
	updated.RequireAuthTime = m.RequireAuthTime
	updated.DefaultACRValues = slices.Clone(m.DefaultACRValues)
	updated.InitiateLoginURI = m.InitiateLoginURI
	updated.RequestURIs = slices.Clone(m.RequestURIs)
	updated.RequestObjectSigningAlg = m.RequestObjectSigningAlg
	updated.RequestObjectEncryptionAlg = m.RequestObjectEncryptionAlg
	updated.RequestObjectEncryptionEnc = m.RequestObjectEncryptionEnc
	updated.IDTokenEncryptedResponseAlg = m.IDTokenEncryptedResponseAlg
	updated.IDTokenEncryptedResponseEnc = m.IDTokenEncryptedResponseEnc
	updated.UserInfoEncryptedResponseAlg = m.UserInfoEncryptedResponseAlg
	updated.UserInfoEncryptedResponseEnc = m.UserInfoEncryptedResponseEnc
	updated.AuthorizationEncryptedResponseAlg = m.AuthorizationEncryptedResponseAlg
	updated.AuthorizationEncryptedResponseEnc = m.AuthorizationEncryptedResponseEnc
	updated.IntrospectionEncryptedResponseAlg = m.IntrospectionEncryptedResponseAlg
	updated.IntrospectionEncryptedResponseEnc = m.IntrospectionEncryptedResponseEnc
	updated.PostLogoutRedirectURIs = slices.Clone(m.PostLogoutRedirectURIs)
	updated.BackchannelLogoutURI = m.BackchannelLogoutURI
	updated.BackchannelLogoutSessionRequired = m.BackchannelLogoutSessionRequired
	return &updated
}

// ratAllowedScopes projects the immutable scope ceiling from a verified RAT.
// A nil RAT is treated as unrestricted defensively; the verifier only returns
// nil on failure, and callers invoke this helper after checking ok.
func ratAllowedScopes(rat *store.RegistrationAccessToken) []string {
	if rat == nil || len(rat.AllowedScopes) == 0 {
		return nil
	}
	return slices.Clone(rat.AllowedScopes)
}

func validateManageUpdateRequest(existing *store.Client, clientID string, extras metadataExtras) error {
	switch {
	case len(extras.RegAccessToken) != 0:
		return errors.New("request MUST NOT include the registration_access_token field")
	case len(extras.RegClientURI) != 0:
		return errors.New("request MUST NOT include the registration_client_uri field")
	case len(extras.ClientSecretExp) != 0:
		return errors.New("request MUST NOT include the client_secret_expires_at field")
	case len(extras.ClientIDIssuedAt) != 0:
		return errors.New("request MUST NOT include the client_id_issued_at field")
	}
	if extras.ClientID != clientID { // absent included: RFC 7592 §2.2 requires the member
		return errInvalidClientMetadata("client_id is immutable")
	}
	if len(extras.ClientSecret) != 0 {
		if err := validateManageClientSecret(existing, extras.ClientSecret); err != nil {
			return err
		}
	}
	return nil
}

func validateManageClientSecret(existing *store.Client, raw json.RawMessage) error {
	const mismatch = "provided client_secret does not match the authenticated client's one"
	if string(raw) == "null" {
		return errors.New(mismatch)
	}
	var presented string
	if err := json.Unmarshal(raw, &presented); err != nil {
		return errors.New(mismatch)
	}
	if existing == nil || existing.SecretHash == "" {
		return errors.New(mismatch)
	}
	if err := (&clientauth.Argon2id{}).Verify(presented, existing.SecretHash); err != nil {
		return errors.New(mismatch)
	}
	return nil
}

// secretMaterialForUpdate decides which secret material the updated
// client record should carry. Switching from confidential to public
// clears the hash. Switching from public to confidential mints a
// fresh client_secret and returns both the raw value (for the RFC
// 7592 response body) and its hash (for persistence). Confidential
// to confidential updates preserve the existing hash so metadata
// edits do not silently rotate credentials.
func secretMaterialForUpdate(existing *store.Client, confidential, highEntropy bool) (raw, hash string, err error) {
	if !confidential {
		return "", "", nil
	}
	if existing == nil {
		return "", "", errors.New("registrationendpoint: existing client is required for secret update")
	}
	if existing.SecretHash == "" {
		raw, hash, err := newClientSecret(highEntropy)
		if err != nil {
			return "", "", err
		}
		return raw, hash, nil
	}
	return "", existing.SecretHash, nil
}

// handleDelete implements DELETE /register/{client_id} (RFC 7592 §2.3) and
// answers 204. In order, it removes the client's shared signals stream with
// its queued events, the client record and the RAT, then revokes the
// client's refresh tokens, grants and access tokens
// ([cascadeRevokeByClient]), sends Back-Channel Logout and calls the
// embedder's hooks. A failure up to the client record answers 500 and leaves
// the registration for a retry; a later one is reported and does not change
// the response.
func handleDelete(w http.ResponseWriter, r *http.Request, deps Deps, clientID string) {
	ctx := r.Context()
	client, _, ok := verifyRAT(ctx, w, r, deps, clientID)
	if !ok {
		return
	}
	snapshot, snapshotErr := snapshotDeletedClient(ctx, deps, client)
	// The stream goes before the client; see [deleteSSFStream]. A failure
	// leaves the registration in place for the RP to retry.
	if err := deleteSSFStream(ctx, deps, clientID, true); err != nil {
		failRegistration(ctx, w, deps, serverFault(auditevent.StageSSFStreamDelete, clientID, err))
		return
	}
	// Delete the client record first, then the RAT. The reverse
	// order produces the unrecoverable state "RAT gone, client
	// alive": the RP gets a 500 but can no longer invoke the
	// management endpoint to retry. This order keeps the client /
	// RAT pair recoverable in every failure shape:
	//   - client delete fails  → RP retries.
	//   - client delete OK,
	//     RAT delete fails     → client is gone (the goal); the RAT row
	//                             is harmless garbage because no client
	//                             can authenticate to it. Logged so the
	//                             operator garbage-collects on schedule.
	if err := deps.Clients.DeleteClient(ctx, clientID); err != nil && !errors.Is(err, store.ErrNotFound) {
		failRegistration(ctx, w, deps, serverFault(auditevent.StageClientDelete, clientID, err))
		return
	}
	// From here the deletion is done and cannot be retried.
	cleanup, cancel := timex.Detach(ctx, timex.DetachTimeout)
	defer cancel()
	if err := deps.RegistrationAccessTokens.Delete(cleanup, clientID); err != nil && !errors.Is(err, store.ErrNotFound) {
		// Client is already gone; logging the orphan RAT lets the
		// operator clean it up out-of-band. The RP still observes
		// the 204 because the registration is, from its perspective,
		// fully removed.
		endpointsupport.LogFault(cleanup, deps.audit(), "the registration access token of a deleted client could not be deleted",
			serverFault(auditevent.StageRegistrationTokenSave, clientID, err))
	}
	// In-tree cascade: probe optional [store.RevokeByClient]
	// implementations on the supplied refresh / grant substores so a
	// deleted client takes its outstanding tokens / consent with it
	// without requiring the embedder to hand-roll the cascade.
	// A backend that does not implement the optional interface is
	// skipped; see [cascadeRevokeByClient].
	cascadeRevokeByClient(cleanup, deps, clientID)
	_ = deleteSSFStream(cleanup, deps, clientID, false) // reported by the helper
	if snapshotErr != nil && (deps.OnClientDeletedSnapshot != nil || deps.Backchannel != nil && backchannel.TellsOfDeletion(client)) {
		audit.EmitDetached(ctx, deps.audit(), audit.Event{
			Name:     string(auditevent.AuditDCRCascadeSubjectSnapshotFailed),
			Level:    audit.LevelError,
			Message:  "dynamic client deletion skipped its back-channel logout and snapshot hook",
			ClientID: clientID,
			Extras:   auditevent.FailureExtras(auditevent.StageGrantLookup, false),
			Cause:    snapshotErr,
		})
	}
	notifyClientDeleted(ctx, deps, clientID, snapshot)
	deps.audit().Emit(ctx, audit.Event{
		Name:     auditDCRClientDeleted,
		Level:    audit.LevelInfo,
		Message:  "client deleted via RFC 7592",
		ClientID: clientID,
	})
	httpx.StampNoStore(w)
	w.WriteHeader(http.StatusNoContent)
}

// notifyClientDeleted runs Back-Channel Logout and the embedder's hooks for
// a deleted client. The hooks get a time budget of their own, after the
// logout fan-out has spent its.
func notifyClientDeleted(ctx context.Context, deps Deps, clientID string, snapshot backchannel.ClientDeletionSnapshot) {
	if snapshot.Client != nil && deps.Backchannel != nil {
		if _, err := deps.Backchannel.NotifyClientDeleted(ctx, snapshot); err != nil {
			endpointsupport.LogFault(ctx, deps.audit(), "a deleted client could not be told by back-channel logout",
				serverFault(auditevent.StageClientDelete, clientID, err))
		}
	}
	hooks, cancel := timex.Detach(ctx, timex.DetachTimeout)
	defer cancel()
	if snapshot.Client != nil && deps.OnClientDeletedSnapshot != nil {
		if err := deps.OnClientDeletedSnapshot(hooks, snapshot.Client, slices.Clone(snapshot.Subjects)); err != nil {
			endpointsupport.LogFault(hooks, deps.audit(), "the OnClientDeletedSnapshot hook of a deleted client failed",
				serverFault(auditevent.StageClientDelete, clientID, err))
		}
	}
	if deps.OnClientDeleted != nil {
		// A failure does not roll the deletion back: re-creating the record
		// under the same id would clash with the RFC 7591 §3 contract.
		if err := deps.OnClientDeleted(hooks, clientID); err != nil {
			endpointsupport.LogFault(hooks, deps.audit(), "the OnClientDeleted hook of a deleted client failed",
				serverFault(auditevent.StageClientDelete, clientID, err))
		}
	}
}

// snapshotDeletedClient captures what the notifications need before the
// client and its grants are gone. It is empty when that cannot be read.
func snapshotDeletedClient(ctx context.Context, deps Deps, client *store.Client) (backchannel.ClientDeletionSnapshot, error) {
	if client == nil || deps.GrantSubjects == nil {
		return backchannel.ClientDeletionSnapshot{}, nil
	}
	page, err := deps.GrantSubjects.ListSubjectsByClient(ctx, client.ID, "", deps.MaxDeleteSubjects)
	if err != nil {
		return backchannel.ClientDeletionSnapshot{}, err
	}
	if page.NextCursor != "" {
		deps.logger().WarnContext(ctx, "a deleted client has more subjects than its logout and snapshot hook cover",
			"client_id", client.ID, "endpoint", string(auditevent.EndpointRegistration), "limit", deps.MaxDeleteSubjects)
	}
	if len(page.Subjects) > deps.MaxDeleteSubjects {
		page.Subjects = page.Subjects[:deps.MaxDeleteSubjects]
	}
	return backchannel.ClientDeletionSnapshot{
		Client:     cloneClientForDeletion(client),
		Subjects:   slices.Clone(page.Subjects),
		NextCursor: page.NextCursor,
	}, nil
}

func cloneClientForDeletion(client *store.Client) *store.Client {
	snapshot := *client
	snapshot.RedirectURIs = slices.Clone(client.RedirectURIs)
	snapshot.PostLogoutRedirectURIs = slices.Clone(client.PostLogoutRedirectURIs)
	snapshot.GrantTypes = slices.Clone(client.GrantTypes)
	snapshot.ResponseTypes = slices.Clone(client.ResponseTypes)
	snapshot.Scopes = slices.Clone(client.Scopes)
	snapshot.Resources = slices.Clone(client.Resources)
	snapshot.Contacts = slices.Clone(client.Contacts)
	snapshot.DefaultACRValues = slices.Clone(client.DefaultACRValues)
	snapshot.RequestURIs = slices.Clone(client.RequestURIs)
	snapshot.JWKs = append(json.RawMessage(nil), client.JWKs...)
	if client.DefaultMaxAge != nil {
		value := *client.DefaultMaxAge
		snapshot.DefaultMaxAge = &value
	}
	return &snapshot
}

// clientToResponse projects a [store.Client] back onto the RFC 7591
// §3.2.1 response shape. The function is shared by handleRead and
// handleUpdate; rotatedRAT is the freshly minted RAT for the update
// path and "" for reads. Every metadata field the persistent record
// carries is echoed so an RFC 7592 round-trip preserves the values
// the client originally registered.
func clientToResponse(c *store.Client, deps Deps, rotatedRAT, rawSecret string) registrationResponse {
	profile := deps.profilePolicy()
	userInfoAlg := normalizeSignedResponseAlg(c.UserInfoSignedResponseAlg)
	if userInfoAlg == "" && c.UserInfoEncryptedResponseAlg != "" {
		userInfoAlg = profile.opAlg()
	}
	authorizationAlg := profile.opAlg()
	if deps.Discovery != nil && len(deps.Discovery.AuthorizationSigningAlgValuesSupported) == 0 {
		authorizationAlg = ""
	}
	return registrationResponse{
		ClientID:                          c.ID,
		ClientIDIssuedAt:                  c.ClientIDIssuedAt,
		ClientSecret:                      rawSecret,
		ClientSecretExpiresAt:             0,
		RegistrationAccessToken:           rotatedRAT,
		RegistrationClientURI:             registrationClientURI(deps.Issuer, deps.MountPrefix, deps.RegisterPath, c.ID),
		RedirectURIs:                      slices.Clone(c.RedirectURIs),
		GrantTypes:                        slices.Clone(c.GrantTypes),
		ResponseTypes:                     slices.Clone(c.ResponseTypes),
		Scope:                             strings.Join(c.Scopes, " "),
		TokenEndpointAuthMethod:           c.TokenEndpointAuthMethod,
		TokenEndpointAuthSigningAlg:       c.TokenEndpointAuthSigningAlg,
		TLSClientAuthSubjectDN:            c.TLSClientAuthSubjectDN,
		TLSClientAuthSANDNS:               c.TLSClientAuthSANDNS,
		TLSClientAuthSANURI:               c.TLSClientAuthSANURI,
		TLSClientAuthSANIP:                c.TLSClientAuthSANIP,
		TLSClientAuthSANEmail:             c.TLSClientAuthSANEmail,
		ApplicationType:                   c.ApplicationType,
		SubjectType:                       c.SubjectType,
		IDTokenAlg:                        c.IDTokenSignedResponseAlg,
		SectorIdentifierURI:               c.SectorIdentifierURI,
		ClientName:                        c.ClientName,
		ClientURI:                         c.ClientURI,
		LogoURI:                           c.LogoURI,
		PolicyURI:                         c.PolicyURI,
		TosURI:                            c.TosURI,
		JWKsURI:                           c.JWKsURI,
		JWKs:                              append(json.RawMessage(nil), c.JWKs...),
		Contacts:                          slices.Clone(c.Contacts),
		DefaultMaxAge:                     clone.Int64Ptr(c.DefaultMaxAge),
		RequireAuthTime:                   c.RequireAuthTime,
		DefaultACRValues:                  slices.Clone(c.DefaultACRValues),
		InitiateLoginURI:                  c.InitiateLoginURI,
		RequestURIs:                       slices.Clone(c.RequestURIs),
		RequestObjectSigningAlg:           c.RequestObjectSigningAlg,
		RequestObjectEncryptionAlg:        c.RequestObjectEncryptionAlg,
		RequestObjectEncryptionEnc:        c.RequestObjectEncryptionEnc,
		IDTokenEncryptedResponseAlg:       c.IDTokenEncryptedResponseAlg,
		IDTokenEncryptedResponseEnc:       c.IDTokenEncryptedResponseEnc,
		UserInfoEncryptedResponseAlg:      c.UserInfoEncryptedResponseAlg,
		UserInfoEncryptedResponseEnc:      c.UserInfoEncryptedResponseEnc,
		AuthorizationEncryptedResponseAlg: c.AuthorizationEncryptedResponseAlg,
		AuthorizationEncryptedResponseEnc: c.AuthorizationEncryptedResponseEnc,
		IntrospectionEncryptedResponseAlg: c.IntrospectionEncryptedResponseAlg,
		IntrospectionEncryptedResponseEnc: c.IntrospectionEncryptedResponseEnc,
		IntrospectionSignedResponseAlg:    normalizeSignedResponseAlg(c.IntrospectionSignedResponseAlg),
		PostLogoutRedirectURIs:            slices.Clone(c.PostLogoutRedirectURIs),
		BackchannelLogoutURI:              c.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:  c.BackchannelLogoutSessionRequired,
		UserInfoSignedResponseAlg:         userInfoAlg,
		AuthorizationSignedResponseAlg:    authorizationAlg,
		RequireSignedRequestObject:        profile.requireSignedRequestObject,
	}
}
