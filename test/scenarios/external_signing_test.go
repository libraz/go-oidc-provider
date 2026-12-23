package scenarios_test

// Catalog: test/scenarios/catalog/external_signing.yaml (ESK-NNN)
// Spec:
//   - RFC 7515 — JSON Web Signature (abstract Sign)
//   - RFC 7517 — JSON Web Key
//   - OIDC Core 1.0 §10, §3.1.3.7 (ID Token validation via JWKS)
//   - NIST SP 800-57 — key lifecycle / HSM
//   - AWS KMS / GCP KMS / Azure Key Vault sign APIs (informational)

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// externalSigner stands in for a KMS or HSM key: it exposes Public and Sign,
// and nothing of the key type behind them.
type externalSigner struct {
	key      crypto.Signer
	calls    atomic.Int64
	reads    atomic.Int64
	denied   atomic.Pointer[error]
	replaced atomic.Pointer[replacedKey]
}

// replacedKey is the key a backend holds after a change; Public presents it
// only when follows is set.
type replacedKey struct {
	key     crypto.Signer
	follows bool
}

func (s *externalSigner) Public() crypto.PublicKey {
	s.reads.Add(1)
	if r := s.replaced.Load(); r != nil && r.follows {
		return r.key.Public()
	}
	return s.key.Public()
}

func (s *externalSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls.Add(1)
	if err := s.denied.Load(); err != nil {
		return nil, *err
	}
	if r := s.replaced.Load(); r != nil {
		return r.key.Sign(random, digest, opts)
	}
	return s.key.Sign(random, digest, opts)
}

// deny makes every later signature request fail with err.
func (s *externalSigner) deny(err error) { s.denied.Store(&err) }

func newExternalSigner(t *testing.T, alg op.SigningAlgorithm) *externalSigner {
	t.Helper()
	var key crypto.Signer
	var err error
	if alg == op.AlgRS256 {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatalf("generate the key: %v", err)
	}
	return &externalSigner{key: key}
}

// signWithExternal makes signer the OP's only signing key.
func signWithExternal(signer *externalSigner) testkit.Option {
	return testkit.WithOptions(op.WithKeyset(op.Keyset{{KeyID: "external", Signer: signer}}))
}

// eskPublishedKIDs returns the key IDs in the OP's JWKS.
func eskPublishedKIDs(t *testing.T, tk *testkit.Provider) []string {
	t.Helper()
	keys := sigAlgFetchJWKS(t, tk).Keys
	kids := make([]string, 0, len(keys))
	for _, key := range keys {
		kids = append(kids, key.KeyID)
	}
	return kids
}

// TestScenario_ESK_001_InProcessSignerStillIssuesIDToken is OOS — see catalog out_of_scope_reason.
func TestScenario_ESK_001_InProcessSignerStillIssuesIDToken(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: ESK-001 (see catalog out_of_scope_reason)")
}

// TestScenario_ESK_002_ExternalSignerPublicKeyInJWKS checks that an OP whose
// key is external signs with it and publishes its public half.
func TestScenario_ESK_002_ExternalSignerPublicKeyInJWKS(t *testing.T) {
	t.Parallel()
	signer := newExternalSigner(t, op.AlgES256)
	f := sigAlgRunFlow(t, op.AlgES256, signWithExternal(signer))
	if kids := eskPublishedKIDs(t, f.tk); !slices.Equal(kids, []string{"external"}) {
		t.Fatalf("published key IDs = %v, want the external key alone", kids)
	}
	published, ok := sigAlgFetchJWKS(t, f.tk).Keys[0].Key.(*ecdsa.PublicKey)
	if !ok || !published.Equal(signer.Public()) {
		t.Errorf("the published key is not the external signer's public key")
	}
	sigAlgAssertIssued(t, f.tk, f.tok.IDToken, op.AlgES256)
}

// TestScenario_ESK_003_ExternalIDTokenVerifiesViaRemoteJWKS checks an
// externally signed ID token with the key fetched from jwks_uri.
func TestScenario_ESK_003_ExternalIDTokenVerifiesViaRemoteJWKS(t *testing.T) {
	t.Parallel()
	for _, alg := range sigAlgBoth {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			f := sigAlgRunFlow(t, alg, signWithExternal(newExternalSigner(t, alg)))
			sigAlgAssertIssued(t, f.tk, f.tok.IDToken, alg)
		})
	}
}

// TestScenario_ESK_010_ExternalIDTokenAcceptedAsHint checks that an externally
// signed ID token is accepted as id_token_hint without asking the signer.
func TestScenario_ESK_010_ExternalIDTokenAcceptedAsHint(t *testing.T) {
	t.Parallel()
	signer := newExternalSigner(t, op.AlgES256)
	f := sigAlgRunFlow(t, op.AlgES256, signWithExternal(signer))
	authorize := func(hint string) scenariokit.CodeFlowResult {
		return scenariokit.RunCodeFlow(t, f.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
			ClientID: sigAlgClientID, RedirectURI: sigAlgCallback, Scope: "openid", PKCE: scenariokit.NewPKCEPair(""),
			Extra: map[string][]string{"id_token_hint": {hint}},
		})
	}
	before := signer.calls.Load()
	if got := authorize(f.tok.IDToken); got.Code == "" {
		t.Errorf("the hint was refused: %s %s", got.Error, got.ErrorDesc)
	}
	if after := signer.calls.Load(); after != before {
		t.Errorf("verifying the hint asked the signer %d times, want 0", after-before)
	}
}

// TestScenario_ESK_020_SignerInterfaceIsInterchangeable checks every JWT the
// OP issues with a key reached through crypto.Signer alone.
func TestScenario_ESK_020_SignerInterfaceIsInterchangeable(t *testing.T) {
	t.Parallel()
	for _, alg := range sigAlgBoth {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			sigAlgAssertEveryIssuer(t, alg, signWithExternal(newExternalSigner(t, alg)))
		})
	}
}

// TestScenario_ESK_021_ExternalSignerHonoursContextCancel is OOS — see catalog out_of_scope_reason.
func TestScenario_ESK_021_ExternalSignerHonoursContextCancel(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: ESK-021 (see catalog out_of_scope_reason)")
}

// TestScenario_ESK_022_ExternalKeyLifecycleSyncsToJWKS checks a rotated
// keyset: both external keys are published, the first one signs, and the
// retiring one is never asked to, so its backend may have disabled it.
func TestScenario_ESK_022_ExternalKeyLifecycleSyncsToJWKS(t *testing.T) {
	t.Parallel()
	current, retiring := newExternalSigner(t, op.AlgES256), newExternalSigner(t, op.AlgES256)
	retiring.deny(errors.New("key is disabled"))
	f := sigAlgRunFlow(t, op.AlgES256, testkit.WithOptions(op.WithKeyset(op.Keyset{
		{KeyID: "current", Signer: current}, {KeyID: "retiring", Signer: retiring},
	})))
	if kids := eskPublishedKIDs(t, f.tk); !slices.Equal(kids, []string{"current", "retiring"}) {
		t.Errorf("published key IDs = %v, want current and retiring", kids)
	}
	sigAlgAssertIssued(t, f.tk, f.tok.IDToken, op.AlgES256)
	if calls := retiring.calls.Load(); calls != 0 {
		t.Errorf("the retiring key was asked to sign %d times, want 0", calls)
	}
}

// TestScenario_ESK_023_PrivateKeyMaterialNeverExtracted checks that the OP
// issues with a signer that has no way to hand out its private key, and that
// each JWT costs one request to it.
func TestScenario_ESK_023_PrivateKeyMaterialNeverExtracted(t *testing.T) {
	t.Parallel()
	signer := newExternalSigner(t, op.AlgES256)
	f := sigAlgRunFlow(t, op.AlgES256, signWithExternal(signer))
	before := signer.calls.Load()
	sigAlgAssertIssued(t, f.tk, f.userinfoJWT(t), op.AlgES256)
	if calls := signer.calls.Load() - before; calls != 1 {
		t.Errorf("one signed UserInfo response asked the signer %d times, want 1", calls)
	}
}

// TestScenario_ESK_024_ReplacedKeyIssuesNothing checks that a signature by
// another key than the published one never reaches a client.
func TestScenario_ESK_024_ReplacedKeyIssuesNothing(t *testing.T) {
	t.Parallel()
	for _, alg := range sigAlgBoth {
		for name, follows := range map[string]bool{"public key kept": false, "public key follows": true} {
			t.Run(string(alg)+"/"+name, func(t *testing.T) {
				t.Parallel()
				signer := newExternalSigner(t, alg)
				var before int64
				got := eskTokenAfter(t, alg, signer, func() {
					before = signer.reads.Load()
					signer.replaced.Store(&replacedKey{key: newExternalSigner(t, alg).key, follows: follows})
				})
				if got.StatusCode != http.StatusInternalServerError || got.Raw["error"] != "server_error" {
					t.Errorf("status %d, body %v; want 500 server_error", got.StatusCode, got.Raw)
				}
				if reads := signer.reads.Load() - before; reads != 0 {
					t.Errorf("the public key was read %d times after construction, want 0", reads)
				}
			})
		}
	}
}

// eskDeniedToken redeems a code after the external signer starts to fail with
// cause, and returns the token response.
func eskDeniedToken(t *testing.T, cause error, extra ...testkit.Option) scenariokit.TokenResponse {
	t.Helper()
	signer := newExternalSigner(t, op.AlgES256)
	return eskTokenAfter(t, op.AlgES256, signer, func() { signer.deny(cause) }, extra...)
}

// eskTokenAfter runs a flow that signs with signer, obtains another code, and
// redeems it after change.
func eskTokenAfter(t *testing.T, alg op.SigningAlgorithm, signer *externalSigner, change func(), extra ...testkit.Option) scenariokit.TokenResponse {
	t.Helper()
	f := sigAlgRunFlow(t, alg, append(extra, signWithExternal(signer))...)
	pkce := scenariokit.NewPKCEPair("")
	flow := scenariokit.RunCodeFlow(t, f.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: sigAlgClientID, RedirectURI: sigAlgCallback, Scope: "openid", PKCE: pkce,
	})
	change()
	return scenariokit.ExchangeCode(t, f.tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: sigAlgCallback, Verifier: pkce.Verifier,
		ClientID: sigAlgClientID, ClientSecret: sigAlgSecret,
	})
}

// TestScenario_ESK_030_SignerTimeoutMapsToServerError checks that a signer
// that times out yields server_error, no token, and an audit event that names
// the stage and not the cause.
func TestScenario_ESK_030_SignerTimeoutMapsToServerError(t *testing.T) {
	t.Parallel()
	events := scenariokit.NewAuditCapture()
	got := eskDeniedToken(t, errors.New(storeFaultText), testkit.WithOptions(op.WithAuditLogger(events.Logger())))
	if got.StatusCode != http.StatusInternalServerError || got.Raw["error"] != "server_error" {
		t.Errorf("status %d, body %v; want 500 server_error", got.StatusCode, got.Raw)
	}
	for _, member := range []string{"access_token", "id_token", "refresh_token"} {
		if _, present := got.Raw[member]; present {
			t.Errorf("the refused response carries %s", member)
		}
	}
	requireServerErrorEvent(t, events, "token", "access_token_issue", sigAlgClientID, false)
}

// TestScenario_ESK_031_SignerPermissionDenialDoesNotLeak checks that the
// signer's own error text stays out of the token response.
func TestScenario_ESK_031_SignerPermissionDenialDoesNotLeak(t *testing.T) {
	t.Parallel()
	got := eskDeniedToken(t, errors.New("AccessDenied: role op-signer lacks kms:Sign"))
	if got.StatusCode != http.StatusInternalServerError || got.Raw["error"] != "server_error" {
		t.Errorf("status %d, body %v; want 500 server_error", got.StatusCode, got.Raw)
	}
	for member, value := range got.Raw {
		if text, _ := value.(string); strings.Contains(text, "AccessDenied") || strings.Contains(text, "op-signer") {
			t.Errorf("%s = %q carries the signer's error", member, text)
		}
	}
}

// TestScenario_ESK_040_FixturesTogglePerClientSigner is OOS — see catalog out_of_scope_reason.
func TestScenario_ESK_040_FixturesTogglePerClientSigner(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: ESK-040 (see catalog out_of_scope_reason)")
}
