package clientauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/libraz/go-oidc-provider/internal/argon2id"
	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/dpop"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

func newConfidentialClient(tb testing.TB, secret string) *store.Client {
	tb.Helper()
	v := smallArgon2id()
	hash, err := v.Hash(secret)
	if err != nil {
		tb.Fatalf("Hash: %v", err)
	}
	return &store.Client{
		ID:                      "client-1",
		SecretHash:              hash,
		TokenEndpointAuthMethod: string(clientauth.MethodSecretBasic),
	}
}

// smallArgon2id returns an Argon2id verifier whose parameters are at
// the OWASP floor of [argon2id.DefaultPolicy] so the test runs as fast as
// the floor allows; the verifier rejects sub-floor parameters.
func smallArgon2id() *clientauth.Argon2id {
	policy := argon2id.DefaultPolicy()
	return &clientauth.Argon2id{Params: clientauth.Argon2idParams{
		Memory:      policy.MinMemory,
		Iterations:  policy.MinIterations,
		Parallelism: 1,
		SaltLength:  8,
		KeyLength:   16,
	}}
}

func TestVerifyClient_BasicAuth_Success(t *testing.T) {
	t.Parallel()

	client := newConfidentialClient(t, "topsecret")
	form := url.Values{}
	req := newPostRequest(t, form, "client-1", "topsecret")
	creds, err := clientauth.Parse(req)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	verified, err := clientauth.VerifyClient(context.Background(), creds, client, clientauth.VerifyOpts{
		SecretVerifier: smallArgon2id(),
	})
	if err != nil {
		t.Fatalf("VerifyClient: %v", err)
	}
	if verified.Method != clientauth.MethodSecretBasic {
		t.Errorf("method=%v", verified.Method)
	}
}

func TestVerifyClient_WrongSecretYieldsCredentialsInvalid(t *testing.T) {
	t.Parallel()

	client := newConfidentialClient(t, "topsecret")
	req := newPostRequest(t, url.Values{}, "client-1", "wrong-secret")
	creds, err := clientauth.Parse(req)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	_, err = clientauth.VerifyClient(context.Background(), creds, client, clientauth.VerifyOpts{
		SecretVerifier: smallArgon2id(),
	})
	if !errors.Is(err, clientauth.ErrCredentialsInvalid) {
		t.Errorf("err=%v want ErrCredentialsInvalid", err)
	}
}

func TestVerifyClient_PublicClientCannotUseBasic(t *testing.T) {
	t.Parallel()

	public := &store.Client{
		ID:                      "spa",
		PublicClient:            true,
		TokenEndpointAuthMethod: string(clientauth.MethodNone),
	}
	req := newPostRequest(t, url.Values{}, "spa", "anything")
	creds, err := clientauth.Parse(req)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	_, err = clientauth.VerifyClient(context.Background(), creds, public, clientauth.VerifyOpts{
		SecretVerifier: smallArgon2id(),
	})
	if !errors.Is(err, clientauth.ErrCredentialsInvalid) {
		t.Errorf("err=%v want ErrCredentialsInvalid", err)
	}
}

func TestVerifyClient_PublicClientNonePath(t *testing.T) {
	t.Parallel()

	public := &store.Client{
		ID:                      "spa",
		PublicClient:            true,
		TokenEndpointAuthMethod: string(clientauth.MethodNone),
	}
	form := url.Values{}
	form.Set("client_id", "spa")
	req := newPostRequest(t, form, "", "")
	creds, err := clientauth.Parse(req)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	verified, err := clientauth.VerifyClient(context.Background(), creds, public, clientauth.VerifyOpts{})
	if err != nil {
		t.Fatalf("VerifyClient: %v", err)
	}
	if verified.Method != clientauth.MethodNone {
		t.Errorf("method=%v", verified.Method)
	}
}

// TestVerifyClient_AllowedMethodsRejectsOutOfPolicy pins the policy
// layer above the JOSE parser: a presented method weaker than the
// policy requires is rejected even though it would independently
// authenticate the client on the registered method alone.
//
// Tracks: CVE-2026-16093 — a weaker authentication method (here,
// client_secret_basic) satisfied a policy that required private_key_jwt.
// The generic "none never parses" half of the same class is pinned by
// TestParseSigned_CaseVariantNoneRejected.
func TestVerifyClient_AllowedMethodsRejectsOutOfPolicy(t *testing.T) {
	t.Parallel()

	client := newConfidentialClient(t, "topsecret")
	req := newPostRequest(t, url.Values{}, "client-1", "topsecret")
	creds, err := clientauth.Parse(req)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	_, err = clientauth.VerifyClient(context.Background(), creds, client, clientauth.VerifyOpts{
		SecretVerifier: smallArgon2id(),
		// FAPI 2.0 §3.1.3: only private_key_jwt / tls_client_auth /
		// self_signed_tls_client_auth are accepted. The presented
		// client_secret_basic credential MUST be rejected even though
		// the client is registered for it.
		AllowedMethods: []clientauth.Method{clientauth.MethodPrivateKeyJWT},
	})
	if !errors.Is(err, clientauth.ErrCredentialsInvalid) {
		t.Errorf("err=%v want ErrCredentialsInvalid", err)
	}
}

func TestVerifyClient_AllowedMethodsAcceptsListed(t *testing.T) {
	t.Parallel()

	client := newConfidentialClient(t, "topsecret")
	req := newPostRequest(t, url.Values{}, "client-1", "topsecret")
	creds, err := clientauth.Parse(req)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	verified, err := clientauth.VerifyClient(context.Background(), creds, client, clientauth.VerifyOpts{
		SecretVerifier: smallArgon2id(),
		AllowedMethods: []clientauth.Method{
			clientauth.MethodSecretBasic,
			clientauth.MethodPrivateKeyJWT,
		},
	})
	if err != nil {
		t.Fatalf("VerifyClient: %v", err)
	}
	if verified.Method != clientauth.MethodSecretBasic {
		t.Errorf("method=%v", verified.Method)
	}
}

func TestVerifyClient_AllowedMethodsEmptyMeansNoOverride(t *testing.T) {
	t.Parallel()

	// Empty AllowedMethods is the default no-policy state and MUST
	// behave identically to the pre-Wave-G2 path: the registered
	// client's TokenEndpointAuthMethod is the only gate.
	client := newConfidentialClient(t, "topsecret")
	req := newPostRequest(t, url.Values{}, "client-1", "topsecret")
	creds, err := clientauth.Parse(req)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	verified, err := clientauth.VerifyClient(context.Background(), creds, client, clientauth.VerifyOpts{
		SecretVerifier: smallArgon2id(),
	})
	if err != nil {
		t.Fatalf("VerifyClient: %v", err)
	}
	if verified.Method != clientauth.MethodSecretBasic {
		t.Errorf("method=%v", verified.Method)
	}
}

func TestVerifyClient_NilClientReturnsCredentialsInvalid(t *testing.T) {
	t.Parallel()

	req := newPostRequest(t, url.Values{}, "client-1", "x")
	creds, _ := clientauth.Parse(req)
	_, err := clientauth.VerifyClient(context.Background(), creds, nil, clientauth.VerifyOpts{
		SecretVerifier: smallArgon2id(),
	})
	if !errors.Is(err, clientauth.ErrCredentialsInvalid) {
		t.Errorf("err=%v want ErrCredentialsInvalid", err)
	}
}

func TestVerifyClient_ClientIDMismatch(t *testing.T) {
	t.Parallel()

	client := newConfidentialClient(t, "x")
	creds := &clientauth.Credentials{
		ClientID:    "other-id",
		Method:      clientauth.MethodSecretBasic,
		SecretBasic: "x",
	}
	_, err := clientauth.VerifyClient(context.Background(), creds, client, clientauth.VerifyOpts{
		SecretVerifier: smallArgon2id(),
	})
	if !errors.Is(err, clientauth.ErrClientMismatch) {
		t.Errorf("err=%v want ErrClientMismatch", err)
	}
}

// --- private_key_jwt --------------------------------------------------------

type staticResolver struct{ keys *josev4.JSONWebKeySet }

func (r staticResolver) JWKS(_ context.Context, _ string) (*josev4.JSONWebKeySet, error) {
	return r.keys, nil
}

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

type fixedDPoPClock struct{ now time.Time }

func (c fixedDPoPClock) Now() time.Time { return c.now }

type mutableClock struct{ now time.Time }

func (c *mutableClock) Now() time.Time { return c.now }

type recordingJTIStore struct {
	jti       string
	expiresAt time.Time
}

func (s *recordingJTIStore) Mark(_ context.Context, jti string, expiresAt time.Time) error {
	if s.jti == jti {
		return store.ErrAlreadyConsumed
	}
	s.jti = jti
	s.expiresAt = expiresAt
	return nil
}

func (s *recordingJTIStore) Has(_ context.Context, jti string) (bool, error) {
	return s.jti == jti, nil
}

func TestPrivateKeyJWTVerifier_HappyPath(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key:       &priv.PublicKey,
		KeyID:     "rp-key-1",
		Algorithm: string(josev4.ES256),
		Use:       "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential, the token endpoint URL.
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": tokenAud,
		"jti": "j-1",
		"iat": now.Add(-30 * time.Second).Unix(),
		"exp": now.Add(2 * time.Minute).Unix(),
	})

	jtiStore := inmem.New(inmem.WithClock(fixedClock{now: now})).ConsumedJTIs()
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: pubKeys},
		JTIStore: jtiStore,
		Audience: tokenAud,
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// Replay must be rejected.
	if err := v.Verify(context.Background(), "client-1", assertion); !errors.Is(err, clientauth.ErrAssertionReplayed) {
		t.Fatalf("replay err=%v want ErrAssertionReplayed", err)
	}
}

func TestPrivateKeyJWTVerifier_RejectsBadAudience(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1", "sub": "client-1",
		"aud": "https://op.test/wrong",
		"jti": "j-2",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: pubKeys},
		JTIStore: inmem.New(inmem.WithClock(fixedClock{now: now})).ConsumedJTIs(),
		Audience: "https://op.test/oidc/token",
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); !errors.Is(err, clientauth.ErrAssertionMalformed) {
		t.Errorf("err=%v want ErrAssertionMalformed", err)
	}
}

// TestPrivateKeyJWTVerifier_RejectsExpired pins that a client_assertion
// whose "exp" has already passed is refused rather than accepted on an
// unchecked or loosely-checked expiry claim.
//
// Tracks: CVE-2026-53431 — a client_assertion JWT with an expired,
// unbound, or otherwise unchecked exp/iat/aud claim was still accepted
// for client authentication.
func TestPrivateKeyJWTVerifier_RejectsExpired(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1", "sub": "client-1",
		"aud": "https://op.test/oidc/token",
		"jti": "j-3",
		"iat": now.Add(-10 * time.Minute).Unix(),
		"exp": now.Add(-5 * time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: pubKeys},
		JTIStore: inmem.New(inmem.WithClock(fixedClock{now: now})).ConsumedJTIs(),
		Audience: "https://op.test/oidc/token",
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); !errors.Is(err, clientauth.ErrAssertionMalformed) {
		t.Errorf("err=%v want ErrAssertionMalformed", err)
	}
}

// TestPrivateKeyJWTVerifier_AudIssuer_AcceptedViaAuxAudiences pins the
// FAPI 2.0 §5.2.2 dialect of private_key_jwt: aud == AS issuer (not
// token endpoint URL). The verifier accepts it via AuxAudiences.
//
// Tracks: OIDF/IETF coordinated disclosure CVE-2025-27370 (OIDC) and
// CVE-2025-27371 (OAuth 2.0 / RFC 7523bis) — "private_key_jwt aud
// confusion": clients reusing one keypair across multiple ASs could be
// impersonated by a malicious AS that advertised the honest AS's token
// endpoint as its own. Spec fix promotes "aud SHOULD be issuer" to MUST,
// so OPs MUST accept aud == issuer. Stored under FAPI 2.0 lineage.
func TestPrivateKeyJWTVerifier_AudIssuer_AcceptedViaAuxAudiences(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const issuer = "https://op.test/oidc"
	const tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": issuer, // FAPI 2.0 form.
		"jti": "j-aud-iss",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver:     staticResolver{keys: pubKeys},
		JTIStore:     inmem.New(inmem.WithClock(fixedClock{now: now})).ConsumedJTIs(),
		Audience:     tokenAud,
		AuxAudiences: []string{issuer},
		Clock:        fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); err != nil {
		t.Fatalf("Verify aud=issuer: %v", err)
	}
}

// TestPrivateKeyJWTVerifier_AudOtherAS_Rejected confirms a client_assertion
// whose aud names a *different* authorization server is rejected, even
// when the keypair is otherwise valid. This is the negative half of the
// CVE-2025-27370 / CVE-2025-27371 fix: a malicious AS_att cannot relay
// an assertion forged "aud=AS_hon/token" to AS_hon, because AS_hon's
// expected aud set must not contain AS_att's identifier.
//
// Tracks: GHSA-fch4-3c6x-j4gc (Authlib) — an RFC 7523 JWT bearer
// grant checked only that an assertion carried an aud, not that the aud
// named this AS, so an assertion minted for a sibling AS sharing the
// signing key was accepted. The same binding governs client_assertion.
func TestPrivateKeyJWTVerifier_AudOtherAS_Rejected(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": "https://attacker.example/as", // unrelated AS.
		"jti": "j-aud-foreign",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver:     staticResolver{keys: pubKeys},
		JTIStore:     inmem.New(inmem.WithClock(fixedClock{now: now})).ConsumedJTIs(),
		Audience:     "https://op.test/oidc/token",
		AuxAudiences: []string{"https://op.test/oidc"},
		Clock:        fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); !errors.Is(err, clientauth.ErrAssertionMalformed) {
		t.Fatalf("foreign-aud err=%v want ErrAssertionMalformed", err)
	}
}

// TestPrivateKeyJWTVerifier_AudArrayWithExtraneous_StillAccepted confirms
// that an "aud" array containing the expected value plus extras is
// accepted (RFC 7519 §4.1.3 allows an array). This guards against
// over-aggressive aud handling that would break legitimate clients
// while fixing CVE-2025-27370/27371.
func TestPrivateKeyJWTVerifier_AudArrayWithExtraneous_StillAccepted(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": []string{"https://other.example/as", tokenAud},
		"jti": "j-aud-array",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: pubKeys},
		JTIStore: inmem.New(inmem.WithClock(fixedClock{now: now})).ConsumedJTIs(),
		Audience: tokenAud,
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); err != nil {
		t.Fatalf("aud array: %v", err)
	}
}

func TestPrivateKeyJWTVerifier_RejectsAlgOutsideClientPin(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	jwks, err := json.Marshal(pubKeys)
	if err != nil {
		t.Fatalf("jsonMarshal JWKS: %v", err)
	}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	st := inmem.New(inmem.WithClock(fixedClock{now: now}))
	if err := st.RegisterClient(context.Background(), &store.Client{
		ID:                          "client-1",
		TokenEndpointAuthMethod:     string(clientauth.MethodPrivateKeyJWT),
		TokenEndpointAuthSigningAlg: "PS256",
		JWKs:                        jwks,
	}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	resolver, err := clientauth.NewStoreJWKSResolver(st.Clients())
	if err != nil {
		t.Fatalf("NewStoreJWKSResolver: %v", err)
	}
	const tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": tokenAud,
		"jti": "j-alg-pin",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: resolver,
		JTIStore: st.ConsumedJTIs(),
		Audience: tokenAud,
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); !errors.Is(err, clientauth.ErrCredentialsInvalid) {
		t.Fatalf("err=%v want ErrCredentialsInvalid", err)
	}
}

// TestPrivateKeyJWTVerifier_JTIReplay_Rejected pins the RFC 7523 §3
// requirement that a private_key_jwt assertion's jti MUST NOT be
// replayed within its lifetime.
//
// Tracks:
//   - CVE-2020-15222 / GHSA-mh3m-8c74-74xh (an OAuth library before 0.31.0) — jti
//     uniqueness was not enforced for private_key_jwt, so an
//     intercepted assertion could be replayed to authenticate the
//     client repeatedly.
//   - GHSA-v3q9-2p3m-7g43 (the same 2020 cluster) — same defect
//     class re-disclosed under a separate GHSA; the structural
//     mitigation is identical (per-jti single-use within the
//     assertion's exp window).
//
// Equivalent to CWE-345 "Insufficient Verification of Data
// Authenticity". This test exercises both halves: first call succeeds,
// second call with the same assertion fails with ErrAssertionReplayed.
func TestPrivateKeyJWTVerifier_JTIReplay_Rejected(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": tokenAud,
		"jti": "j-replay",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: pubKeys},
		JTIStore: inmem.New(inmem.WithClock(fixedClock{now: now})).ConsumedJTIs(),
		Audience: tokenAud,
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	if err := v.Verify(context.Background(), "client-1", assertion); !errors.Is(err, clientauth.ErrAssertionReplayed) {
		t.Fatalf("replay err=%v want ErrAssertionReplayed", err)
	}
}

func TestPrivateKeyJWTVerifier_JTIKeyScopedByClient(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": tokenAud,
		"jti": "shared-jti",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	jtis := &recordingJTIStore{}
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: pubKeys},
		JTIStore: jtis,
		Audience: tokenAud,
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if jtis.jti != "clientassertion:client-1:shared-jti" {
		t.Fatalf("jti key=%q want clientassertion:client-1:shared-jti", jtis.jti)
	}
	if want := now.Add(2 * time.Minute); !jtis.expiresAt.Equal(want) {
		t.Fatalf("expiresAt=%s want %s", jtis.expiresAt, want)
	}
}

func TestPrivateKeyJWTVerifier_JTIReplayRejectedThroughLeeway(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	clk := &mutableClock{now: now}
	const tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": tokenAud,
		"jti": "leeway-replay",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: pubKeys},
		JTIStore: inmem.New(inmem.WithClock(clk)).ConsumedJTIs(),
		Audience: tokenAud,
		Clock:    clk.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); err != nil {
		t.Fatalf("first verify: %v", err)
	}

	clk.now = now.Add(time.Minute + 30*time.Second)
	if err := v.Verify(context.Background(), "client-1", assertion); !errors.Is(err, clientauth.ErrAssertionReplayed) {
		t.Fatalf("leeway replay err=%v want ErrAssertionReplayed", err)
	}
}

func TestPrivateKeyJWTVerifier_OverlongExpRejected(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": tokenAud,
		"jti": "long-exp",
		"iat": now.Unix(),
		"exp": now.Add(clientauth.MaxAssertionLifetime + clientauth.DefaultAssertionLeeway + time.Second).Unix(),
	})
	jtis := &recordingJTIStore{}
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: pubKeys},
		JTIStore: jtis,
		Audience: tokenAud,
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); !errors.Is(err, clientauth.ErrAssertionMalformed) {
		t.Fatalf("err=%v want ErrAssertionMalformed", err)
	}
	if jtis.jti != "" {
		t.Fatalf("overlong assertion marked jti key %q", jtis.jti)
	}
}

func TestPrivateKeyJWTVerifier_JTIDoesNotCollideWithDPoP(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubKeys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
	}}}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	jtis := inmem.New(inmem.WithClock(fixedClock{now: now})).ConsumedJTIs()
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": tokenAud,
		"jti": "shared-jti",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: pubKeys},
		JTIStore: jtis,
		Audience: tokenAud,
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); err != nil {
		t.Fatalf("assertion Verify: %v", err)
	}

	dpopVerifier, err := dpop.NewVerifier(dpop.VerifierConfig{
		JTIs:  jtis,
		Clock: fixedDPoPClock{now: now},
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	proof := signDPoPProof(t, priv, map[string]any{
		"jti": "shared-jti",
		"htm": "POST",
		"htu": tokenAud,
		"iat": now.Unix(),
	})
	if _, err := dpopVerifier.Verify(context.Background(), dpop.VerifyInput{
		ProofHeader: proof,
		Method:      "POST",
		URL:         mustParseURL(t, tokenAud),
		TLS:         true,
	}); err != nil {
		t.Fatalf("DPoP Verify with same raw jti: %v", err)
	}
}

// TestVerifyClient_PrivateKeyJWT_UnknownClient_DummyVerifyShim pins the
// timing-oracle defence for private_key_jwt: when [VerifyClient] is
// asked to authenticate against a nil registered client (e.g. unknown
// client_id), the rejection path MUST run the fixed-cost dummy ECDSA
// verify so the wall-clock budget mirrors the legitimate
// signature-verify branch. The test exercises the shim through the
// public surface: a single VerifyClient call against nil client with
// MethodPrivateKeyJWT exits via runDummyVerify, and the code-coverage
// hit on dummyJWTVerify is the regression guard.
//
// Tracks: M-CLIENTAUTH (security audit) — the original runDummyVerify
// only padded the secret-based methods, leaking client_id existence
// for OPs that accept private_key_jwt at the token endpoint.
//
// Tracks: CVE-2026-22746 (Spring Security) — DaoAuthenticationProvider
// skipped the password hash entirely when the principal did not exist,
// so "no such account" answered measurably faster than "wrong
// password" and the difference enumerated accounts. The same shape
// applies to a client_id at the token endpoint: an unknown client and a
// registered client presenting the wrong credential must cost the same,
// which means the rejection path has to perform the work rather than
// skip to the answer. The branches padded here are the structural ones
// — unknown client and client-id mismatch — because those are the two
// that would otherwise return before any cryptography ran.
func TestVerifyClient_PrivateKeyJWT_UnknownClient_DummyVerifyShim(t *testing.T) {
	t.Parallel()

	creds := &clientauth.Credentials{
		ClientID:     "client-1",
		Method:       clientauth.MethodPrivateKeyJWT,
		AssertionJWT: "irrelevant",
	}
	// nil client triggers the unknown-client branch; the verifier MUST
	// run the dummy shim before returning the structural error so the
	// rejection path consumes the same crypto work as a real verify.
	if _, err := clientauth.VerifyClient(context.Background(), creds, nil, clientauth.VerifyOpts{}); !errors.Is(err, clientauth.ErrCredentialsInvalid) {
		t.Fatalf("nil client VerifyClient: err=%v want ErrCredentialsInvalid", err)
	}

	// Repeat with non-nil but mismatched client (different ID): the
	// runDummyVerify call lives on the ErrClientMismatch path too, so
	// both structural-rejection branches share the timing shim.
	other := &store.Client{
		ID:                      "other-id",
		TokenEndpointAuthMethod: string(clientauth.MethodPrivateKeyJWT),
	}
	if _, err := clientauth.VerifyClient(context.Background(), creds, other, clientauth.VerifyOpts{}); !errors.Is(err, clientauth.ErrClientMismatch) {
		t.Fatalf("mismatch VerifyClient: err=%v want ErrClientMismatch", err)
	}
}

func TestPrivateKeyJWTVerifier_UnknownClient_RejectsCredentials(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	assertion := signAssertion(t, priv, "rp-key-1", map[string]any{
		"iss": "client-1", "sub": "client-1",
		"aud": "https://op.test/oidc/token",
		"jti": "j-4",
		"iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(),
	})
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: staticResolver{keys: &josev4.JSONWebKeySet{}}, // empty
		JTIStore: inmem.New(inmem.WithClock(fixedClock{now: now})).ConsumedJTIs(),
		Audience: "https://op.test/oidc/token",
		Clock:    fixedClock{now: now}.Now,
	}
	if err := v.Verify(context.Background(), "client-1", assertion); !errors.Is(err, clientauth.ErrCredentialsInvalid) {
		t.Errorf("err=%v want ErrCredentialsInvalid", err)
	}
}

// signAssertion builds a compact-serialised ES256 JWT signed with priv
// and the kid header set to keyID. Used by every private_key_jwt test in
// this file so each case can mutate just the claim payload.
func signAssertion(tb testing.TB, priv *ecdsa.PrivateKey, keyID string, claims map[string]any) string {
	tb.Helper()
	sk := josev4.SigningKey{
		Algorithm: josev4.ES256,
		Key: josev4.JSONWebKey{
			Key:       priv,
			KeyID:     keyID,
			Algorithm: string(josev4.ES256),
			Use:       "sig",
		},
	}
	signer, err := josev4.NewSigner(sk, (&josev4.SignerOptions{}).WithType("JWT"))
	if err != nil {
		tb.Fatalf("NewSigner: %v", err)
	}
	out, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		tb.Fatalf("Serialize: %v", err)
	}
	return out
}

func signDPoPProof(tb testing.TB, priv *ecdsa.PrivateKey, claims map[string]any) string {
	tb.Helper()
	jwk := josev4.JSONWebKey{Key: &priv.PublicKey}
	signer, err := josev4.NewSigner(
		josev4.SigningKey{Algorithm: josev4.ES256, Key: priv},
		(&josev4.SignerOptions{}).
			WithType("dpop+jwt").
			WithHeader("jwk", jwk),
	)
	if err != nil {
		tb.Fatalf("NewSigner: %v", err)
	}
	out, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		tb.Fatalf("Serialize: %v", err)
	}
	return out
}

func mustParseURL(tb testing.TB, raw string) *url.URL {
	tb.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		tb.Fatalf("url.Parse(%q): %v", raw, err)
	}
	return u
}
