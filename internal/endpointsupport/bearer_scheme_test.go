package endpointsupport_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/dpop"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

var errStoreDown = errors.New("store down")

// recordingJTIs counts marks in front of inner, or fails them all with err.
type recordingJTIs struct {
	store.ConsumedJTIStore
	marks int
	err   error
}

func (s *recordingJTIs) Mark(ctx context.Context, jti string, expiresAt time.Time) error {
	s.marks++
	if s.err != nil {
		return s.err
	}
	return s.ConsumedJTIStore.Mark(ctx, jti, expiresAt)
}

// failingOpaque cannot answer a lookup.
type failingOpaque struct{ store.OpaqueAccessTokenStore }

func (failingOpaque) Find(context.Context, string) (*store.OpaqueAccessToken, error) {
	return nil, errStoreDown
}

func withDPoP(t *testing.T, f *bearerFixture) *recordingJTIs {
	t.Helper()
	jtis := &recordingJTIs{ConsumedJTIStore: f.st.ConsumedJTIs()}
	verifier, err := dpop.NewVerifier(dpop.VerifierConfig{JTIs: jtis, Clock: f.deps.Clock})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	f.deps.DPoP = verifier
	return jtis
}

// requireBearerFault asserts err is answered as a 500 that wraps the cause.
func requireBearerFault(t *testing.T, err error) {
	t.Helper()
	var be *endpointsupport.BearerError
	if !errors.As(err, &be) || be.Status != http.StatusInternalServerError {
		t.Fatalf("err = %v, want a 500 *BearerError", err)
	}
	if !errors.Is(err, errStoreDown) {
		t.Fatalf("err = %v does not wrap the store fault", err)
	}
}

func TestAcceptBearer_OpaqueLookupFaultIsServerError(t *testing.T) {
	t.Parallel()
	f := newBearerFixture(t)
	f.deps.OpaqueAccessTokens = failingOpaque{f.st.OpaqueAccessTokens()}
	_, err := endpointsupport.AcceptBearer(bearerRequest(t, "Bearer opaque-1"), f.deps)
	requireBearerFault(t, err)
}

func TestAcceptBearer_DPoPReplayRecord(t *testing.T) {
	t.Parallel()
	f := newBearerFixture(t)
	jtis := withDPoP(t, f)
	bound := newBearerDPoPKey(t)
	raw := f.jwt(t, func(c *tokens.AccessTokenClaims) {
		c.Confirmation = map[string]string{tokens.CnfJKT: bound.jkt}
	})
	present := func(key bearerDPoPKey, jti string) error {
		r := bearerRequest(t, "DPoP "+raw)
		r.Header.Set("DPoP", key.proof(t, f.now, jti, dpop.AccessTokenHash(raw)))
		_, err := endpointsupport.AcceptBearer(r, f.deps)
		return err
	}

	err := present(newBearerDPoPKey(t), "p1")
	requireBearerRejection(t, err, endpointsupport.BearerSchemeDPoP, "DPoP proof key does not match the bound thumbprint")
	if jtis.marks != 0 {
		t.Errorf("a proof by another key took %d replay records, want 0", jtis.marks)
	}
	if err := present(bound, "p2"); err != nil {
		t.Fatalf("matching proof: %v", err)
	}
	requireBearerRejection(t, present(bound, "p2"), endpointsupport.BearerSchemeDPoP, "DPoP proof rejected")

	jtis.err = errStoreDown
	requireBearerFault(t, present(bound, "p3"))
}

// TestAcceptBearer_DPoPSchemeNeedsBoundToken covers RFC 9449 §7.1 for both
// token formats: the scheme promises a binding the token does not have.
func TestAcceptBearer_DPoPSchemeNeedsBoundToken(t *testing.T) {
	t.Parallel()
	f := newBearerFixture(t)
	withDPoP(t, f)
	for name, raw := range map[string]string{"jwt": f.jwt(t, nil), "opaque": f.opaque(t, nil)} {
		_, err := endpointsupport.AcceptBearer(bearerRequest(t, "DPoP "+raw), f.deps)
		if err == nil {
			t.Fatalf("%s: unbound token accepted under the DPoP scheme", name)
		}
		requireBearerRejection(t, err, endpointsupport.BearerSchemeDPoP, "The access token is not DPoP-bound")
		if _, err := endpointsupport.AcceptBearer(bearerRequest(t, "Bearer "+raw), f.deps); err != nil {
			t.Errorf("%s: Bearer scheme: %v", name, err)
		}
	}
}

func TestAcceptBearer_ChallengeNamesThePresentedScheme(t *testing.T) {
	t.Parallel()
	f := newBearerFixture(t)
	raw := f.jwt(t, func(c *tokens.AccessTokenClaims) { c.ExpiresAt = f.now.Add(-time.Hour).Unix() })
	_, err := endpointsupport.AcceptBearer(bearerRequest(t, "DPoP "+raw), f.deps)
	requireBearerRejection(t, err, endpointsupport.BearerSchemeBearer, "The access token expired") // DPoP is off.

	withDPoP(t, f)
	for _, scheme := range []string{endpointsupport.BearerSchemeBearer, endpointsupport.BearerSchemeDPoP} {
		_, err := endpointsupport.AcceptBearer(bearerRequest(t, scheme+" "+raw), f.deps)
		if got := requireBearerRejection(t, err, scheme, "The access token expired"); !strings.HasPrefix(got, scheme+" ") {
			t.Errorf("WWW-Authenticate = %q, want the %s scheme", got, scheme)
		}
	}
}

func TestAcceptBearer_RepeatedAuthorizationHeader(t *testing.T) {
	t.Parallel()
	f := newBearerFixture(t)
	raw := f.jwt(t, nil)
	r := bearerRequest(t, "Bearer "+raw)
	r.Header.Add("Authorization", "Bearer other")

	_, fromHeader := endpointsupport.AcceptBearer(r, f.deps)
	_, fromToken := endpointsupport.AcceptBearerToken(r, raw, f.deps)
	for _, err := range []error{fromHeader, fromToken} {
		var be *endpointsupport.BearerError
		if !errors.As(err, &be) {
			t.Fatalf("err = %v, want *BearerError", err)
		}
		rec := httptest.NewRecorder()
		be.WriteResponse(rec)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="invalid_request"`) {
			t.Errorf("response = %d %q, want 400 invalid_request", rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	}
}
