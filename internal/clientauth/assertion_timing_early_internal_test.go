package clientauth

import (
	"context"
	"errors"
	"testing"
	"time"

	internaljose "github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/op/store"
)

type pinnedAlgResolver struct {
	timingResolver
	pin string
	err error
}

func (r pinnedAlgResolver) AssertionSigningAlg(context.Context, string) (string, error) {
	return r.pin, r.err
}

type unusedJTIs struct{ store.ConsumedJTIStore }

// TestPrivateKeyJWTVerifierBurnsBeforeSignatureCheck pins that an
// assertion refused before its signature is checked costs what the
// unknown-client path costs, so a junk assertion cannot tell a registered
// client_id from an unregistered one. A server-side fault pays nothing.
//
//nolint:paralleltest // The test swaps the process-wide timing shim and counts it synchronously.
func TestPrivateKeyJWTVerifierBurnsBeforeSignatureCheck(t *testing.T) {
	var burns int
	previous := burnJWTVerify
	burnJWTVerify = func() { burns++ }
	t.Cleanup(func() { burnJWTVerify = previous })

	// Header {"alg":"RS256"}, payload {}, arbitrary signature bytes.
	const rs256 = "eyJhbGciOiJSUzI1NiJ9.e30.AAAA"
	cases := []struct {
		name      string
		assertion string
		allowed   []internaljose.Algorithm
		resolver  JWKSResolver
		want      int
	}{
		{"malformed", "junk", nil, pinnedAlgResolver{}, 1},
		{"alg outside policy", rs256, []internaljose.Algorithm{"ES256"}, pinnedAlgResolver{}, 1},
		{"alg differs from pin", rs256, nil, pinnedAlgResolver{pin: "ES256"}, 1},
		{"client store fault", rs256, nil, pinnedAlgResolver{err: errClientLookup}, 0},
	}
	for _, tc := range cases {
		before := burns
		v := &PrivateKeyJWTVerifier{
			Resolver: tc.resolver, JTIStore: unusedJTIs{}, Audience: "https://op.test",
			Clock: func() time.Time { return time.Unix(1, 0) }, AllowedAlgs: tc.allowed,
		}
		err := v.Verify(context.Background(), "client-1", tc.assertion)
		if err == nil {
			t.Errorf("%s: assertion accepted", tc.name)
		}
		if tc.want == 0 && !errors.Is(err, errClientLookup) {
			t.Errorf("%s: err=%v, want the store fault", tc.name, err)
		}
		if got := burns - before; got != tc.want {
			t.Errorf("%s: burn count=%d, want %d", tc.name, got, tc.want)
		}
	}
}
