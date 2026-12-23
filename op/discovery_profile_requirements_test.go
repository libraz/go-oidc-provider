package op_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/profile"
)

// TestDiscovery_MessageSigningAdvertisesItsRequirements requires the
// discovery document to state what /authorize enforces under FAPI 2.0
// Message Signing: only JWT response modes, only signed request objects.
func TestDiscovery_MessageSigningAdvertisesItsRequirements(t *testing.T) {
	t.Parallel()

	doc := fetchDiscoveryDoc(t, append(validBaseOptsWithInmem(t),
		op.WithProfile(profile.FAPI2MessageSigning),
		op.WithFeature(feature.DPoP),
		op.WithDPoPNonceSource(stubDPoPNonceSource{}),
	))
	modes := toStrings(t, doc["response_modes_supported"])
	if len(modes) == 0 {
		t.Fatal("response_modes_supported is empty")
	}
	for _, mode := range modes {
		if mode != "jwt" && !strings.HasSuffix(mode, ".jwt") {
			t.Errorf("response_modes_supported lists %q, which /authorize refuses", mode)
		}
	}
	if doc["require_signed_request_object"] != true {
		t.Errorf("require_signed_request_object = %v, want true", doc["require_signed_request_object"])
	}
}

// TestDiscovery_OptionalMessageSigningFeaturesAreNotRequired is the
// control: JAR and JARM enabled without the profile stay optional.
func TestDiscovery_OptionalMessageSigningFeaturesAreNotRequired(t *testing.T) {
	t.Parallel()

	doc := fetchDiscoveryDoc(t, append(validBaseOptsWithInmem(t),
		op.WithFeature(feature.JAR),
		op.WithFeature(feature.JARM),
	))
	modes := toStrings(t, doc["response_modes_supported"])
	for _, want := range []string{"query", "jwt"} {
		if !slices.Contains(modes, want) {
			t.Errorf("response_modes_supported = %v, missing %q", modes, want)
		}
	}
	if got, ok := doc["require_signed_request_object"]; ok && got != false {
		t.Errorf("require_signed_request_object = %v, want absent or false", got)
	}
}
