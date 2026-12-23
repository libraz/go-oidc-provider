package jarm_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jarm"
)

// TestBuildRedirect_KeepsRegisteredBytes pins that the registered URL reaches
// the client unchanged, including a query pair Go's parser refuses and a path
// Go's printer escapes.
func TestBuildRedirect_KeepsRegisteredBytes(t *testing.T) {
	t.Parallel()

	const registered = `https://rp.example.com/a"b/日本?z=1&a;b=2`
	for mode, want := range map[jarm.ResponseMode]string{
		jarm.ResponseModeQueryJWT:    registered + "&response=h.p.s",
		jarm.ResponseModeFragmentJWT: registered + "#response=h.p.s",
	} {
		got, err := jarm.BuildRedirect(mode, registered, "h.p.s")
		if err != nil {
			t.Fatalf("BuildRedirect(%s): %v", mode, err)
		}
		if got != want {
			t.Errorf("%s: got %s want %s", mode, got, want)
		}
	}
}
