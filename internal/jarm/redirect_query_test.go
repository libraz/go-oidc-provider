package jarm_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jarm"
)

// TestBuildRedirect_KeepsRegisteredQueryBytes pins that the registered query
// reaches the client unchanged, including a pair Go's parser refuses.
func TestBuildRedirect_KeepsRegisteredQueryBytes(t *testing.T) {
	t.Parallel()

	got, err := jarm.BuildRedirect(jarm.ResponseModeQueryJWT, "https://rp.example.com/cb?z=1&a;b=2", "h.p.s")
	if err != nil {
		t.Fatalf("BuildRedirect: %v", err)
	}
	if want := "https://rp.example.com/cb?z=1&a;b=2&response=h.p.s"; got != want {
		t.Errorf("got %s want %s", got, want)
	}
}
