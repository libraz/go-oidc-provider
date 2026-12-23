package oidcscope_test

import (
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/oidcscope"
)

func TestWithoutCodeFlowScopes(t *testing.T) {
	t.Parallel()

	in := []string{"openid", "profile", "offline_access", "openid", "email"}
	got := oidcscope.WithoutCodeFlowScopes(in)
	if want := []string{"profile", "email"}; !slices.Equal(got, want) {
		t.Fatalf("WithoutCodeFlowScopes = %v, want %v", got, want)
	}
	if !slices.Equal(in, []string{"openid", "profile", "offline_access", "openid", "email"}) {
		t.Fatalf("input mutated: %v", in)
	}
	if got := oidcscope.WithoutCodeFlowScopes(nil); len(got) != 0 {
		t.Fatalf("WithoutCodeFlowScopes(nil) = %v, want empty", got)
	}
}
