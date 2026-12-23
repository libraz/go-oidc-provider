package op_test

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestRedirectStep_SubjectMustBeInUserStore pins that a redirect sign-in
// for a subject the user store does not report ends without a code, since
// no redemption could mint for it, and that an embedder which creates the
// account while the callback is handled signs the user in.
func TestRedirectStep_SubjectMustBeInUserStore(t *testing.T) {
	t.Parallel()

	for _, provisioned := range []bool{false, true} {
		e := newRSEnv(t, rsOptions{})
		hash, err := op.HashPassword(ucPassword)
		if err != nil {
			t.Fatalf("HashPassword: %v", err)
		}
		e.up.st.PutUserWithPassword(context.Background(), &store.User{Subject: "bob"}, ucUsername, hash)
		b := e.newBrowser()
		_, cb := b.beginAndLogin(nil)
		if provisioned {
			e.down.st.PutUser(context.Background(), &store.User{Subject: "up:bob"})
			_, rp := b.finish(cb)
			if sub := e.redeem(b.rpCode(rp))["sub"]; sub == nil {
				t.Error("id_token carries no sub")
			}
			continue
		}
		last := b.follow(b.get(cb.String()), rsToRP)
		if last.status != 400 {
			t.Errorf("status = %d body=%s, want 400", last.status, last.body)
		}
		requireNoRedirectToRP(t, last)
	}
}
