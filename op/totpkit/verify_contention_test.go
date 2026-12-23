package totpkit_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn/totp"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/totpkit"
)

// contendedTOTPStore loses every write to another writer.
type contendedTOTPStore struct {
	store.TOTPStore
}

func (contendedTOTPStore) CompareAndSwap(context.Context, *store.TOTPRecord, *store.TOTPRecord) error {
	return store.ErrAlreadyConsumed
}

func (contendedTOTPStore) Accept(context.Context, *store.TOTPRecord) error {
	return store.ErrAlreadyConsumed
}

// TestVerify_ExhaustedRetriesAreCodeRejected pins that a check whose
// outcome never commits reports the documented sentinel.
func TestVerify_ExhaustedRetriesAreCodeRejected(t *testing.T) {
	t.Parallel()
	f := newVerifyFixture(t)
	st := contendedTOTPStore{TOTPStore: f.st}

	for name, code := range map[string]string{
		"correct code": totp.Code(f.secret, f.now),
		"wrong code":   wrongCode,
	} {
		err := totpkit.Verify(context.Background(), f.codec, st, verifySubject, code, f.now)
		if !errors.Is(err, totpkit.ErrCodeRejected) {
			t.Errorf("%s: err = %v, want ErrCodeRejected", name, err)
		}
	}
}
