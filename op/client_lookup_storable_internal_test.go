package op

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// rejectingClientStore answers like a database that refuses the ID as a
// value, and counts the lookups.
type rejectingClientStore struct{ calls int }

func (s *rejectingClientStore) GetClient(context.Context, string) (*store.Client, error) {
	s.calls++
	return nil, errors.New("invalid byte sequence")
}

// A client ID comes from the request, so one no store can hold names no
// client; asking the store would turn the caller's input into a server_error.
func TestGetExactClient_UnstorableIDIsNoClient(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"r\x00p", "r\xffp", strings.Repeat("r", 256)} {
		t.Run(strconv.QuoteToASCII(id), func(t *testing.T) {
			t.Parallel()
			clients := &rejectingClientStore{}
			c, err := getExactClient(t.Context(), clients, id)
			if c != nil || !errors.Is(err, store.ErrNotFound) || clients.calls != 0 {
				t.Errorf("client = %v, err = %v after %d lookups, want ErrNotFound after none", c, err, clients.calls)
			}
		})
	}
	clients := &rejectingClientStore{}
	if _, err := getExactClient(t.Context(), clients, strings.Repeat("客", 255)); err == nil || clients.calls != 1 {
		t.Errorf("longest ID: err = %v after %d lookups, want the store's error after one", err, clients.calls)
	}
}
