package parendpoint_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// sizedPARs records the length of the parameters it is asked to store.
type sizedPARs struct {
	store.PushedAuthRequestStore
	bytes *atomic.Int64
}

func (s sizedPARs) Save(ctx context.Context, par *store.PushedAuthRequest) error {
	s.bytes.Store(int64(len(par.RawParams)))
	return s.PushedAuthRequestStore.Save(ctx, par)
}

type sizedPARStore struct {
	*inmem.Store
	bytes *atomic.Int64
}

func (s sizedPARStore) PushedAuthRequests() store.PushedAuthRequestStore {
	return sizedPARs{s.Store.PushedAuthRequests(), s.bytes}
}

// TestPAR_LargestRequestFitsADynamoDBItem pushes the largest body the endpoint
// reads, full of a character an HTML-safe encoder writes as six bytes.
func TestPAR_LargestRequestFitsADynamoDBItem(t *testing.T) {
	t.Parallel()

	const itemLimit, otherAttributes = 400 << 10, 2 << 10
	for _, char := range []string{"<", ">"} {
		var stored atomic.Int64
		st := inmem.New()
		f := newFixture(t, op.WithStore(sizedPARStore{st, &stored}))
		client, secret := registerParitySecretClient(t, st)
		form := goodAuthorizeForm(client.ID, client.RedirectURIs[0])
		form.Del("state")
		body := form.Encode() + "&state="
		body += strings.Repeat(char, endpointsupport.MaxFormBytes-len(body)) // sent raw, not percent-encoded

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.endpoint, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(client.ID, secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("status = %d, want 201", resp.StatusCode)
		}
		// The adapter's document holds the parameters in base64.
		if n := base64.StdEncoding.EncodedLen(int(stored.Load())); n == 0 || n > itemLimit-otherAttributes {
			t.Errorf("%q: the parameters take %d bytes of an item of %d", char, n, itemLimit)
		}
	}
}
