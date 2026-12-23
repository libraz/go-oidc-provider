package op_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// otherSalt returns a valid salt that differs from minSalt in its last byte.
func otherSalt() []byte {
	salt := bytes.Clone(minSalt())
	salt[len(salt)-1] ^= 1
	return salt
}

func newPairwise(t *testing.T, st *inmem.Store, salt []byte, extra ...op.Option) error {
	t.Helper()
	_, err := op.New(append(append(validBaseOptsWithStore(t, st), op.WithPairwiseSubject(salt)), extra...)...)
	return err
}

func storedSaltFingerprint(t *testing.T, st *inmem.Store) string {
	t.Helper()
	v, err := st.Metadata().Get(context.Background(), store.SubjectSaltKey)
	if errors.Is(err, store.ErrNotFound) {
		return ""
	}
	if err != nil {
		t.Fatalf("metadata Get: %v", err)
	}
	return v
}

// TestSubjectSaltGate_RefusesAnotherSalt pins that a salt other than the one
// recorded is refused: it would give every pairwise user a new sub.
func TestSubjectSaltGate_RefusesAnotherSalt(t *testing.T) {
	t.Parallel()

	st := inmem.New()
	if err := newPairwise(t, st, minSalt()); err != nil {
		t.Fatalf("first op.New: %v", err)
	}
	recorded := storedSaltFingerprint(t, st)
	if recorded == "" {
		t.Fatal("no salt fingerprint recorded")
	}
	for _, encoded := range []string{
		string(minSalt()), hex.EncodeToString(minSalt()),
		base64.StdEncoding.EncodeToString(minSalt()), base64.RawURLEncoding.EncodeToString(minSalt()),
	} {
		if strings.Contains(recorded, encoded) {
			t.Fatal("the recorded value contains the salt")
		}
	}
	if err := newPairwise(t, st, minSalt()); err != nil {
		t.Fatalf("op.New with the same salt: %v", err)
	}

	err := newPairwise(t, st, otherSalt())
	if !errors.Is(err, op.ErrSubjectModeMismatch) {
		t.Fatalf("op.New with another salt: err=%v, want ErrSubjectModeMismatch", err)
	}
	if !op.IsServerError(err) || !strings.Contains(err.Error(), "salt") {
		t.Errorf("err=%v, want a configuration error that names the salt", err)
	}
	if got := storedSaltFingerprint(t, st); got != recorded {
		t.Errorf("a refused op.New changed the recorded value from %q to %q", recorded, got)
	}
}

// TestSubjectSaltGate_RefusesSaltsHMACTreatsAsOneKey pins that the recorded
// value differs for salts that HMAC pads or hashes to the same key. A salt
// read into a fixed-size buffer is one such case.
func TestSubjectSaltGate_RefusesSaltsHMACTreatsAsOneKey(t *testing.T) {
	t.Parallel()

	long := bytes.Repeat([]byte("0123456789abcdef"), 5)
	digest := sha256.Sum256(long)
	for name, pair := range map[string][2][]byte{
		"one NUL byte appended":   {minSalt(), append(minSalt(), 0)},
		"NUL-padded to 64 bytes":  {minSalt(), append(minSalt(), make([]byte, 64-len(minSalt()))...)},
		"SHA-256 of a long salt":  {long, digest[:]},
		"line feed byte appended": {minSalt(), append(minSalt(), '\n')},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			for range 2 {
				if err := newPairwise(t, st, pair[0]); err != nil {
					t.Fatalf("op.New with the recorded salt: %v", err)
				}
			}
			if err := newPairwise(t, st, pair[1]); !errors.Is(err, op.ErrSubjectModeMismatch) {
				t.Errorf("op.New with the other salt: err=%v, want ErrSubjectModeMismatch", err)
			}
		})
	}
}

// TestSubjectSaltGate_RecordsOnUpgrade pins that a pairwise store written
// before the salt was recorded starts, and is held to its salt from then on.
func TestSubjectSaltGate_RecordsOnUpgrade(t *testing.T) {
	t.Parallel()

	st := inmem.New()
	ctx := context.Background()
	for key, value := range map[string]string{
		store.SubjectModeKey: store.SubjectModePairwise,
		store.OpInitKey:      store.OpInitMarker,
	} {
		if err := st.Metadata().Set(ctx, key, value); err != nil {
			t.Fatalf("seed %s: %v", key, err)
		}
	}
	if err := newPairwise(t, st, minSalt()); err != nil {
		t.Fatalf("op.New after the upgrade: %v", err)
	}
	if err := newPairwise(t, st, otherSalt()); !errors.Is(err, op.ErrSubjectModeMismatch) {
		t.Fatalf("op.New with another salt: err=%v, want ErrSubjectModeMismatch", err)
	}
}

// TestSubjectSaltGate_FailedNewRecordsNothing pins that an op.New failing
// after the gate leaves the choice of salt open.
func TestSubjectSaltGate_FailedNewRecordsNothing(t *testing.T) {
	t.Parallel()

	st := inmem.New()
	if err := st.RegisterClient(context.Background(), &store.Client{
		ID: "dynamic-client", RedirectURIs: []string{"https://app.example.com/cb"},
		Scopes: []string{"openid"}, GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
		TokenEndpointAuthMethod: "none", PublicClient: true, Source: store.ClientSourceDynamic,
	}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	conflict := op.WithStaticClients(op.PublicClient{
		ID: "dynamic-client", RedirectURIs: []string{"https://app.example.com/cb"}, Scopes: []string{"openid"},
	})
	if err := newPairwise(t, st, minSalt(), conflict); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("failing op.New err=%v, want ErrConflict", err)
	}
	if got := storedSaltFingerprint(t, st); got != "" {
		t.Errorf("a failed op.New recorded %q", got)
	}
	if err := newPairwise(t, st, otherSalt()); err != nil {
		t.Fatalf("corrected op.New: %v", err)
	}
}

// TestSubjectSaltGate_OtherStrategiesRecordNothing pins that the salt is
// recorded for WithPairwiseSubject only.
func TestSubjectSaltGate_OtherStrategiesRecordNothing(t *testing.T) {
	t.Parallel()

	for name, extra := range map[string][]op.Option{
		"public": nil,
		"custom": {op.WithSubjectGenerator(passthroughGenerator{})},
	} {
		st := inmem.New()
		if _, err := op.New(append(validBaseOptsWithStore(t, st), extra...)...); err != nil {
			t.Fatalf("%s: op.New: %v", name, err)
		}
		if got := storedSaltFingerprint(t, st); got != "" {
			t.Errorf("%s: recorded %q", name, got)
		}
	}
}

// TestSubjectSaltGate_WithoutMetadataStoreWarns pins that a store with no
// place for the record starts with either salt and is warned about.
func TestSubjectSaltGate_WithoutMetadataStoreWarns(t *testing.T) {
	t.Parallel()

	st := inmem.New()
	for _, salt := range [][]byte{minSalt(), otherSalt()} {
		var log bytes.Buffer
		if _, err := op.New(op.WithIssuer(validIssuer), op.WithStore(typedNilMetadataStore{st}),
			op.WithUserStore(st.Users()), op.WithKeyset(validKeyset(t)),
			op.WithCookieKeys(newRandomCookieKey(t)), fixtureAuthenticator(),
			op.WithLogger(slog.New(slog.NewTextHandler(&log, nil))), op.WithPairwiseSubject(salt)); err != nil {
			t.Fatalf("op.New: %v", err)
		}
		if !strings.Contains(log.String(), "salt") {
			t.Errorf("startup log does not mention the salt: %s", log.String())
		}
	}
}

// racedStore is a store on which another instance writes key right after this
// one does, as when two instances start at the same moment on a fresh store.
type racedStore struct {
	*inmem.Store
	key, value string
}

func (s racedStore) Metadata() store.MetadataStore {
	return racedMetadata{MetadataStore: s.Store.Metadata(), key: s.key, value: s.value}
}

type racedMetadata struct {
	store.MetadataStore
	key, value string
}

func (m racedMetadata) Set(ctx context.Context, key, value string) error {
	if err := m.MetadataStore.Set(ctx, key, value); err != nil || key != m.key {
		return err
	}
	return m.MetadataStore.Set(ctx, key, m.value)
}

// TestSubjectGates_LosingInstanceFails pins that an instance whose mode or
// salt another one replaced while both started does not serve: it would issue
// subs the other instances and its own next start disagree with.
func TestSubjectGates_LosingInstanceFails(t *testing.T) {
	t.Parallel()

	for name, raced := range map[string]racedStore{
		"mode": {inmem.New(), store.SubjectModeKey, store.SubjectModePublic},
		"salt": {inmem.New(), store.SubjectSaltKey, strings.Repeat("0", 64)},
	} {
		_, err := op.New(op.WithIssuer(validIssuer), op.WithStore(raced),
			op.WithUserStore(raced.Users()), op.WithKeyset(validKeyset(t)),
			op.WithCookieKeys(newRandomCookieKey(t)), fixtureAuthenticator(),
			op.WithPairwiseSubject(minSalt()))
		if !errors.Is(err, op.ErrSubjectModeMismatch) {
			t.Errorf("%s: op.New err=%v, want ErrSubjectModeMismatch", name, err)
		}
	}
}
