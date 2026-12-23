//go:build testcontainers

package oidcdynamo_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcdynamo "github.com/libraz/go-oidc-provider/op/storeadapter/dynamodb"
)

// lossyTransport applies every item write and answers its first success
// with a server fault, so the SDK's own retryer sends it a second time.
type lossyTransport struct {
	next aws.HTTPClient

	mu   sync.Mutex
	lost map[string]bool
}

const lostResponseBody = `{"__type":"com.amazonaws.dynamodb.v20120810#InternalServerError","message":"response lost"}`

func (c *lossyTransport) Do(req *http.Request) (*http.Response, error) {
	_, op, _ := strings.Cut(req.Header.Get("X-Amz-Target"), ".")
	switch op {
	case "PutItem", "UpdateItem", "DeleteItem", "TransactWriteItems":
	default:
		return c.next.Do(req)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	resp, err := c.next.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK || !c.loseOnce(op+string(body)) {
		return resp, err
	}
	if err := resp.Body.Close(); err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusInternalServerError,
		Header:     http.Header{"Content-Type": {"application/x-amz-json-1.0"}},
		Body:       io.NopCloser(strings.NewReader(lostResponseBody)),
		Request:    req,
	}, nil
}

func (c *lossyTransport) loseOnce(write string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lost[write] {
		return false
	}
	c.lost[write] = true
	return true
}

func newLossyStore(t *testing.T, prefix string) *oidcdynamo.Store {
	t.Helper()
	_, client := newWrappedStore(t, prefix, nil)
	opts := client.Options()
	opts.HTTPClient = &lossyTransport{next: opts.HTTPClient, lost: map[string]bool{}}
	lossy, err := oidcdynamo.New(awsdynamodb.New(opts),
		oidcdynamo.WithTablePrefix(prefix),
		oidcdynamo.WithClock(&fixedClock{now: contract.Reference}),
	)
	if err != nil {
		t.Fatalf("oidcdynamo.New: %v", err)
	}
	return lossy
}

// step is one call of a sequence and the answer it owes.
type step struct {
	name string
	run  func() error
	want error
}

func runSteps(t *testing.T, steps []step) {
	t.Helper()
	for _, s := range steps {
		if err := s.run(); !errors.Is(err, s.want) {
			t.Fatalf("%s = %v, want %v", s.name, err, s.want)
		}
	}
}

// TestResentWrite_IsNotRefusedByItsOwnFirstAttempt pins that a write whose
// response was lost and which the SDK sent again reports what it did,
// instead of a replay, a lost race or a taken key.
//
//nolint:maintidx // One table of independent call sequences.
func TestResentWrite_IsNotRefusedByItsOwnFirstAttempt(t *testing.T) {
	t.Parallel()

	s := newLossyStore(t, "resent_")
	ctx := t.Context()
	now := contract.Reference
	exp := now.Add(time.Hour)

	iatUses := func(want int) error {
		uses, err := s.InitialAccessTokens().IncrementUses(ctx, "iat")
		if err == nil && uses != want {
			t.Errorf("IncrementUses = %d, want %d", uses, want)
		}
		return err
	}
	totp := func() *store.TOTPRecord {
		rec, err := s.TOTPs().Get(ctx, "sub")
		if err != nil {
			t.Fatalf("TOTPs.Get: %v", err)
		}
		return rec
	}
	emailOTP := func() *store.EmailOTPRecord {
		rec, err := s.EmailOTPs().Get(ctx, "sub")
		if err != nil {
			t.Fatalf("EmailOTPs.Get: %v", err)
		}
		return rec
	}
	interactions := s.Interactions().(store.InteractionStoreCAS)
	first := &store.Interaction{ID: "i", RawState: []byte("1"), CreatedAt: now, ExpiresAt: exp}
	second := &store.Interaction{ID: "i", RawState: []byte("2"), CreatedAt: now, ExpiresAt: exp}
	recovery := newRecoveryBatch("sub", 2)
	stream := &store.SSFStream{ID: "st", ClientID: "c", Status: store.SSFStreamEnabled, CreatedAt: now, UpdatedAt: now}
	swapLockout := func(version uint64) error {
		ok, err := s.AuthnLockouts().CompareAndSwap(ctx, version, &store.AuthnLockoutRecord{Subject: "sub", FailedCount: 1})
		if err == nil && !ok {
			return store.ErrConflict
		}
		return err
	}

	sequences := map[string][]step{
		"AuthorizationCode": {
			{"Save", func() error {
				return s.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{ID: "code", ClientID: "c", ExpiresAt: exp})
			}, nil},
			{"Consume", func() error { _, err := s.AuthorizationCodes().Consume(ctx, "code"); return err }, nil},
			{"Consume again", func() error { _, err := s.AuthorizationCodes().Consume(ctx, "code"); return err }, store.ErrAlreadyConsumed},
		},
		"PushedAuthRequest": {
			{"Save", func() error {
				return s.PushedAuthRequests().Save(ctx, &store.PushedAuthRequest{URI: "urn:par", ClientID: "c", ExpiresAt: exp})
			}, nil},
			{"Consume", func() error { _, err := s.PushedAuthRequests().Consume(ctx, "urn:par"); return err }, nil},
			{"Consume again", func() error { _, err := s.PushedAuthRequests().Consume(ctx, "urn:par"); return err }, store.ErrAlreadyConsumed},
		},
		"RefreshToken": {
			{"Save", func() error {
				return s.RefreshTokens().Save(ctx, &store.RefreshToken{ID: "rt", ClientID: "c", GrantID: "g", ExpiresAt: exp})
			}, nil},
			{"Consume", func() error { _, err := s.RefreshTokens().Consume(ctx, "rt"); return err }, nil},
			{"Consume again", func() error { _, err := s.RefreshTokens().Consume(ctx, "rt"); return err }, store.ErrAlreadyConsumed},
		},
		"AccessTokens": {
			{"Register", func() error {
				return s.AccessTokens().Register(ctx, store.AccessTokenRecord{JTI: "at", ClientID: "c", ExpiresAt: exp})
			}, nil},
			{"Save opaque", func() error {
				return s.OpaqueAccessTokens().Save(ctx, &store.OpaqueAccessToken{ID: "oat", ClientID: "c", ExpiresAt: exp})
			}, nil},
		},
		"DeviceCode": {
			{"Save", func() error {
				return s.DeviceCodes().Save(ctx, &store.DeviceCode{ID: "dc", UserCode: "AAAA", ClientID: "c", ExpiresAt: exp})
			}, nil},
			{"Approve", func() error { return s.DeviceCodes().Approve(ctx, "dc", "sub", now) }, nil},
			{"Consume", func() error { _, err := s.DeviceCodes().Consume(ctx, "dc"); return err }, nil},
			{"Consume again", func() error { _, err := s.DeviceCodes().Consume(ctx, "dc"); return err }, store.ErrAlreadyConsumed},
		},
		"CIBA": {
			{"Save", func() error {
				return s.CIBARequests().Save(ctx, &store.CIBARequest{ID: "ciba", ClientID: "c", Subject: "sub", ExpiresAt: exp})
			}, nil},
			{"Approve", func() error { return s.CIBARequests().Approve(ctx, "ciba", "sub", "", now) }, nil},
			{"Consume", func() error { _, err := s.CIBARequests().Consume(ctx, "ciba"); return err }, nil},
			{"Consume again", func() error { _, err := s.CIBARequests().Consume(ctx, "ciba"); return err }, store.ErrAlreadyConsumed},
		},
		"ConsumedJTI": {
			{"Mark", func() error { return s.ConsumedJTIs().Mark(ctx, "jti", exp) }, nil},
			{"Mark again", func() error { return s.ConsumedJTIs().Mark(ctx, "jti", exp) }, store.ErrAlreadyConsumed},
		},
		"TOTP": {
			{"Put", func() error {
				return s.TOTPs().Put(ctx, &store.TOTPRecord{Subject: "sub", SecretCiphertext: []byte("x"), ConfirmedAt: now})
			}, nil},
			{"Accept", func() error { rec := totp(); rec.LastAcceptedStep = 7; return s.TOTPs().Accept(ctx, rec) }, nil},
			{"Accept again", func() error { return s.TOTPs().Accept(ctx, totp()) }, store.ErrAlreadyConsumed},
		},
		"EmailOTP": {
			{"CompareAndSwap create", func() error {
				return s.EmailOTPs().CompareAndSwap(ctx, nil, &store.EmailOTPRecord{
					Subject: "sub", CodeSalt: []byte("s"), CodeHash: []byte("h"), SentAt: now, ExpiresAt: exp,
				})
			}, nil},
			{"CompareAndSwap", func() error {
				previous := emailOTP()
				next := *previous
				next.FailedCount++
				return s.EmailOTPs().CompareAndSwap(ctx, previous, &next)
			}, nil},
			{"Consume", func() error { return s.EmailOTPs().Consume(ctx, emailOTP()) }, nil},
			{"Consume again", func() error { return s.EmailOTPs().Consume(ctx, emailOTP()) }, store.ErrAlreadyConsumed},
		},
		"RecoveryCode": {
			{"Put", func() error { return s.RecoveryCodes().Put(ctx, recovery) }, nil},
			{"Consume", func() error { return s.RecoveryCodes().Consume(ctx, recovery, 1) }, nil},
			{"Consume again", func() error { return s.RecoveryCodes().Consume(ctx, recovery, 1) }, store.ErrAlreadyConsumed},
		},
		"Passkey": {
			{"Put", func() error {
				return s.Passkeys().Put(ctx, &store.PasskeyRecord{CredentialID: []byte("k"), Subject: "sub", PublicKey: []byte("pk"), CreatedAt: now})
			}, nil},
			{"UpdateAssertion", func() error {
				rec, err := s.Passkeys().UpdateAssertion(ctx, []byte("k"), store.PasskeyAssertionUpdate{SignCount: 5})
				if err == nil && rec.CloneWarning {
					t.Error("the assertion was compared with its own first attempt and read as a clone")
				}
				return err
			}, nil},
		},
		"AuthnLockout": {
			{"create", func() error { return swapLockout(0) }, nil},
			{"swap", func() error { return swapLockout(1) }, nil},
			{"stale swap", func() error { return swapLockout(1) }, store.ErrConflict},
		},
		"Interaction": {
			{"Save", func() error { return s.Interactions().Save(ctx, first) }, nil},
			{"CompareAndSwap", func() error { return interactions.CompareAndSwap(ctx, first, second) }, nil},
			{"stale CompareAndSwap", func() error { return interactions.CompareAndSwap(ctx, first, second) }, store.ErrConflict},
			{"DeleteIfUnchanged", func() error { return interactions.DeleteIfUnchanged(ctx, second) }, nil},
			{"DeleteIfUnchanged again", func() error { return interactions.DeleteIfUnchanged(ctx, second) }, store.ErrNotFound},
		},
		"Session": {
			{"Save", func() error {
				return s.Sessions().Save(ctx, &store.Session{ID: "s", Subject: "sub", ExpiresAt: exp, CreatedAt: now, UpdatedAt: now})
			}, nil},
			{"Touch", func() error { return s.Sessions().Touch(ctx, "s", exp.Add(time.Minute), now.Add(time.Minute)) }, nil},
		},
		"SSFStream": {
			{"Create", func() error { return s.SSFStreams().Create(ctx, stream) }, nil},
			{"CompareAndSwap", func() error {
				next := *stream
				next.UpdatedAt = now.Add(time.Second)
				return s.SSFStreams().(store.SSFStreamStoreCAS).CompareAndSwap(ctx, stream, &next, nil)
			}, nil},
		},
		"InitialAccessToken": {
			{"Put", func() error {
				return s.InitialAccessTokens().Put(ctx, &store.InitialAccessToken{ID: "iat", HashedValue: "h", MaxUses: 2, ExpiresAt: exp})
			}, nil},
			{"first use", func() error { return iatUses(1) }, nil},
			{"second use", func() error { return iatUses(2) }, nil},
			{"use past the cap", func() error { return iatUses(0) }, store.ErrConflict},
		},
		"Client": {
			{"RegisterClient", func() error {
				return s.Clients().(store.ClientRegistry).RegisterClient(ctx, &store.Client{ID: "c"})
			}, nil},
			{"RegisterClient again", func() error {
				return s.Clients().(store.ClientRegistry).RegisterClient(ctx, &store.Client{ID: "c"})
			}, store.ErrAlreadyExists},
		},
	}
	for name, steps := range sequences {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runSteps(t, steps)
		})
	}
}

// TestIncrementUses_ConcurrentCallersEachCountOnce pins that every caller
// gets its own count while the cap still has room for all of them.
func TestIncrementUses_ConcurrentCallersEachCountOnce(t *testing.T) {
	t.Parallel()

	s := newLossyStore(t, "resentuses_")
	ctx := t.Context()
	iats := s.InitialAccessTokens()
	if err := iats.Put(ctx, &store.InitialAccessToken{
		ID: "iat", HashedValue: "h", MaxUses: 100, ExpiresAt: contract.Reference.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	counts := make([]int, raceAttempts)
	errs := race(func(i int) (err error) {
		counts[i], err = iats.IncrementUses(ctx, "iat")
		return err
	})
	seen := map[int]bool{}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
		if counts[i] < 1 || counts[i] > raceAttempts || seen[counts[i]] {
			t.Fatalf("counts = %v, want each of 1..%d once", counts, raceAttempts)
		}
		seen[counts[i]] = true
	}
	stored, err := iats.GetByHash(ctx, "h")
	if err != nil || stored.Uses != raceAttempts {
		t.Fatalf("stored = %+v, %v; want %d uses", stored, err, raceAttempts)
	}
}
