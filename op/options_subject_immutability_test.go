package op_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestSubjectModeGate_FreshStoreWritesPublicMarker confirms the gate
// records the default public mode on first construction so a later
// boot can detect a switch-to-pairwise that would orphan grants.
func TestSubjectModeGate_FreshStoreWritesPublicMarker(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	if _, err := op.New(validBaseOptsWithStore(t, st)...); err != nil {
		t.Fatalf("op.New: %v", err)
	}
	got, err := st.Metadata().Get(context.Background(), store.SubjectModeKey)
	if err != nil {
		t.Fatalf("metadata Get: %v", err)
	}
	if got != store.SubjectModePublic {
		t.Errorf("marker=%q want %q", got, store.SubjectModePublic)
	}
}

// TestSubjectModeGate_FreshStoreWritesPairwiseMarker confirms the gate
// records the pairwise mode on first construction when the embedder
// supplies the pairwise option.
func TestSubjectModeGate_FreshStoreWritesPairwiseMarker(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	opts := append(validBaseOptsWithStore(t, st), op.WithPairwiseSubject(minSalt()))
	if _, err := op.New(opts...); err != nil {
		t.Fatalf("op.New: %v", err)
	}
	got, err := st.Metadata().Get(context.Background(), store.SubjectModeKey)
	if err != nil {
		t.Fatalf("metadata Get: %v", err)
	}
	if got != store.SubjectModePairwise {
		t.Errorf("marker=%q want %q", got, store.SubjectModePairwise)
	}
}

// TestSubjectModeGate_RepeatBootSameModeAccepted confirms the gate is
// a no-op when the second construction reasserts the persisted mode.
func TestSubjectModeGate_RepeatBootSameModeAccepted(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	opts := validBaseOptsWithStore(t, st)
	if _, err := op.New(opts...); err != nil {
		t.Fatalf("first op.New: %v", err)
	}
	if _, err := op.New(opts...); err != nil {
		t.Fatalf("second op.New: %v", err)
	}
}

// TestSubjectModeGate_RejectsPublicToPairwiseWithMarker confirms the
// gate refuses a public→pairwise switch when the persisted marker is
// already public; the OP would otherwise reassign every issued sub.
func TestSubjectModeGate_RejectsPublicToPairwiseWithMarker(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	if _, err := op.New(validBaseOptsWithStore(t, st)...); err != nil {
		t.Fatalf("seed op.New: %v", err)
	}
	switchOpts := append(validBaseOptsWithStore(t, st), op.WithPairwiseSubject(minSalt()))
	_, err := op.New(switchOpts...)
	if !errors.Is(err, op.ErrSubjectModeMismatch) {
		t.Fatalf("op.New err=%v, want ErrSubjectModeMismatch", err)
	}
	var typed *op.Error
	if !errors.As(err, &typed) {
		t.Fatalf("op.New err=%v, want *op.Error", err)
	}
	if typed.Code != "configuration_error" {
		t.Fatalf("op.Error.Code=%q want configuration_error", typed.Code)
	}
}

// TestSubjectModeGate_RejectsPairwiseToPublicWithMarker confirms the
// reverse direction (pairwise→public) is also blocked. Switching back
// would orphan every pairwise sub the OP previously issued.
func TestSubjectModeGate_RejectsPairwiseToPublicWithMarker(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	pwOpts := append(validBaseOptsWithStore(t, st), op.WithPairwiseSubject(minSalt()))
	if _, err := op.New(pwOpts...); err != nil {
		t.Fatalf("seed op.New: %v", err)
	}
	_, err := op.New(validBaseOptsWithStore(t, st)...)
	if !errors.Is(err, op.ErrSubjectModeMismatch) {
		t.Fatalf("op.New err=%v, want ErrSubjectModeMismatch", err)
	}
}

// TestSubjectModeGate_LegacyUpgradeRejectsNonPublic confirms the gate
// infers public mode when a populated grant store carries no marker
// (the v0.9.0 → v0.9.1 upgrade path) and refuses any non-public
// construction against it.
func TestSubjectModeGate_LegacyUpgradeRejectsNonPublic(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	now := time.Now().UTC()
	if err := st.Grants().Save(context.Background(), &store.Grant{
		ID:        "g-legacy-1",
		Subject:   "user-1",
		ClientID:  "client-1",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed grant: %v", err)
	}
	pwOpts := append(validBaseOptsWithStore(t, st), op.WithPairwiseSubject(minSalt()))
	_, err := op.New(pwOpts...)
	if !errors.Is(err, op.ErrSubjectModeMismatch) {
		t.Fatalf("op.New err=%v, want ErrSubjectModeMismatch (legacy upgrade)", err)
	}
}

// TestSubjectModeGate_LegacyUpgradeAcceptsPublic confirms the legacy
// inference admits a public construction without further setup; the
// gate writes the marker on the way through so subsequent boots are
// strict.
func TestSubjectModeGate_LegacyUpgradeAcceptsPublic(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	now := time.Now().UTC()
	if err := st.Grants().Save(context.Background(), &store.Grant{
		ID:        "g-legacy-2",
		Subject:   "user-2",
		ClientID:  "client-2",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed grant: %v", err)
	}
	if _, err := op.New(validBaseOptsWithStore(t, st)...); err != nil {
		t.Fatalf("op.New: %v", err)
	}
	got, err := st.Metadata().Get(context.Background(), store.SubjectModeKey)
	if err != nil {
		t.Fatalf("metadata Get: %v", err)
	}
	if got != store.SubjectModePublic {
		t.Errorf("marker=%q want %q", got, store.SubjectModePublic)
	}
}

// TestSubjectModeGate_FreshStoreWritesOpInitMarker pins the sentinel
// the gate stamps alongside [store.SubjectModeKey] on every successful
// construction. The sentinel is the empty-store edge case defence: a
// later boot whose [store.SubjectModeKey] row was wiped (deliberately
// or by truncation) reads the sentinel back and refuses any non-public
// construction even when no grants remain.
func TestSubjectModeGate_FreshStoreWritesOpInitMarker(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	if _, err := op.New(validBaseOptsWithStore(t, st)...); err != nil {
		t.Fatalf("op.New: %v", err)
	}
	got, err := st.Metadata().Get(context.Background(), store.OpInitKey)
	if err != nil {
		t.Fatalf("metadata Get OpInitKey: %v", err)
	}
	if got != store.OpInitMarker {
		t.Errorf("op-init marker=%q want %q", got, store.OpInitMarker)
	}
}

// TestSubjectModeGate_RejectsSwitchOnUsedStoreWithWipedMarker pins the
// empty-store edge case. A previously-used store whose subject_mode
// row was wiped (truncation, deliberate manipulation, or a tooling
// bug) but whose op-init sentinel survives MUST still reject a
// non-public construction. Without the sentinel probe the gate would
// fall through to the "fresh install" branch and silently re-key
// every future "sub". The test seeds the [store.OpInitKey] sentinel
// directly to simulate the post-wipe state because no public API
// exposes a metadata-only truncation.
func TestSubjectModeGate_RejectsSwitchOnUsedStoreWithWipedMarker(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	// Stamp the op-init sentinel as a previous OP boot would have,
	// but leave [store.SubjectModeKey] absent — this is the wiped /
	// truncated-but-not-empty shape the gate defends against.
	if err := st.Metadata().Set(context.Background(), store.OpInitKey, store.OpInitMarker); err != nil {
		t.Fatalf("seed op-init sentinel: %v", err)
	}
	pwOpts := append(validBaseOptsWithStore(t, st), op.WithPairwiseSubject(minSalt()))
	_, err := op.New(pwOpts...)
	if !errors.Is(err, op.ErrSubjectModeMismatch) {
		t.Fatalf("op.New err=%v, want ErrSubjectModeMismatch (wiped marker on used store)", err)
	}
}

// TestSubjectModeGate_RejectsCustomGenOnUsedStoreWithWipedMarker pins
// the same defence for the WithSubjectGenerator branch: a re-used
// store where [store.SubjectModeKey] was wiped but the op-init
// sentinel survives MUST refuse a custom-generator construction too,
// because the new generator could re-key every future "sub" against
// a different algorithm.
func TestSubjectModeGate_RejectsCustomGenOnUsedStoreWithWipedMarker(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	if err := st.Metadata().Set(context.Background(), store.OpInitKey, store.OpInitMarker); err != nil {
		t.Fatalf("seed op-init sentinel: %v", err)
	}
	customOpts := append(validBaseOptsWithStore(t, st), op.WithSubjectGenerator(passthroughGenerator{}))
	_, err := op.New(customOpts...)
	if !errors.Is(err, op.ErrSubjectModeMismatch) {
		t.Fatalf("op.New err=%v, want ErrSubjectModeMismatch (wiped marker on used store, custom gen)", err)
	}
}

// TestSubjectModeGate_AcceptsPublicOnUsedStoreWithWipedMarker pins
// the converse: the empty-store edge case admits a public
// construction even when the op-init sentinel is present and
// [store.SubjectModeKey] is absent. Public-on-public is the only
// transition that cannot reassign existing subs, so the gate writes
// the marker through and accepts.
func TestSubjectModeGate_AcceptsPublicOnUsedStoreWithWipedMarker(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	if err := st.Metadata().Set(context.Background(), store.OpInitKey, store.OpInitMarker); err != nil {
		t.Fatalf("seed op-init sentinel: %v", err)
	}
	if _, err := op.New(validBaseOptsWithStore(t, st)...); err != nil {
		t.Fatalf("op.New: %v", err)
	}
	got, err := st.Metadata().Get(context.Background(), store.SubjectModeKey)
	if err != nil {
		t.Fatalf("metadata Get: %v", err)
	}
	if got != store.SubjectModePublic {
		t.Errorf("marker=%q want %q", got, store.SubjectModePublic)
	}
}

// TestSubjectModeGate_NilGrantStoreOnMachineToMachineStore pins the
// construction contract for a deployment whose store omits the grant
// substore. Enabling client_credentials alone issues no grant record, so
// validation admits a nil [store.GrantStore]; the subject-mode gate must
// reach the same conclusion instead of dereferencing the missing substore.
// op.New returns a usable provider on this shape.
func TestSubjectModeGate_NilGrantStoreOnMachineToMachineStore(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	provider, err := op.New(
		op.WithIssuer(validIssuer),
		op.WithStore(storeWithoutGrants{Store: st}),
		op.WithKeyset(validKeyset(t)),
		op.WithCookieKeys(newRandomCookieKey(t)),
		op.WithGrants(grant.ClientCredentials),
		op.WithAccessTokenRevocationStrategy(op.RevocationStrategyNone),
	)
	if err != nil {
		t.Fatalf("op.New: %v", err)
	}
	if provider == nil {
		t.Fatal("op.New returned a nil provider with a nil error")
	}
	// The gate still records the mode: the nil substore only removes the
	// legacy-upgrade inference, not the marker write that makes a later
	// strategy switch detectable.
	got, err := st.Metadata().Get(context.Background(), store.SubjectModeKey)
	if err != nil {
		t.Fatalf("metadata Get: %v", err)
	}
	if got != store.SubjectModePublic {
		t.Errorf("marker=%q want %q", got, store.SubjectModePublic)
	}
}

// storeWithoutGrants is a [store.Store] whose grant substore is absent,
// as a machine-to-machine backend that never persists a grant record may
// legitimately leave it. Every other substore delegates to the embedded
// store.
type storeWithoutGrants struct{ store.Store }

// Grants implements [store.Store] by reporting no grant substore.
func (storeWithoutGrants) Grants() store.GrantStore { return nil }

// passthroughGenerator is a SubjectGenerator that returns the input
// InternalUserID verbatim. The test only needs it to exercise the
// WithSubjectGenerator path of the gate; the generator's behaviour
// is irrelevant because op.New rejects construction before issuance.
type passthroughGenerator struct{}

// Generate implements [op.SubjectGenerator].
func (passthroughGenerator) Generate(_ context.Context, in op.SubjectGeneratorInput) (op.Subject, error) {
	return op.Subject(in.InternalUserID), nil
}

// TestSubjectModeGate_FailedNewLeavesNoMarker pins that an op.New which
// passes the gate and then fails at a later stage (here, static-client
// reconciliation colliding with a dynamic record) writes neither the
// subject-mode marker nor the op-init sentinel, so a corrected retry on
// the same fresh store may choose either mode.
func TestSubjectModeGate_FailedNewLeavesNoMarker(t *testing.T) {
	t.Parallel()

	pairwise := func(opts []op.Option) []op.Option { return append(opts, op.WithPairwiseSubject(minSalt())) }
	public := func(opts []op.Option) []op.Option { return opts }
	cases := []struct {
		name            string
		failing, retry  func([]op.Option) []op.Option
		wantMarkerAfter string
	}{
		{"public-then-pairwise", public, pairwise, store.SubjectModePairwise},
		{"pairwise-then-public", pairwise, public, store.SubjectModePublic},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			dynamic := &store.Client{
				ID:                      "dynamic-client",
				RedirectURIs:            []string{"https://app.example.com/cb"},
				Scopes:                  []string{"openid"},
				GrantTypes:              []string{"authorization_code", "refresh_token"},
				ResponseTypes:           []string{"code"},
				TokenEndpointAuthMethod: "none",
				PublicClient:            true,
				Source:                  store.ClientSourceDynamic,
			}
			if err := st.RegisterClient(context.Background(), dynamic); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			failing := append(tc.failing(validBaseOptsWithStore(t, st)), op.WithStaticClients(op.PublicClient{
				ID:           dynamic.ID,
				RedirectURIs: dynamic.RedirectURIs,
				Scopes:       dynamic.Scopes,
			}))
			if _, err := op.New(failing...); !errors.Is(err, store.ErrConflict) {
				t.Fatalf("failing op.New err=%v, want ErrConflict from static-client reconciliation", err)
			}
			for _, key := range []string{store.SubjectModeKey, store.OpInitKey} {
				if v, err := st.Metadata().Get(context.Background(), key); !errors.Is(err, store.ErrNotFound) {
					t.Errorf("after failed op.New: %s=%q err=%v, want ErrNotFound", key, v, err)
				}
			}
			if _, err := op.New(tc.retry(validBaseOptsWithStore(t, st))...); err != nil {
				t.Fatalf("corrected op.New: %v", err)
			}
			got, err := st.Metadata().Get(context.Background(), store.SubjectModeKey)
			if err != nil || got != tc.wantMarkerAfter {
				t.Errorf("marker=%q err=%v, want %q", got, err, tc.wantMarkerAfter)
			}
		})
	}
}

type typedNilMetadataStore struct{ *inmem.Store }

type metadataTable struct{ store.MetadataStore }

func (typedNilMetadataStore) Metadata() store.MetadataStore { return (*metadataTable)(nil) }

// TestNew_TypedNilMetadataStoreIsAbsent pins that a store returning an unset
// concrete pointer is treated like one that omits the substore.
func TestNew_TypedNilMetadataStoreIsAbsent(t *testing.T) {
	t.Parallel()

	st := inmem.New()
	if _, err := op.New(op.WithIssuer(validIssuer), op.WithStore(typedNilMetadataStore{st}),
		op.WithUserStore(st.Users()), op.WithKeyset(validKeyset(t)),
		op.WithCookieKeys(newRandomCookieKey(t)), fixtureAuthenticator()); err != nil {
		t.Fatalf("op.New: %v", err)
	}
}
