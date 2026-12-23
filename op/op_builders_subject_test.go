package op //nolint:testpackage // exercises package-private buildSubjectProjector and effectiveSubjectGenerator helpers.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/subject"
)

// projectorSalt returns a 32-byte salt the option-site validator
// accepts. The bytes are deterministic so test failures replay
// identically across runs.
func projectorSalt() []byte {
	salt := make([]byte, subject.MinSaltLength)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	return salt
}

// TestBuildSubjectProjector_PairwisePerClientDispatch pins the OIDC
// Core 1.0 §8 invariant that an OP with [WithPairwiseSubject] active
// MUST issue pairwise sub values only to clients whose
// [store.Client.SubjectType] is "pairwise"; clients registered as
// "public" (or with the field empty, which RFC 7591 §2 / the
// registration endpoint default to "public") MUST receive the
// non-pairwise sub. The test drives the projector — the closure the
// authorize handler invokes at code emission — so the assertion
// covers the production code path rather than the bare generator
// available through [Provider.SubjectGenerator].
func TestBuildSubjectProjector_PairwisePerClientDispatch(t *testing.T) {
	t.Parallel()
	cfg := &config{
		pairwiseSalt:     projectorSalt(),
		subjectGenerator: newPairwiseGeneratorFromSalt(projectorSalt()),
	}
	projector := buildSubjectProjector(cfg)

	publicClient := &store.Client{
		ID:           "public-client",
		SubjectType:  "public",
		RedirectURIs: []string{"https://public.example.com/cb"},
	}
	pairwiseClient := &store.Client{
		ID:           "pairwise-client",
		SubjectType:  "pairwise",
		RedirectURIs: []string{"https://pairwise.example.com/cb"},
	}
	emptySubjectTypeClient := &store.Client{
		ID:           "empty-subject-type",
		RedirectURIs: []string{"https://empty.example.com/cb"},
	}

	const internalUser = "user-internal-42"
	ctx := context.Background()

	publicSub, err := projector(ctx, internalUser, publicClient)
	if err != nil {
		t.Fatalf("projector(public): %v", err)
	}
	if publicSub != internalUser {
		t.Fatalf("public client sub = %q, want passthrough %q", publicSub, internalUser)
	}

	emptySub, err := projector(ctx, internalUser, emptySubjectTypeClient)
	if err != nil {
		t.Fatalf("projector(empty subject_type): %v", err)
	}
	if emptySub != internalUser {
		t.Fatalf("empty-subject_type client sub = %q, want passthrough %q (default treats empty as public)", emptySub, internalUser)
	}

	pairwiseSub, err := projector(ctx, internalUser, pairwiseClient)
	if err != nil {
		t.Fatalf("projector(pairwise): %v", err)
	}
	if pairwiseSub == internalUser {
		t.Fatalf("pairwise client sub = %q, want hashed value distinct from raw %q", pairwiseSub, internalUser)
	}
	if pairwiseSub == publicSub {
		t.Fatalf("pairwise client sub == public client sub (%q); pairwise dispatch failed", pairwiseSub)
	}
}

// TestBuildSubjectProjector_PairwiseDeterminismWithinSector pins the
// OIDC Core 1.0 §8.1 determinism property: two pairwise clients that
// resolve to the same sector (same SectorIdentifierURI host) MUST
// receive the same sub for a given internal user. This is the privacy
// contract that lets a multi-RP product family correlate users across
// its own brands without leaking the underlying identifier.
func TestBuildSubjectProjector_PairwiseDeterminismWithinSector(t *testing.T) {
	t.Parallel()
	cfg := &config{
		pairwiseSalt:     projectorSalt(),
		subjectGenerator: newPairwiseGeneratorFromSalt(projectorSalt()),
	}
	projector := buildSubjectProjector(cfg)

	clientA := &store.Client{
		ID:                  "rp-a",
		SubjectType:         "pairwise",
		SectorIdentifierURI: "https://sector.example.com/sector.json",
		RedirectURIs:        []string{"https://rp-a.example.com/cb"},
	}
	clientB := &store.Client{
		ID:                  "rp-b",
		SubjectType:         "pairwise",
		SectorIdentifierURI: "https://sector.example.com/sector.json",
		RedirectURIs:        []string{"https://rp-b.example.com/cb"},
	}

	ctx := context.Background()
	subA, err := projector(ctx, "user-7", clientA)
	if err != nil {
		t.Fatalf("projector(rp-a): %v", err)
	}
	subB, err := projector(ctx, "user-7", clientB)
	if err != nil {
		t.Fatalf("projector(rp-b): %v", err)
	}
	if subA != subB {
		t.Fatalf("same-sector pairwise sub differed: rp-a=%q rp-b=%q", subA, subB)
	}
}

// TestBuildSubjectProjector_PairwisePrivacyAcrossSectors pins the
// OIDC Core 1.0 §8.1 privacy property: two pairwise clients in
// distinct sectors MUST receive different sub values for the same
// internal user. This is what stops an RP in sector A from
// correlating its users with an RP in sector B.
func TestBuildSubjectProjector_PairwisePrivacyAcrossSectors(t *testing.T) {
	t.Parallel()
	cfg := &config{
		pairwiseSalt:     projectorSalt(),
		subjectGenerator: newPairwiseGeneratorFromSalt(projectorSalt()),
	}
	projector := buildSubjectProjector(cfg)

	tenantA := &store.Client{
		ID:           "tenant-a",
		SubjectType:  "pairwise",
		RedirectURIs: []string{"https://tenant-a.example.com/cb"},
	}
	tenantB := &store.Client{
		ID:           "tenant-b",
		SubjectType:  "pairwise",
		RedirectURIs: []string{"https://tenant-b.example.com/cb"},
	}

	ctx := context.Background()
	subA, err := projector(ctx, "user-9", tenantA)
	if err != nil {
		t.Fatalf("projector(tenant-a): %v", err)
	}
	subB, err := projector(ctx, "user-9", tenantB)
	if err != nil {
		t.Fatalf("projector(tenant-b): %v", err)
	}
	if subA == subB {
		t.Fatalf("cross-sector pairwise sub matched (%q); privacy property violated", subA)
	}
}

// TestBuildSubjectProjector_CustomGeneratorBypassesDispatch pins the
// custom-generator contract: when an embedder supplies a
// [SubjectGenerator] through [WithSubjectGenerator], the projector
// hands every client to that generator without inspecting
// [store.Client.SubjectType]. Embedders who need bespoke per-client
// dispatch own the routing inside their generator.
func TestBuildSubjectProjector_CustomGeneratorBypassesDispatch(t *testing.T) {
	t.Parallel()

	stub := &recordingGenerator{}
	cfg := &config{
		subjectGenerator:       stub,
		subjectGeneratorSource: "WithSubjectGenerator",
	}
	projector := buildSubjectProjector(cfg)

	clients := []*store.Client{
		{ID: "c-public", SubjectType: "public"},
		{ID: "c-pairwise", SubjectType: "pairwise"},
		{ID: "c-empty"},
	}
	ctx := context.Background()
	for i, c := range clients {
		if _, err := projector(ctx, "user-x", c); err != nil {
			t.Fatalf("projector(%s): %v", c.ID, err)
		}
		if got := len(stub.seenIDs); got != i+1 {
			t.Fatalf("after client %s: stub call count = %d, want %d", c.ID, got, i+1)
		}
	}
	want := []string{"c-public", "c-pairwise", "c-empty"}
	for i, id := range want {
		if stub.seenIDs[i] != id {
			t.Fatalf("stub call %d saw client %q, want %q", i, stub.seenIDs[i], id)
		}
	}
}

// TestBuildSubjectProjector_DefaultPathPassthrough pins the default:
// without any subject option every client receives the UUIDv7
// passthrough regardless of [store.Client.SubjectType], so embedders
// who never touched the subject options see the raw OP-internal
// subject in the "sub" claim.
func TestBuildSubjectProjector_DefaultPathPassthrough(t *testing.T) {
	t.Parallel()
	cfg := &config{}
	projector := buildSubjectProjector(cfg)

	cases := []*store.Client{
		{ID: "c1", SubjectType: "public"},
		{ID: "c2", SubjectType: "pairwise"},
		{ID: "c3"},
	}
	ctx := context.Background()
	for _, c := range cases {
		got, err := projector(ctx, "user-default", c)
		if err != nil {
			t.Fatalf("projector(%s): %v", c.ID, err)
		}
		if got != "user-default" {
			t.Fatalf("client %s got sub=%q, want passthrough user-default", c.ID, got)
		}
	}
}

// TestBuildSubjectProjector_UnresolvedSectorReachesTheCatalog pins the
// error the issuance path surfaces when a pairwise client registers
// several redirect hosts and no sector_identifier_uri: the sector
// cannot be derived, and the failure must arrive as the catalog entry
// that documents it. The projector is the closure every releasing
// surface calls, so an error that only carried the op/subject sentinel
// would leave [ErrPairwiseSectorUnresolved] — and the actionable
// "configure sector_identifier_uri" diagnosis it names — unreachable.
func TestBuildSubjectProjector_UnresolvedSectorReachesTheCatalog(t *testing.T) {
	t.Parallel()
	cfg := &config{
		pairwiseSalt:     projectorSalt(),
		subjectGenerator: newPairwiseGeneratorFromSalt(projectorSalt()),
	}
	projector := buildSubjectProjector(cfg)

	multiHost := &store.Client{
		ID:          "multi-host-rp",
		SubjectType: "pairwise",
		RedirectURIs: []string{
			"https://alpha.example.com/cb",
			"https://beta.example.com/cb",
		},
	}

	got, err := projector(context.Background(), "user-11", multiHost)
	if err == nil {
		t.Fatalf("projector returned sub=%q for an unresolvable sector, want an error", got)
	}
	if !errors.Is(err, ErrPairwiseSectorUnresolved) {
		t.Errorf("errors.Is(err, ErrPairwiseSectorUnresolved) = false for %v", err)
	}
	if !errors.Is(err, subject.ErrSectorUnresolved) {
		t.Errorf("bridging dropped the originating sentinel from the chain: %v", err)
	}
	if !IsServerError(err) {
		t.Errorf("IsServerError(err) = false; the failure is an operator fault: %v", err)
	}
}

// TestBuildSubjectProjector_EmptyInputReachesTheCatalog is the same
// contract for the other built-in generator: the default passthrough
// refuses an empty InternalUserID, and the catalog entry naming that
// condition must match what the projector returns.
func TestBuildSubjectProjector_EmptyInputReachesTheCatalog(t *testing.T) {
	t.Parallel()
	projector := buildSubjectProjector(&config{})

	_, err := projector(context.Background(), "", &store.Client{ID: "c1"})
	if err == nil {
		t.Fatal("projector accepted an empty InternalUserID")
	}
	if !errors.Is(err, ErrSubjectInputEmpty) {
		t.Errorf("errors.Is(err, ErrSubjectInputEmpty) = false for %v", err)
	}
	if !errors.Is(err, subject.ErrInputEmpty) {
		t.Errorf("bridging dropped the originating sentinel from the chain: %v", err)
	}
}

// fixedGenerator answers every input with the same sub.
type fixedGenerator string

func (g fixedGenerator) Generate(context.Context, subject.GeneratorInput) (subject.Subject, error) {
	return subject.Subject(g), nil
}

// TestBuildSubjectProjector_RefusesUnusableSub holds a generated sub to the
// rule every other subject meets.
func TestBuildSubjectProjector_RefusesUnusableSub(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		sub  string
		want bool
	}{
		"plain":         {"acct-1", true},
		"longest":       {strings.Repeat("a", 255), true},
		"too long":      {strings.Repeat("a", 256), false},
		"NUL":           {"acct\x00", false},
		"not UTF-8":     {"acct\xff", false},
		"outer space":   {"acct ", false},
		"not in ASCII":  {"利用者", true},
		"control inner": {"a\u0001b", true},
	} {
		sub, err := buildSubjectProjector(&config{subjectGenerator: fixedGenerator(tc.sub)})(t.Context(), "u1", &store.Client{ID: "c1"})
		if tc.want && (err != nil || sub != tc.sub) {
			t.Errorf("%s: projector = %q, %v; want the sub unchanged", name, sub, err)
		}
		if !tc.want && (sub != "" || !IsServerError(err)) {
			t.Errorf("%s: projector = %q, %v; want server_error", name, sub, err)
		}
	}
}

// recordingGenerator is a stub [SubjectGenerator] that records the
// client IDs it was invoked against. The custom-generator dispatch
// test uses it to assert that the projector hands every client to the
// embedder-supplied generator without per-client routing.
type recordingGenerator struct {
	seenIDs []string
}

func (r *recordingGenerator) Generate(_ context.Context, in subject.GeneratorInput) (subject.Subject, error) {
	id := ""
	if in.Client != nil {
		id = in.Client.ID
	}
	r.seenIDs = append(r.seenIDs, id)
	return subject.Subject("stub-" + id), nil
}
