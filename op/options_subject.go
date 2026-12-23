package op

import "github.com/libraz/go-oidc-provider/internal/nilcheck"

// WithSubjectGenerator registers the [SubjectGenerator] the OP
// consults to compute the "sub" claim of issued ID tokens and JWT
// access tokens. The library ships two reference generators in the
// [github.com/libraz/go-oidc-provider/op/subject] sub-package:
// [subject.UUIDv7] (the default; passes InternalUserID through
// verbatim) and [subject.Pairwise] (OIDC Core 1.0 §8.1).
//
// Embedders running the pairwise strategy SHOULD prefer
// [WithPairwiseSubject] over composing [subject.Pairwise] manually:
// the helper enforces the salt length requirement and threads the
// salt onto the config so the dynamic-registration mount accepts
// "subject_type": "pairwise" on inbound RFC 7591 metadata. Calling
// WithSubjectGenerator with a [subject.Pairwise] value bypasses those
// flags SILENTLY — WithSubjectGenerator only rejects a nil generator,
// it does not inspect the concrete type it is handed. The supplied
// generator still computes pairwise subjects, but
// [config.pairwiseEnabled] remains false, so the dynamic-registration
// mount continues to reject "subject_type": "pairwise" on inbound
// metadata and no client can opt in to the strategy this option wired.
//
// [New] records that a custom generator is in use and refuses a switch to
// another strategy, but it cannot tell two custom generators, or two salts
// inside one, apart.
//
// At most one of [WithSubjectGenerator] and [WithPairwiseSubject]
// may be supplied per construction; the second invocation fails with
// a configuration error.
//
// Stable since v1.0.
func WithSubjectGenerator(g SubjectGenerator) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimSlot("subject generator", "WithSubjectGenerator"); err != nil {
			return err
		}
		if nilcheck.IsNil(g) {
			return ErrSubjectGeneratorRequired
		}
		c.subjectGenerator = g
		c.subjectGeneratorSource = "WithSubjectGenerator"
		return nil
	})
}

// WithPairwiseSubject enables the OIDC Core 1.0 §8.1 pairwise
// subject strategy. The supplied salt is hashed together with the
// requesting client's sector_identifier_uri host (or the one host its
// redirect URIs share, per OIDC Core 1.0 §8.1) and the
// OP-internal user identifier to derive a sub value that varies per
// sector but is deterministic for a given (sector, user) pair.
//
// # Salt requirements
//
// The salt MUST be at least 32 bytes / 256 bits, and MUST come from a
// cryptographic random source: the fingerprint described below lets a
// reader of the store test guesses of a weak salt offline. Embedders SHOULD
// supply the salt from a key-management system (KMS, HashiCorp Vault,
// AWS Secrets Manager); a salt baked into the source tree or a
// .env file is treated as low-trust by SOC tooling. Re-using the
// same salt across deployments is intentional — pairwise sub values
// are deterministic across processes that share the salt — but
// rotating the salt invalidates every previously-issued sub. The
// library does not support migration between salts: [New] records a
// one-way fingerprint of the salt in [store.MetadataStore] and fails with
// [ErrSubjectModeMismatch] when a later construction supplies another one.
// To change the salt, provision a new issuer with its own store and migrate
// the relying parties. A store that has no fingerprint yet takes the salt
// it is started with, so instances started at the same moment on a fresh
// store must share the salt. A store without a MetadataStore cannot be
// checked and only logs a warning.
//
// # Migration semantics
//
// Switching from "public" subjects to pairwise (or vice versa) on a
// non-empty grant store is not supported. The library detects the
// transition at construction time and fails [New] with a clear
// configuration error so the operator can take the migration off
// the boot path before subjects start drifting in production.
//
// # Per-client opt-in
//
// Enabling the option does NOT force every client to receive
// pairwise subjects. Clients select the strategy through the
// "subject_type" field of their RFC 7591 dynamic-registration
// payload, or the SubjectType of a static client seed. Without
// [WithPairwiseSubject] the dynamic-registration mount rejects
// "subject_type": "pairwise" with invalid_client_metadata
// per OIDC Core §2; with the option enabled it accepts a pairwise
// request whose sector it can establish (see below) and stores the choice
// on the client record.
//
// # Sector resolution
//
// Pairwise computation requires a stable sector identifier. The
// library uses the client's sector_identifier_uri, which registration
// fetches and checks against the redirect URIs (OIDC Core §8.1), and
// otherwise the host of the redirect URIs. Without a
// sector_identifier_uri a pairwise client may register only https redirect
// URIs on one host: a private-use or loopback URI can name a host the
// client does not control. Registration, client ID metadata documents and
// static clients refuse any other set. For a static client the embedder
// vouches for the document: [New] checks the form of its
// SectorIdentifierURI and does not fetch it. A client the store already
// holds keeps its subjects; the audit event token.pairwise_sector_unproven names
// one whose sector rests on such a URI, and one without a sector gets a
// server error at issuance.
//
// At most one of [WithPairwiseSubject] and [WithSubjectGenerator]
// may be supplied; the second invocation fails with a configuration
// error.
//
// Stable since v1.0.
func WithPairwiseSubject(salt []byte) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimSlot("subject generator", "WithPairwiseSubject"); err != nil {
			return err
		}
		if len(salt) < 32 {
			return ErrPairwiseSaltTooShort
		}
		stored := make([]byte, len(salt))
		copy(stored, salt)
		c.pairwiseSalt = stored
		c.subjectGenerator = newPairwiseGeneratorFromSalt(stored)
		c.subjectGeneratorSource = "WithPairwiseSubject"
		return nil
	})
}

// effectiveSubjectGenerator returns the [SubjectGenerator] the
// issuance pipeline runs against. The value is the embedder-supplied
// generator when one of [WithSubjectGenerator] / [WithPairwiseSubject]
// was invoked, and the package-default UUIDv7 passthrough otherwise.
// The function exists so the wiring layer reads a single source of
// truth instead of branching on two config fields at every call site.
func (c *config) effectiveSubjectGenerator() SubjectGenerator { //nolint:ireturn,nolintlint // sealed-sum interface return is the contract.
	if c.subjectGenerator != nil {
		return c.subjectGenerator
	}
	return defaultSubjectGenerator()
}

// pairwiseEnabled reports whether [WithPairwiseSubject] was invoked.
// The dynamic-registration mount consults the value to decide whether
// "subject_type": "pairwise" is acceptable on inbound RFC 7591
// metadata; it is intentionally distinct from
// [config.subjectGenerator] != nil so an embedder who plumbs a custom
// non-pairwise generator through [WithSubjectGenerator] does not
// accidentally widen DCR acceptance.
func (c *config) pairwiseEnabled() bool {
	return c.pairwiseSalt != nil
}
