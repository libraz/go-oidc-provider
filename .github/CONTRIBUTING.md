# Contributing

Thanks for considering a contribution to `go-oidc-provider`.

## Ground rules

- A breaking change to the stable API in `op/` may ship in a minor release.
  It needs a `CHANGELOG.md` entry marked **BREAKING** that says what to do.
  Avoid one where an addition does the job. A symbol is stable unless its
  godoc begins with `Experimental:`; the complete set of those is generated
  into `api/experimental.txt`.
- Public API lives in `op/` and its sub-packages. The `internal/` tree is not
  part of the API surface and may change without notice.
- Run `make verify` locally before opening a pull request. The scripts behind
  it need bash 4.4 or newer; macOS ships 3.2.

## Conventional Commits

We use [Conventional Commits](https://www.conventionalcommits.org/) with
project-specific scopes:

- `feat(grant): add device_code grant`
- `fix(jose): reject "none" alg explicitly`
- `security(dpop): tighten jti replay window`
- `docs(plans): clarify Tx cluster wording`

## Test requirements

- New features land with unit, integration, and (where relevant) golden /
  fuzz / conformance coverage. The Makefile entry points (`make test`,
  `make fuzz`, `make verify`) document the expected test layers.
- DB and external IdP mocks are forbidden. Use the in-memory reference
  store (`op/storeadapter/inmem`) or testcontainers-based integration
  tests.
- A test that stores records stamped with a fixed date MUST give the store
  the same clock (`inmem.WithClock`). Left on the system clock, those records
  expire once real time passes the pinned date and the test starts failing on
  a day nobody changed anything.
- A storage backend — in this repository or your own — is validated with the
  contract harness in `op/store/contract`, which also skips the optional
  extensions a backend chooses not to implement. New substore behaviour is
  added to the harness so every backend inherits the check.
- A new store capability follows the placement rule in the `op/store` package
  documentation: core interface only if every OP needs it, otherwise an opt-in
  extension verified at `op.New`. Extend the requirement matrix in the same
  place when you add one.
- Adding or removing an `Experimental:` godoc marker changes which API
  is stable. Run `make stability` to regenerate
  `api/experimental.txt` and commit the result; `make verify` fails on an
  unregenerated report. The marker needs a rationale saying what is expected
  to change, and a symbol cannot claim both `Experimental:` and
  `Stable since`.

## RFC references

When code asserts a specification requirement, cite it in the form
`RFC 6749 §10.5`. Avoid bare RFC numbers without a section.

## Code of Conduct

Participation in this project is governed by the project's
[Code of Conduct](CODE_OF_CONDUCT.md), which adopts the Contributor
Covenant 2.1.

## License

By submitting a pull request, you agree that your contribution will be
licensed under the Apache License 2.0.
