# Changelog

`v0.9.0` is the initial public release of go-oidc-provider. Notable changes
in subsequent releases are tracked here in
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

Versions are numbered as in
[Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that a minor
release may contain breaking changes to the stable API.
Read the `Changed` / `Removed` sections of each release for the migration
notes before upgrading: pre-v1.0 minor releases (including the `v0.9.x`
series) carry breaking changes, and `v1.1.0` carries several on the stable
surface as well — chiefly the `op/store` interfaces a bring-your-own store
implements. An embedder on `op.New` plus a bundled storage adapter compiles
unchanged; one that implements its own `store.*`, `op.HintResolver`,
`op.SubjectGenerator` or `op.CaptchaVerifier` does not. `v1.2.0` leaves the
runtime surface intact and breaks only `op/store/contract`, the test harness a
bring-your-own store runs against itself, so the adaptation is confined to test
code. `v1.3.0` raises the minimum Go version to 1.26 and has `op.New` refuse a
few configurations it used to accept; its `Changed` section names each one.
`v1.4.0` adds columns to the SQL adapter's tables, which must be applied
before upgrading, and adds fields and optional interfaces to `op/store` that a
bring-your-own store may adopt; one that does not keeps working as before.
`v1.5.0` breaks the stable surface again, as a minor release: an OP with no
`op.WithProfile` now requires PKCE (`profile.OIDCCore` restores the old
shape), `store.Store` loses `Users()` so the user store is passed through the
login flow or `op.WithUserStore`, every deprecated symbol is removed, and the
interaction UI is chosen through one `op.WithUI`, which replaces five options
including `op.WithInteractionDriver`, stable since v1.0. The FAPI 2.0 profiles
now enforce the Final specification's issuer-only client assertion audience
and non-rotating refresh tokens, and DPoP proofs are checked against the
endpoint URL the OP advertises. Options that did the same job under several
names are folded into one (`op.WithAllowPrivateNetwork`,
`op.WithBackchannelLogout`, `op.WithMTLSProxy(op.MTLSProxy{...})` and others),
every grant takes one struct through `op.With<Name>Grant`, and the audit event
constants move to the `op/audit` package.
Its `Changed` and `Removed` sections list each one with its replacement.
`v1.6.0` breaks the stable surface once more as a minor release, this time in
behaviour and not in Go symbols. An embedder on `op.New` compiles unchanged,
but `op.New` refuses configurations it used to accept, registrations and
requests are checked more strictly, the SQL adapter needs its migration
applied before the new binary starts, and a bring-your-own store has to pass
new cases of `op/store/contract`. Its 79 entries marked **BREAKING**, in the
`Security` and `Changed` sections, name each one, and the upgrade list at the
top of the release leads to them in the order to act.

The main module and the storage-adapter sub-modules
(`op/storeadapter/sql`, `op/storeadapter/redis`, and from `v1.0.0`
`op/storeadapter/dynamodb`) share the same release tag. Embedders pull
each sub-module independently:

```
go get github.com/libraz/go-oidc-provider@v1.6.0
go get github.com/libraz/go-oidc-provider/op/storeadapter/sql@v1.6.0
go get github.com/libraz/go-oidc-provider/op/storeadapter/redis@v1.6.0
go get github.com/libraz/go-oidc-provider/op/storeadapter/dynamodb@v1.6.0
```

## [v1.6.0] — 2026-12-25

A hardening release. The OP now checks expiry, key purpose, claim names and
account identity itself where it used to rely on the store, the type of the
key or the caller. The new sign-in capability is `op.StepRedirect`, a login
step that hands the browser to an upstream OpenID Provider or an existing
login system.

This minor release breaks the stable surface again, in behaviour and not in Go
symbols: no exported symbol is removed or changes type, so an embedder
compiles unchanged, but configurations, requests, stored records and custom
stores that v1.5.0 accepted can now be refused. The 79 entries marked
**BREAKING** name each case and what to do.

### Upgrading from v1.5.0

In the order to act. In parentheses: an upgrade note, or how an entry begins.

**1. Before deploying**
- SQL: apply migration `000007_v1.6.0` first, with `Store.Migrate` or your
  migration tool; `op.New` does not start without it on a store that holds the
  clients. (note 2)
- MySQL: it copies most tables, the grants, sessions and tokens included.
  Writes to a table wait for its copy, so logins stall. Time it on a copy of
  your database, and run `Store.GC` first. (note 2; section v1.6.0 of
  [`MIGRATIONS.md`](op/storeadapter/sql/schema/MIGRATIONS.md) has the list of
  tables)
- MySQL 8.0.20 or later, strict `sql_mode`; no MariaDB. (notes 3, 4)
- DynamoDB: stop every v1.5.0 instance, plan more write capacity. (note 5)
- Go: build with 1.26.12, 1.27.5 or later. (note 1)
- PostgreSQL through `pgx` with `sslmode=verify-ca`: set the root certificate.
  (`sslmode=verify-ca` in `pgx`)
- Look for subjects and client IDs now refused. (notes 10, 11)

**2. Custom stores, login steps and grants**
- Test the store with `contract.Run` and the other `Run` functions of
  `op/store/contract`. They have new rules. (note 6; `op/store/contract` has)
- `UserStore.FindBySubject`: return the `Subject` you were asked for.
  (`UserStore.FindBySubject` must)
- Grants: two first logins at once leave one grant. (a custom `GrantStore`
  must)
- Shared Signals: `Pending` fills `StreamID` in each event.
  (`SSFEventStore.Pending` must)
- Shared Signals: `DeleteExpired` deletes in steps that each take effect.
  (`SSFEventStore.DeleteExpired` must)
- `GC` of the access token and revocation stores: the same. (`GC` of)
- Shared Signals: `Ack` compares bytes; the suite checks it.
  (`op/store/contract` has)
- Seed static clients under the exact ID that is stored. (note 18)
- Custom login steps: create the account before the chain ends, and return a
  true `AuthTime`. (a sign-in for a subject; the login chain checks)
- Enrolment pages: match the errors with `errors.Is`. (the enrolment kits
  refuse)
- Device verification page: match `ErrUnknownDeviceCode`. (note 7)
- Custom grants: lifetimes of at least one second, one scope per entry, tokens
  in printable ASCII, claims in Unicode; audiences are issued in canonical
  form. (a custom-grant handler; a custom grant handler; an `AccessToken` or
  `IDToken`; `ExtraClaims` of; an audience returned)
- ID-JAG policies: one scope per entry, valid UTF-8. (an ID-JAG policy
  decision)

**3. Configuration, most of it refused by `op.New`**
- Try the production configuration in a test environment. (note 30)
- Secrets: `op.HashClientSecret`. Lifetimes: at least one second. All
  settings, with fixes, are in one list. (`op.New` refuses settings)
- Proxies: list addresses, not `0.0.0.0/0` or `::/0`. (note 12)
- Paths: only characters a URL carries unescaped. (note 13)
- Pages: set `script-src` or `default-src`; show requested claims. (note 8)
- Static clients: `xn--` hosts, public keys only, `https` for FAPI, also in a
  local demo. (notes 20, 24, 16)
- Pairwise: set `SectorIdentifierURI`, keep the v1.5.0 salt. (notes 9, 21)
- Keys: a KMS must answer at startup; check trusted issuers' keys. (notes 17,
  27)
- Clients whose keys or endpoints are in CGNAT or another special address
  range, or whose `jwks_uri` is `http`: `op.WithAllowPrivateNetwork`. `op.New`
  does not report these. (outbound fetches refuse; `jwks_uri` is fetched)
- Encryption keys: leave `Algorithm` empty to accept every fitting one. (an
  entry of; the JWKS entry of)
- Scope names: ASCII. `KindLabel`: up to 64 characters. (notes 25, 29)
- Options whose grant or feature is off: remove or enable. (note 19)
- Published URLs that are not valid: correct them. (`op.New` holds the URLs)

**4. What client developers see**
- A consent page for claims requested by name. (a claim that a client)
- `invalid_client_metadata` more often. (dynamic registration refuses more)
- Refused: `request_uri` without `client_id`, some repeated parameters, and
  under FAPI long-lived request objects. (note 14; `/authorize` refuses)
- Under FAPI: PKCE beside CIBA, and no RS256 for a jwt-bearer assertion.
  (`profile.FAPICIBA` requires; a jwt-bearer assertion)
- CIBA: no direction controls in `binding_message`, and only spaces between
  scopes. (a CIBA `binding_message`; only a space separates)
- `invalid_client` for an assertion with another `typ`. (note 23)
- `invalid_request` for a control character or invalid UTF-8 in most
  parameters, and text that is not Unicode in JSON. (a request parameter with;
  a JSON body)
- `authorization_details` refused more often, and at most 256 KiB for one
  grant. (`authorization_details` is; note 15; a grant holds)
- Registration refuses long names, and metadata for what is turned off. (notes
  26, 28)
- Resource servers: `authorization_details` only for their own resource, and
  `resource` in canonical form. (an access token issued; protected-resource
  metadata)
- 500 or 503, not a 4xx, if a store fails: retry. (a token exchange; the
  endpoints that take; a request object whose; a logout request)
- `invalid_grant` on refresh once the subject type changed. (note 22)

**5. Operations**
- SQL with the device-code or CIBA grant: schedule `Store.GC`. (the SQL
  adapter no longer)
- Deleting grant records yourself now ends the codes and refresh tokens under
  them; clear the `Scope` instead. (an authorization code whose)
- Alert on `endpoint.server_error`. (Audit event `audit.EndpointServerError`)
- Watch the new warn events, such as `refresh.subject_changed`. (Audit events
  `audit.RefreshSubjectChanged`)
- Set `op.WithLogger`: error texts move there from audit events. (audit events
  no longer carry)
- Counts of `consent.granted` drop: a login without a consent page records
  none. (`consent.granted` is recorded)
- Match some failure log lines by `event`, not by message. (the log lines)
- Check filters on message text: some texts changed. (the text of these log
  lines)
- Filters on level: some info and warn lines are errors now. (the level of a
  log line)
- Failed revocations of a deleted user: count `token.revoke_failed` too. (when
  a user has been deleted)

### Upgrade notes

- **1. Toolchain.** Build with Go 1.26.12, Go 1.27.5 or later, which carry the
  standard library's current security fixes. The minimum language version
  stays `go 1.26.0`; the module's `toolchain` line does not bind your build.
- **2. SQL adapter.** Apply migration `000007_v1.6.0` before starting the new
  binary, on every engine: run `Store.Migrate` once from a deploy job, or hand
  the files of `Store.Migrations()` to your migration tool. `op.New` never
  applies it. When the SQL adapter holds the clients, `op.New` refuses to
  start without it. On MySQL, 20 of its 25 statements copy their table; only
  the pushed requests and the revoked `jti`s are changed in place. Reads
  continue, but writes to each table wait until its copy ends: logins and
  consents while the grants or sessions are copied, token refreshes while the
  refresh tokens are, and with opaque or registered access tokens every token
  response while those are. One million access tokens took 94 seconds in one
  measurement on MySQL 8.0.20; time the file on a copy of your own database.
  Section v1.6.0 of
  [`MIGRATIONS.md`](op/storeadapter/sql/schema/MIGRATIONS.md) says what the
  size of each table follows and which rows can be deleted first. Create a
  MySQL database with `CHARACTER SET utf8mb4`: with a `utf8mb3` default the
  schema checks pass, and a later write of a character such as an emoji fails.
  Run the migration in a quiet period, delete expired rows first with the
  adapter's `Store.GC`, and make sure no long transaction is open. On
  PostgreSQL and SQLite the migration only adds columns and does not rewrite a
  table. The new columns on the clients, refresh tokens and opaque access
  tokens are added instantly. v1.5.0 and v1.6.0 may run side by side once it
  is applied; a token issued or rotated by a v1.5.0 instance carries no
  `issued_subject`.
- **3. MariaDB and old MySQL.** The MySQL dialect needs MySQL 8.0.20 or later.
  MariaDB was listed as supported but cannot parse the adapter's upserts; it
  is now refused.
- **4. MySQL `sql_mode`.** Run `SELECT @@SESSION.sql_mode` through the OP's
  own connection settings before upgrading; a managed server may not use
  MySQL's default, which is strict. If it lists neither `STRICT_TRANS_TABLES`
  nor `STRICT_ALL_TABLES`, add `STRICT_TRANS_TABLES` to the server's
  `sql_mode` or set it in the DSN before starting v1.6.0. Rows written without
  a strict mode may already hold cut values; a value exactly as long as its
  column is a candidate.
- **5. DynamoDB adapter.** Replace every running v1.5.0 instance. While one
  still serves the token endpoint, a poll can reopen a redeemed device code or
  CIBA request. Plan for more write capacity: a conditional write that decides
  whether a code, token or `jti` was already used costs twice the write units
  it did.
- **6. Custom stores.** Run the tests of `op/store/contract` against the
  store: `contract.Run`, and `RunSSF`, `RunPasskeys`, `RunAuthnLockouts`,
  `RunEmailOTPs`, `RunTOTPs` and `RunRecoveryCodes` for the stores you have.
  The new cases state each rule. Many of them run two calls at once, so run
  the suite against the real database, not a stub. A check and the write it
  guards belong in one statement or under one lock: look for a read followed
  by a write in `UpdateClient`, `Reschedule`, `RecoveryStore.Put`, the
  takeover of an expired record, and the revocations of refresh tokens.
  Identifiers are compared byte for byte, so check the collation of the
  columns, and `UserStore.FindBySubject` returns the `Subject` it was asked
  for. A record is expired from the instant `ExpiresAt` names, `RevokeGrant`
  refuses a zero `RevokedAt`, `SessionStore.Save` and `Touch` refuse a zero
  `ExpiresAt`, `UpdateAssertion` raises `CloneWarning` when a used counter
  does not advance, and every record is returned with the `ExpiresAt` it was
  given. A lockout record with `FailedCount` 0 keeps its `FirstFailureAt` as
  written, even when that lies shortly in the future. A store that does not
  persist `FirstFailureAt` still locks an account, and a correct password or a
  cancelled attempt still does not count as a failure. It loses the 24-hour
  window: failures never age out, and only a sign-in that clears the count
  removes them. An attempt that was started before such a sign-in and
  cancelled after it can also take one later failure off the count. Such a
  store fails the contract suite, as does one that drops `LockedUntil`. A
  refresh or opaque access token comes back with the `IssuedSubject` it was
  saved with, empty included. A store that drops it fails the contract suite,
  but still runs. A user store that implements `store.UserPasswordHashUpdater`
  now receives a new hash at sign-in for an argon2id hash with weaker
  parameters too, also when `PrimaryPassword.LegacySchemes` is empty, so other
  code that reads the column must accept argon2id at m=65536, t=3, p=1. A
  client store keeps `store.Client.UserInfoSignedResponseAlg`; without it, the
  client gets the response its `Accept` header asks for. Saving a grant
  replaces its `Claims`, also with none. A decorator that embeds a store
  interface forwards each optional extension explicitly.
  `examples/26-byo-store-from-scratch` is the reference.
- **7. `op/devicecodekit`.** A verification page that tells a mistyped code
  from a fault by `ErrInvalidArgument` matches `ErrUnknownDeviceCode` instead.
  If the store's clock is pinned, pass the same clock in `Deps.Clock`.
- **8. Custom templates and page policies.** A logout confirmation template
  renders the name and the value of every entry in `Fields`. A
  Content-Security-Policy contains `default-src` or `script-src`. A custom
  login UI passes `rp_id` and `user_verification` to the browser's passkey
  call, and keeps a username the prompt marks with `id_token_hint_locked`
  unchanged. A consent page does not let the user leave out `openid`, which
  the prompt marks `required`; an answer without it gets a 400. An
  `op.WithInteractions` extension that returns a `Result.Scope` keeps `openid`
  and every requested scope registered as `Required` in it. With
  `op.WithAuthorizationDetailTypes`, a custom consent template, driver or SPA
  shows every element of `AuthorizationDetails` (`authorization_details`) and
  says that approving grants them all. `JSON.parse` in a SPA rounds an integer
  above 2^53, so let a detail type carry such a value as a string. A custom
  consent page also lists every name in `Claims` (`claims`) and says that
  approving shares them: the OP records the approval when the page is
  approved, whether or not the page showed the names. A consent template now
  receives client text, `Claims` and `AuthorizationDetails`, a login template
  the username hint, the masked email address and the captcha provider, a
  chooser template the subject and display name, and a logout template
  `ClientName`, with Unicode direction controls already replaced. A custom
  driver or SPA receives the original values: pass each one it shows through
  `interaction.DisplayText`, or replace U+202A-U+202E and U+2066-U+2069 with
  U+FFFD in the browser.
- **9. Pairwise clients.** A client with `subject_type=pairwise` and no
  `sector_identifier_uri` needs only `https` redirect URIs on one host. A new
  native app with a private-use scheme or a loopback redirect registers a
  `sector_identifier_uri`, and so does a static pairwise client without
  redirect URIs, for example one that uses only the device-code or CIBA grant.
  Dynamically registered clients that exist already keep their subjects and
  can still be updated; one that needs another loopback or private-use
  redirect URI registers anew. A static client is checked at every start: set
  the new `SectorIdentifierURI` field of its seed and run
  `op.SyncStaticClients` before `op.New`. To keep the subjects of its users,
  name the host of the redirect URI they were derived from, for example
  `https://127.0.0.1/` for `http://127.0.0.1:8080/cb`, or
  `https://localhost/`. The OP does not fetch the document of a static client.
  Another host gives the users new subjects. A client whose redirect URIs have
  no host, such as `com.example.app:/cb`, never got a token and has no
  subjects to keep. If you offered dynamic registration with
  `op.WithPairwiseSubject`, or your own code writes client records, review the
  stored clients with `subject_type=pairwise`, no `sector_identifier_uri` and
  a redirect URI that is not `https`. Such a client shares its subjects with
  the `https` site on the same host, so the two can correlate a user. Many are
  legitimate native apps; removing or registering one again is your decision,
  and registering again gives its users new subjects. The audit event
  `token.pairwise_sector_unproven` names each one when a `sub` is next derived
  for it.
- **10. White space in identifiers.** A user whose stored subject begins or
  ends with white space can no longer sign in, and a static client whose ID
  does stops `op.New`. Look for both before upgrading and give them an
  identifier without it. `Provider.ForgetSubject` refuses such a subject too,
  so erase its data in the store.
- **11. Long identifiers.** A subject or a client ID over 255 characters, with
  a NUL byte or with invalid UTF-8 is refused like one with outer white space,
  because no shipped store can hold it on every engine. Only a store of your
  own can contain one: look for them before upgrading, and give the user or
  client another identifier. An `op.WithSubjectGenerator` of your own returns
  values within the same limits; its users cannot get tokens otherwise.
  `Provider.RevokeSubject` and `ForgetSubject` still accept a subject over 255
  characters.
- **12. Trusted proxies.** `op.New` with `op.WithMTLSProxy`, and `rs.New` with
  `rs.Config.MTLSProxy`, no longer start when the proxy list contains
  `0.0.0.0/0` or `::/0`. For `op.WithMTLSProxy` that includes the
  `op.WithTrustedProxies` list it falls back to. List the addresses or the
  private range of the proxy instead, without an IPv6 zone, and give the
  certificate header its exact name, without spaces or a colon.
- **13. Endpoint paths.** If `op.WithMountPrefix`, `op.WithEndpoints` or
  `op.SPAUI.LoginMount` holds a character that a URL path has to
  percent-encode, such as `<`, `|` or a non-ASCII letter, choose a path of
  letters, digits and `-._~!$&'()*+,;=:@`. Tell clients that store the
  endpoint URLs. An issuer with such a path keeps working, with a startup
  warning.
- **14. Request objects under FAPI.** Under a FAPI profile, a client that
  signs request objects with an `exp` more than 60 minutes after `nbf`
  shortens the lifetime.
- **15. Numbers in `authorization_details`.** A client that sends a number
  which is neither a signed 64-bit integer nor exactly the shortest decimal of
  a float64, such as `18446744073709551615` or `1e400`, sends it as a string.
  Copies of one element that v1.5.0 stored under two spellings are dropped the
  next time a request with `authorization_details` updates the grant.
- **16. Redirect URIs under FAPI.** Under `profile.FAPI2Baseline`,
  `profile.FAPI2MessageSigning` or `profile.FAPICIBA`, look for clients with
  an `http` redirect URI. Move web clients to `https`, and register a desktop
  client as `application_type` `native` on a loopback address. For local
  development, `op.WithAllowLocalhostRedirectURIs` admits loopback `http` for
  web clients too.
- **17. Signing keys.** `op.New` signs once with the active key of
  `op.WithKeyset` and refuses it when the signature fails, so a KMS or HSM
  must be reachable, and its credentials valid, at startup. Rotate with a new
  `Keyset` entry; do not replace the private key behind a signer that is in
  use.
- **18. Client IDs in the store.** If your store matches client IDs without
  regard to case or trailing spaces, make every static seed use the exact ID
  that is stored; otherwise `op.New` and `op.SyncStaticClients` stop and name
  both IDs. Use the stored ID in the seed when both are the same client, or
  rename one of them when they are not.
- **19. Grants without `authorization_code`.** If `op.WithGrants` leaves that
  grant out, remove the options that only the browser flow uses; the error
  from `op.New` names them. `op.WithDynamicRegistration` stays valid, so
  clients registered earlier can still be read, updated and deleted.
- **20. Client URIs.** In static clients, write an international host in its
  `xn--` form and percent-encode non-ASCII characters, spaces, quotes and
  backslashes in paths and queries; `op.New` refuses the seed otherwise.
  Stored dynamic clients keep working with the URIs they hold, except a
  redirect URI whose host a browser reads as another one.
- **21. Pairwise salt.** Start v1.6.0 with the salt v1.5.0 used, the same in
  every instance: the first start records its fingerprint, and `op.New`
  refuses any other salt from then on. Two issuers with different salts can no
  longer share one store; give each its own. To change the salt, set up a new
  issuer with its own store and migrate the relying parties.
- **22. Client subject changes.** Changing a client's `subject_type` or
  pairwise sector gives its users new identifiers. A refresh token issued
  since the upgrade is then refused, one issued before it returns the new
  identifier, and logout tokens and security events name the new identifier. A
  `prompt=none` request that sends an ID Token from before the change as
  `id_token_hint` gets `login_required`; without the hint it succeeds and
  returns the new identifier. On a store without a `MetadataStore`, where
  `op.New` cannot check it, a new salt for `op.WithPairwiseSubject` does the
  same to every pairwise client.
- **23. Client assertions.** A relying party that signs every JWT with `typ:
  oauth-authz-req+jwt` changes its client assertions to
  `client-authentication+jwt`, `JWT` or no `typ`. Request objects keep
  `oauth-authz-req+jwt` and leave the client_id out of `sub`.
- **24. Client keys.** A client key whose `key_ops` names only private-key
  operations, for example `["sign"]` left on an exported public key, is
  refused at registration, in an update that changes `jwks` and for static
  clients: publish `["verify"]` or leave `key_ops` out (RFC 7517 section 4.3).
  Stored clients and Client ID Metadata Documents keep working with their
  other keys, because the key is skipped; without another usable key the
  client can no longer authenticate with a signature. A set built with
  `op.LoadPublicJWKS` from a private key needs no change.
- **25. Scope names.** A scope registered with `op.WithScope`, listed for a
  static client, a protected resource or an initial access token has to be
  printable ASCII without a space, a double quote or a backslash. Rename any
  other: clients request the new name, and users are asked for consent again.
  A client record that already holds the old name keeps working: every grant
  still issues that scope, and a registration update may send it back. Remove
  the old name from client records after the rename, because a scope the OP no
  longer registers has no `AllowedClients` restriction.
- **26. Client metadata length.** Registration refuses a `client_name` over
  255 characters. A dynamically registered client that already holds a longer
  value keeps working, and an update may send that value back.
- **27. Trusted issuer keys.** With `op.WithJWTBearerGrant` and an inline
  `JWKS`, remove private and symmetric keys, RSA keys under 2048 bits, keys
  whose `alg` does not fit their type or `use`, and keys whose `key_ops` names
  only private-key operations, and keep at least one key the OP can verify
  with: P-256, Ed25519, or RSA of 2048 bits or more, under an algorithm the
  profile allows. v1.5.0 started with any set that parsed; `op.New` now
  returns a configuration error.
- **28. Client registration.** If clients register metadata for a grant or
  feature the OP has turned off, enable it, for example
  `op.WithFeature(feature.Introspect)` for
  `introspection_signed_response_alg`, or have the clients leave the member
  out.
- **29. Custom login steps.** An `op.ExternalStep` whose `KindLabel` or prompt
  type is over 64 characters stops `op.New`; shorten it.
- **30. `op.New` failures.** Start the new version with the production
  configuration in a test environment first: the `Changed` section lists the
  settings that are now refused at construction.

### Security

- A credential guess is counted before it is checked. Guesses sent in parallel
  used to pass the lock test together, so an attacker had all of them
  evaluated beyond the lockout threshold and could sign in with a correct one
  among them. At most the threshold is evaluated now, across every factor, and
  a lock taken meanwhile refuses a correct guess; a TOTP, email or recovery
  code refused that way stays usable. The last wrong TOTP or email code before
  the factor's own lock now counts as well. The callback of a `StepRedirect`
  is refused while the account is locked.

- An authorization request that names an end-user with `id_token_hint` or
  `claims.id_token.sub` gets a code for that end-user only. Another account
  signed in on the same browser could answer it before. `prompt=none` without
  a matching session answers `login_required`, and a hint that is invalid,
  issued to another client or in conflict with `sub` answers
  `invalid_request`.

- Consent is decided for the account that signs in. When a request was
  re-authenticated, the previous account's grant used to count, so one
  account's consent could stand in for another's. A login completed after its
  session ended, or after the browser moved to another account, answers
  `login_required` instead of issuing a code for the earlier account.

- **BREAKING:** a claim that a client requests through the `claims` parameter
  is released only with the user's consent. A client could name any claim and
  receive it in the ID Token and at UserInfo, whether or not the user had
  approved a scope for it, and even after the user had refused that scope.
  Consent is now an approved scope that releases the claim, or an approval of
  the claim by name: the consent page lists every requested claim that no
  requested scope releases, and approving the page approves them all. A
  repeated request that names a claim the grant does not cover shows the page
  again. With `prompt=none` such a claim is left out without an error, also an
  essential one. A grant from an earlier version asks once for the claims
  requested by name. An approval covers exactly the name shown, so `name#ja`
  is asked for beside `name`; a scope that releases `name` covers both. A
  grant holds up to 16 KiB of names approved this way, counted as JSON; past
  that the oldest are dropped. A dropped claim is no longer released, also not
  for tokens issued before, and the user is asked again when a client next
  requests it. The audit event `consent.claims_dropped` records the number. A
  Grant Management merge that would drop an approved claim is refused with
  `invalid_request` and leaves the grant unchanged. A claim that belongs to a
  scope of this OP is also left out for a client that may request none of the
  scopes that release it: add the scope to the client. When the user refuses a
  scope on a later consent page, claims of that scope approved by name stop at
  UserInfo and on refresh. Access tokens and refresh tokens issued before keep
  their scopes, and the claims those scopes release. A custom consent page,
  also one copied from the v1.5.0 `sample/`, must list the names in `Claims`:
  the OP records the approval whether or not the page showed them (note 8).

- **BREAKING:** a user cannot refuse `openid` when the request asks for it, as
  the documentation of `op.Scope.Required` already said. The built-in page
  accepted an answer without it, and the client got an access token without an
  ID Token, or one without any scope. The consent prompt now marks `openid` as
  `required`, and an answer that leaves it out gets a 400 and can be corrected
  on the same page. The rule holds for any interaction that answers for
  consent, and there for a requested scope registered as `Required` too: an
  `op.WithInteractions` extension that returned a `Result.Scope` without one
  could remove it from the code. To refuse the whole request, a custom page
  sends `DELETE` to the interaction URL, and the client receives
  `access_denied`.

- A logout no longer reports success while a session is live. A cross-site
  POST reached `/end_session` without the `SameSite=Lax` session cookie and
  was answered as signed out, which left the session and its tokens usable. It
  is now continued as a GET that carries the cookie; a framed GET without the
  cookie gets a 400, and a retry after a partial failure ends the remaining
  sessions. A `logout_scope=current` confirmation is refused once another
  account is active.

- **BREAKING:** a `client_assertion` whose `typ` names another kind of JWT is
  refused with `invalid_client`. A request object signed with `sub` set to the
  client_id also authenticated the client, so whoever saw it pass through the
  browser could reuse it at the token endpoint. Accepted are
  `client-authentication+jwt`, `JWT` and no `typ`; a relying party that puts
  the request-object `typ` on its assertions must change that.

- A GET authorization request whose query does not decode is refused. The
  undecodable pair used to be dropped and the rest served, so a damaged
  `code_challenge` turned PKCE off for a confidential client.

- A request object whose `exp`, `nbf`, `iat` or `jti` has the wrong type is
  refused. Such a claim was read as absent, so an object could escape its
  validity window and the replay check.

- **BREAKING:** under a FAPI profile, a request object whose `exp` lies more
  than 60 minutes after its own `nbf` is refused, with
  `invalid_request_object` at the PAR endpoint and `invalid_request` at the
  backchannel authentication endpoint. `nbf` and `exp` were each compared with
  the current time, so an object could live for almost two hours. FAPI 2.0
  Message Signing section 5.3.1 and FAPI-CIBA section 5.2.2 require the limit;
  `profile.FAPI2Baseline` applies it too, although its specification sets
  none. A client with a longer lifetime has to shorten it.

- JWT claims, DPoP proofs, `id_token_hint`, the `claims` parameter, JWE
  headers and `authorization_details` are read by exact member name, and a
  repeated member is refused. A caller could previously send `iss` beside
  `ISS`, or one member twice, and have two checks of the same document see
  different values.

- **BREAKING:** a key verifies only what its JWK declares. A signature made
  with another algorithm than the JWK's `alg` is refused for client
  assertions, request objects and `op/rs` token checks, and `key_ops` is
  honoured together with `use`. A key published for key agreement could verify
  a client assertion before, and a verification key could receive encrypted
  responses. A registration whose key set has no usable key left is refused,
  so a client corrects the members of its JWK Set. An inline JWK Set is
  refused for a single key whose `use` and `key_ops` permit no public-key
  operation, and the error names the key's `kid`. That holds for registration,
  an update that changes `jwks`, static clients and `op.AssertionIssuer`. In a
  stored client, a Client ID Metadata Document or a set fetched from a
  `jwks_uri`, the key is skipped. `op.New` also refuses an
  `op.AssertionIssuer.JWKS` that holds a private or symmetric key, or no key
  that may verify a signature. A public key whose `key_ops` names only
  private-key operations, for example `["sign"]`, is no longer used, although
  it worked before: the client publishes `["verify"]` or leaves `key_ops` out.

- **BREAKING:** an entry of `op.WithEncryptionKeyset` that sets `Algorithm`
  decrypts only that algorithm. It used to decrypt any algorithm that fits its
  type, whatever the published key declared. Leave `Algorithm` empty to accept
  every fitting algorithm.

- An encrypted request object holds one JWE. Up to nine could be nested, so a
  single unauthenticated request could cost dozens of private-key operations.
  A JWE with data in the encrypted-key segment next to direct key agreement is
  refused as well.

- **BREAKING:** a pairwise client without `sector_identifier_uri` must
  register only `https` redirect URIs on one host. A native client could name
  a host it does not control in a private-use redirect URI, take that host's
  sector and receive the pairwise subjects of the clients there. The rule
  holds for dynamic registration, updates, static clients and Client ID
  Metadata Documents. Dynamically registered clients that exist already keep
  their subjects and can still be updated; an update that changes the redirect
  URIs, `subject_type` or `sector_identifier_uri` of a pairwise client must
  satisfy the new rule and must not change the host its subjects are derived
  from. Such a client that needs another loopback or private-use redirect URI
  registers anew. A static pairwise client without redirect URIs, as one that
  uses only device code or CIBA, needs one too. Static clients name it in the
  new `SectorIdentifierURI` field of the seed.

- **BREAKING:** a jwt-bearer assertion under a FAPI profile must be signed
  with PS256, ES256 or EdDSA, as client assertions already were. An issuer
  signing with RS256 used to be accepted and now gets `invalid_grant`.

- **BREAKING:** outbound fetches refuse every special-purpose address range,
  among them shared address space (CGNAT), 6to4, Teredo and local NAT64, and
  more cloud credential endpoints. A client-supplied URL could make the OP
  connect to those before. A NAT64 address is judged by the IPv4 address it
  reaches. An internal host in such a range needs `op.WithAllowPrivateNetwork`
  for that kind of fetch; the credential endpoints stay blocked.

- **BREAKING:** `jwks_uri` is fetched over `https` only, unless
  `op.WithAllowPrivateNetwork(op.OutboundJWKS)` is set. A client record
  written straight to the store could have its verification keys fetched over
  a connection that anyone on the path can alter.

- A stalled host can no longer hold up the OP's outbound fetches. A Client ID
  Metadata Document names its URLs without authentication, and enough of them
  on a stalled host blocked the `jwks_uri` of registered clients; such clients
  can now use at most half of the fetches the OP runs at the same time. One
  deadline covers name lookup and transfer, and at most 64 KiB of response
  headers is read, where a peer could make the OP buffer 10 MiB.

- A `redirect_uri` or `post_logout_redirect_uri` with a `javascript`, `data`
  or `vbscript` scheme, or one that is not absolute, is never used. A client
  record written straight to the store could have the OP send the browser to a
  script. Client links with such a scheme are left out of the prompts.

- `tls_client_auth_subject_dn` is compared attribute by attribute in both
  directions. Attributes such as DC and UID were ignored, so a certificate
  that differed only in those from the registered name authenticated the
  client.

- A file behind a symlinked directory can no longer be served from outside the
  static root of `op.SPAUI`, and a symlinked directory no longer lists its
  files.

- The OP itself refuses a session, interaction, pushed `request_uri`, device
  code, CIBA request or email code that is past its expiry or has none. It
  relied on the store's lookup for several of these, so a store that returned
  an expired record kept a session or code usable.

- An exchanged token never outlives its source. An expired `subject_token`
  could be exchanged inside the clock leeway, and repeating the exchange kept
  access alive.

- Revocation reaches tokens it could miss. The OP records that a grant is
  revoked before it revokes the tokens of the grant, under every revocation
  strategy, so a token issued in between is refused. With
  `op.RevocationStrategyJTIRegistry`, the row of a revoked token is now kept
  until no clock tolerance can accept the token any more; a cleanup could
  delete it earlier. Withdrawing all authorization details from a grant
  reaches its live refresh chains and access tokens.

- A solved captcha no longer resets the failure count that other login rules
  read, which let an attacker discharge a step-up due after repeated failures.
  An unknown risk decision denies the login instead of allowing it, and a
  risk-demanded step-up starts a factor the user is enrolled in.

- A second passkey assertion that repeats a used signature counter is refused,
  also when both arrive together. Two copies of one authenticator could each
  sign in with the same counter before.

- A passkey store that ignores letter case or trailing spaces in a subject
  lists the passkeys of `"ALICE"` for `"alice"`, and the passkey step accepted
  them. Someone who had passed the first factor as `"alice"` could complete
  the second one with the passkey of the other account, and the
  re-authentication of an account picked in the chooser likewise. It was no
  sign-in without a factor. The OP now treats such a list as a store fault:
  the sign-in ends with `server_error`, raises `endpoint.server_error`, and
  does not count as a failed attempt. As long as the store mixes the two, the
  user cannot sign in through that step, not even with another factor offered
  beside the passkey, and cannot enrol one. Make the store compare subjects
  byte for byte, or remove the other account's passkey. The shipped stores are
  not affected in this release.

- A user store that answers a lookup by subject with the record of another
  user could have the email code sent to that user's address, which bypassed
  the second factor for someone who had passed the first one as the other.
  `/userinfo` and the ID Token carried that user's email address, name and
  other claims under the `sub` that was asked for. The OP now takes nothing
  from such a record; see `UserStore.FindBySubject` under Changed.

- A passkey's RSA key must have 2048 to 4096 bits and an algorithm that
  registration offers, and a registration response is limited to 32 KiB. A
  user could enrol an oversized key and make each later sign-in cost seconds
  of CPU.

- A successful password sign-in replaces an argon2id hash that is cheaper than
  one `op.HashPassword` makes, measured by memory times iterations, when the
  store implements `store.UserPasswordHashUpdater`. Such an account answers a
  wrong password faster than an unknown user, which shows that it exists. A
  hash of equal or higher cost is left unchanged; `op.PrimaryPassword`
  documents the differences that remain.

- **BREAKING:** a subject that begins or ends with white space is refused.
  MySQL compares `"alice "` and `"alice"` as equal, so such a subject reached
  the other user's records. A factor that returns one ends the sign-in
  attempt, and `Provider.RevokeSubject`, `ForgetSubject` and
  `EmitSecurityEvent` return a configuration error. A CIBA `HintResolver` that
  returns one gets `login_required`; a jwt-bearer `ResolveSubject` or a custom
  grant handler gets `server_error`; device approval returns
  `devicecodekit.ErrInvalidArgument`. An approval that already names one, and
  a token presented for exchange, get `invalid_grant`. A session stored before
  the upgrade for such a subject counts as expired: it issues no code, is not
  extended and does not appear in the account chooser, and the user is asked
  to sign in again. Logout still removes it and revokes its tokens. The OP
  does not trim the value. A subject over 255 characters, with a NUL byte or
  with invalid UTF-8 is refused in the same places with the same errors; MySQL
  answered one with a server error in the middle of the flow.
  `Provider.RevokeSubject` and `ForgetSubject` accept a subject over 255
  characters, so that what your own store holds for one can still be ended.
  Look for such subjects before you upgrade and give those users another
  identifier (note 10).

- **BREAKING:** a `sub` returned by your `op.WithSubjectGenerator` is held to
  the same rule: one over 255 characters, with leading or trailing white
  space, with a NUL byte or with invalid UTF-8 ends the request with
  `server_error`. It was sent as given. JSON has no form for an invalid byte
  and replaces each with U+FFFD, so two users could reach a client under one
  `sub`.

- **BREAKING:** `op.New` refuses `op.WithMTLSProxy` when its trusted proxy
  list, or the `op.WithTrustedProxies` list it falls back to, contains
  `0.0.0.0/0` or `::/0`. With such a list any peer could present another
  client's public certificate in the header and pass as that client. List the
  addresses or the private range of the proxy instead. `rs.New` refuses such a
  list in `rs.Config.MTLSProxy` too: with it, a stolen certificate-bound token
  worked from any address with only the client's public certificate.

- **BREAKING:** under `profile.FAPI2Baseline`, `profile.FAPI2MessageSigning`
  and `profile.FAPICIBA`, an `http` redirect URI is accepted only for a client
  with `application_type` `native` on a loopback address (FAPI 2.0 Security
  Profile section 5.3.2.2). A web client could have its authorization code
  sent over a connection others can read. Registration, Client ID Metadata
  Documents and static clients refuse such a URI with `invalid_redirect_uri`;
  `op.New` does not start with such a static client, also not for a local demo
  on `http://127.0.0.1`. A client already in the store is refused at
  `/authorize` and `/par` with `invalid_request`, without a redirect. Move web
  clients to `https`, or register a desktop client as `native`. For local
  development, `op.WithAllowLocalhostRedirectURIs` admits loopback `http` for
  web clients too.

- **BREAKING:** a `jwks` that names a member twice, in the set or in one of
  its keys, is refused at registration, in an update that changes `jwks`, for
  static clients and for `op.AssertionIssuer.JWKS`. The last value was used,
  so a secret in the first was stored unseen. A fetched set is read as before.

- **BREAKING:** a client ID reaches only the client stored under exactly that
  ID. A MySQL collation can answer a lookup of `RP` or `rp ` with the client
  `rp`. The authorization endpoint then issued a code that could not be
  redeemed, and registration management accepted the other ID with the real
  client's token. Reading a registration under the other ID answered 200, and
  deleting it 204. Such a request is now answered as an unknown client. So is
  a client ID over 255 characters, with a NUL byte or with invalid UTF-8,
  which PostgreSQL and DynamoDB answered with `server_error`. A static seed
  whose ID differs from the stored one in case or trailing spaces stops
  `op.New`; use the stored ID (note 18).

- **BREAKING:** a CIBA `binding_message` with an explicit Unicode direction
  control (U+202A-U+202E, U+2066-U+2069) is refused with
  `invalid_binding_message`. It could reorder the text the user compares on
  the authentication device. The marks U+200E, U+200F and U+061C stay allowed.

- **BREAKING:** every URI member of client metadata must be a URI as RFC 3986
  defines it, and the host of an `http` or `https` member must be a canonical
  IP address or ASCII labels that do not end in a number. A browser reads
  `0x7f.1` and `2130706433` as `127.0.0.1` and folds full-width letters, and a
  Unicode direction control reorders a host on the consent page, so the
  registered host was not the one the user saw or reached. Refused now:
  `https://日本.example` (register `https://xn--wgv71a.example`), a raw
  non-ASCII character, space, quote or backslash in a path or query
  (percent-encode it), an incomplete percent escape, and an IPv6 address in a
  long or upper-case spelling. Registration, updates and Client ID Metadata
  Documents answer `invalid_redirect_uri` for `redirect_uris` and
  `invalid_client_metadata` for the other members, and `op.New` refuses such a
  static client. An update that sends a stored value back unchanged passes.

- **BREAKING:** a stored `redirect_uri` or `post_logout_redirect_uri` with an
  `http` or `https` host that a browser reads as another host is no longer
  used. The browser went to a host other than the one the client record names:
  `https://0x7f.1` and `https://2130706433` are `127.0.0.1`, full-width
  letters become ASCII, and a soft hyphen is dropped. `/authorize` answers
  with an error page, and a logout ends on the OP's own page. Register the
  host the browser shows, an international one in its `xn--` form. A stored
  host in its own script, such as `https://日本.example`, keeps working.

- A TOTP record or recovery batch that belongs to another subject is reported
  as a store fault. If a store returned one, that person's code completed the
  sign-in.

- Encoded reserved characters stay distinct in a resource indicator. A request
  for `/a%2Fb` was issued a token for the registered `/a/b`.

- The consent screen shows the `authorization_details` of the request. It
  listed only the scopes, so a relying party could have a user approve a
  payment whose amount the page never showed, and the grant recorded it as
  consented. The built-in page lists every element and says that approving
  grants them all. A custom consent template, driver or SPA must render the
  new `AuthorizationDetails` field itself.

- **BREAKING:** an access token issued for a resource, and its introspection,
  carry only the `authorization_details` elements meant for that resource.
  Every resource server could read the details meant for the others. An
  element whose `locations` does not name the resource is left out; one
  without `locations` is kept. The whole identifier is compared, so a location
  below the resource's path does not match. The token response lists the same
  elements as the access token. A resource server that acts on such an element
  needs its own resource indicator among the `locations`.

- An access token, or an ID token presented for exchange, whose `nbf` is ahead
  of the clock by more than the leeway is refused; the claim was ignored.

- The masking of secrets in the records sent to `op.WithLogger` and
  `op.WithAuditLogger` covers `slog.LogValuer` values, groups with a sensitive
  name, secrets that follow a line break, and the password in a connection
  string or URL. It also covers the message, string attributes and the text of
  errors: `name=value` for a sensitive name, `password: value` or `secret:
  value`, a quoted value and a JSON member. A reader of the logs could see
  those values before. A secret in another form, such as an unquoted password
  with white space, is not recognised.

- Deleting a client also deletes its Shared Signals stream and queued events.
  The OP kept delivering events to the deleted client's endpoint, and a client
  registered again under the same ID inherited the stream.

- On DynamoDB, one device code or `auth_req_id` can no longer be redeemed
  twice. A poll racing the redemption wrote the approved status back.

- On DynamoDB, a revoked refresh token never redeems and a logout by subject
  reaches every session. A revocation that stopped partway left tokens marked
  revoked that still worked, and a session saved a moment earlier could be
  missed.

- On PostgreSQL, a refresh token rotated while its grant or client is being
  revoked is revoked too; it used to stay live.

- On DynamoDB, a refresh token that rotates while its client is being revoked
  is revoked too. The new token stayed redeemable in the store; the OP refuses
  it as long as the client is not registered.

- On DynamoDB, a grant that is deleted and saved again under the same ID is no
  longer overwritten by an authorization that read the old one. If you deleted
  a grant and saved it again without its scopes while an authorization that
  used it was completing, the old consent could come back and a code was
  issued. That authorization is now refused. The OP never saves a deleted
  grant again itself, so this concerns only code of yours that does. Clearing
  the `Scope` of a grant without deleting it was not affected. Shared Signals
  streams follow the same rule. The tables do not change, and stored rows keep
  working.

- `Provider.RevokeSubject`, the DELETE of grant management and, with
  `Deps.Grants` and `Deps.GrantRevocations` set, `devicecodekit.Revoke` also
  end an authorization code that the OP issues under a grant they are
  revoking. Such a code could still be redeemed, also after the call. Its
  refresh token kept working, introspection called it active, and a second
  `RevokeSubject` did not find it, because the grant was already deleted.
  `RevokeSubject` now also writes an error line, `op: RevokeSubject did not
  revoke a grant completely`, with `grant_id` and `error`, for each grant it
  could not revoke completely. If the store fails after the grant was deleted,
  calling it again does not find that grant, and this line is where its ID
  stands. `Provider.ForgetSubject` was not affected once the user was gone
  from the user store. A sign-in that completes during the call can still
  create a new grant, through automatic first-party consent or a consent page
  the user approves at that moment; v1.5.0 does the same, and that grant and
  its tokens are not revoked. To shut a user out, make the user store stop
  returning them before the call. For a user who keeps the account, repeat the
  call.

- A CIBA poll that fails after it recorded its grant now revokes that grant.
  It only deleted the record. A `prompt=none` request answered in between
  could be issued a code that stayed redeemable after the grant was gone.

- **BREAKING:** an authorization code whose grant record no longer exists, and
  a refresh token that descends from such a code, are refused with
  `invalid_grant`, and introspection calls such a refresh token inactive. A
  store of your own that returns nil from `GrantRevocations()`, which `op.New`
  accepts with `store.RevocationStrategyJTIRegistry`, has nowhere to record
  that a grant was revoked: after `Provider.RevokeSubject` had returned
  without an error, a code issued before or during the call could still be
  redeemed. If you delete grant records yourself, for example to ask for
  consent again, the codes and refresh tokens issued under them stop working,
  also where the record was deleted before the upgrade. JWT and opaque access
  tokens are not affected by the missing record. To have a user asked for
  consent again, read the grant, clear its `Scope` and save it in one
  transaction instead: the next authorization asks for consent, and the tokens
  already issued keep working. Until the user consents again, a token exchange
  of an ID Token is refused with `invalid_scope`. Refresh tokens from the
  device authorization and CIBA grants are not held to this rule, because
  v1.3.0 and earlier stored no grant record for them. A `GrantStore` of your
  own has to find a grant as soon as it is saved: one that reads from a
  replica that lags behind can make a new code fail.

- Consent that ends while a user signs in is no longer restored. When a stored
  grant covered the request, the sign-in showed no consent page. If that grant
  was deleted, or its `Scope` cleared, just before the authorization code was
  stored, the OP recorded the grant again and issued a code. The client now
  gets `access_denied` and no code, and the next sign-in shows the consent
  page. A sign-in in which the user answered the consent page is not affected.

- The tokens issued from an authorization code or a refresh token that is used
  twice are revoked even when the client of the second request closes the
  connection, once the OP has authenticated it. The revocation ran on that
  request, so it could stop halfway and leave the tokens valid. When the first
  read of a refresh token used twice failed and the next one worked, only its
  refresh tokens were revoked; the access tokens of the grant stayed valid.
  The revocation after a user is deleted, and the removal of credentials from
  a token request that failed, finish in the same way.

- On a store of your own that ignores letter case in a client ID or a subject,
  the OP used the record of another client or user whose identifier differs
  only in case. The shipped stores do not ignore it there. The registration
  access token of one client could read and delete the other, and a token
  exchange with an ID Token could obtain a scope that only the other user or
  client had been granted. The Shared Signals stream of the other client could
  be read, and was deleted with the client. Such a record is now treated as
  not found. When the deletion of a client finds such a stream, it leaves the
  stream and raises `dcr.cascade.ssf_stream_delete_failed`; look then for a
  stream of the deleted client in the store.

- On MySQL, writing a user with a username that another subject holds is
  refused with `store.ErrAlreadyExists`. It overwrote the other subject's row,
  so a caller able to choose a username could replace that account's password.

- The SQL adapter requires `pgx` v5.14.0, where v1.5.0 required v5.11.0, so a
  build that uses this driver gets the upstream fixes. With
  `sslmode=verify-ca` and no root certificate, the driver accepted any
  publicly trusted certificate for any host name, so someone on the network
  path could pose as the database and capture the password
  (GHSA-w722-7wvf-5whx). In the simple-protocol mode, which is not the
  default, a string argument could run SQL when `$$` or `$tag$` stood inside
  an unquoted identifier before a dollar-quoted literal
  (GHSA-xj8m-whmx-jxhc). `CopyFrom` could insert rows of an attacker's choice
  from one value of about 4 GiB (GHSA-6h54-xp68-7vc5). The adapter does not
  import the driver and does not use `CopyFrom` or such identifiers; your own
  queries and connection string may be affected. The fixes of v5.12.0 and
  v5.13.0 come with it (GHSA-j38q-h3ph-jjpq, GHSA-95fj-3fxw-g62g,
  GHSA-w9rp-vfrh-q8vv).

### Changed

- **BREAKING:** the SQL adapter needs migration `000007_v1.6.0`. It adds `acr`
  and `amr` to the device codes, `amr` to the CIBA requests, a
  response-signing column to the clients, and `issued_subject` to the refresh
  tokens and opaque access tokens; on MySQL it also widens eight columns and
  moves every key a store is asked by to `utf8mb4_0900_bin`: client IDs,
  subjects, usernames, user codes, and the IDs of grants, sessions, chooser
  groups, interactions and Shared Signals streams and events. These now match
  byte for byte. Before, two subjects or client IDs that differed only in
  trailing spaces were one: revoking or deleting under `"alice"` reached the
  records of `"alice "`, and storing a user, a TOTP secret or a registration
  access token under one replaced the other's. v1.5.0 accepted such subjects.
  The user codes and the IDs a client or a browser sends back also matched in
  another letter case. `op.New` and `Store.ValidateSchema` name what is
  missing in the stores the configuration uses, on MySQL also a column that is
  too short or has the wrong collation. A login typed with a trailing space no
  longer finds the username without it. Once two keys that differ only in
  trailing spaces are stored, the change cannot be undone. PostgreSQL and
  SQLite compared bytes already. See
  [`MIGRATIONS.md`](op/storeadapter/sql/schema/MIGRATIONS.md).

- **BREAKING:** the SQL adapter refuses MariaDB and MySQL older than 8.0.20 in
  `Store.Migrate`, `Store.ValidateSchema` and `op.New`. They used to be
  accepted and failed on the first upsert. Move the database to MySQL 8.0.20
  or later.

- **BREAKING:** `Store.Migrate`, `Store.ValidateSchema` and `op.New` refuse a
  MySQL session whose `sql_mode` is not strict. Such a session cut a value
  longer than its column and reported success, so two client IDs or subjects
  could be stored as one. Add `STRICT_TRANS_TABLES` to the server's `sql_mode`
  or to the DSN. The check reads one pooled connection at that moment, so a
  mode the application changes later is not seen.

- **BREAKING:** `op.New` refuses settings it used to accept and that failed or
  did nothing later:
  - a `SecretHash` or `PreviousSecretHash` the OP can never verify, such as a
    plaintext, bcrypt or weak Argon2id value; `op.SyncStaticClients` refuses
    it too. Use `op.HashClientSecret`.
  - a token, PAR, device or CIBA lifetime or poll interval above zero and
    below one second. Use at least one second, or zero for the default.
  - `op.WithTrustedProxyHosts` without `op.WithTrustedProxies`, or with an
    entry that holds a scheme, path, wildcard or list. List plain host names.
  - a page policy with neither `default-src` nor `script-src`, which allowed
    every script on a page that holds a CSRF token. Add one of them.
  - an issuer with userinfo, an empty host, an invalid port, or a bare `?` or
    `#`.
  - an issuer whose path contains an escaped slash (`%2F`). Every endpoint
    answered 404 at its published URL.
  - an issuer that is not valid UTF-8, and in `rs.New` such an `Issuer` or
    `Audience`. JSON replaces the byte, so no token could match.
  - a resource identifier whose host or query is not valid UTF-8, in
    `op.WithProtectedResources` and `op.WithAccessTokenFormatPerAudience`. A
    request that names such a resource in percent-encoded form gets
    `invalid_target`, and one with the raw byte `invalid_request`.
  - a scope name that is not a scope-token of RFC 6749 section 3.3, which is
    printable ASCII without a space, a double quote or a backslash: in
    `op.WithScope`, in the scopes of `op.WithStaticClients` and in
    `ScopesSupported` of `op.WithProtectedResources`. `op.SyncStaticClients`
    refuses it too, and `Provider.IssueInitialAccessToken` in `AllowedScopes`.
    Such names worked before, except one with a space; rename the scope.
  - a protected resource whose path has an empty or dot segment,
    percent-encoded dots included, or two spellings of one path.
  - a static client whose ID is empty or begins or ends with white space,
    which MySQL cannot tell from the ID without it; `op.SyncStaticClients`
    refuses it too.
  - a static client whose ID is over 255 characters, holds a NUL byte or is
    not valid UTF-8; `op.SyncStaticClients` refuses it too.
  - an `application_type` of a static client other than `web`, `native` or
    empty.
  - an `op.WithMTLSProxy` or `rs.Config.MTLSProxy` entry with an IPv6 zone.
    `fe80::%eth0/10` was read as the single host `fe80::`, so the proxy it
    meant was not trusted; a bare address such as `fe80::1%eth0` was trusted
    on every interface. List the address without the zone.
  - an `op.WithMTLSProxy` or `rs.Config.MTLSProxy` with a `HeaderName` that is
    not a valid HTTP field name, such as `"X-Client-Cert "` or
    `"X-Client-Cert:"`. No forwarded certificate was ever read under such a
    name, so every request with a certificate-bound token failed. Use the
    exact header name.
  - an `rs.Config.MTLSProxy` with `TrustedProxies` and no `HeaderName`. The
    list was ignored. Set the header name, or leave `MTLSProxy` nil.
  - an `rs.Config.Audience` with a fragment or userinfo. No token this OP
    issues for a resource names such a value. A token from a custom grant or
    another issuer could carry the identical string and was accepted; give the
    resource server an identifier without either part.
  - an `op.WithMountPrefix`, a path in `op.WithEndpoints` or an
    `op.SPAUI.LoginMount` with a character that a URL path has to
    percent-encode, such as `"`, `<`, `[`, `|` or a non-ASCII letter.
    Discovery published the path as written, so the endpoint URLs were not
    valid URIs, although clients that tolerate or escape them worked. Choose
    another path.
  - an active signing key that returns an error when asked to sign, returns
    something that is not a signature, or signs for another key than its
    `Public()`, and any signing key whose public key has no coordinates or is
    not on its curve. `op.New` makes one `Sign` call on the active key and
    none on retiring ones. `rs.New` checks `rs.IntrospectionConfig.PrivateKey`
    the same way. Both failed at the first signature before.
  - an `op.WithACRPolicy` with an `op.ACRLevels` key over 255 characters, with
    a NUL byte or with invalid UTF-8, and an `op.WithACRValuesSupported` value
    over 255 characters, with white space, a control character or invalid
    UTF-8. `acr_values` separates its values by white space, so no client
    could request such a value there.
  - an `op.WithClaimsSupported` name or an `op.WithAuthorizationDetailTypes`
    type with a NUL byte or invalid UTF-8, an empty claim name, and an
    `op.WithCustomGrant` handler whose `Name` holds a control character or
    invalid UTF-8. No request could carry them.
  - an `op.ProtectedResource` with an entry in `BearerMethodsSupported` other
    than `header`, `body` or `query`, or an empty or `none` entry in
    `ResourceSigningAlgValuesSupported` (RFC 9728 section 2).
  - `op.WithRefreshTokenTTL`, `op.WithRefreshTokenOfflineTTL`,
    `op.WithRefreshGracePeriod` or `op.WithStrictOfflineAccess` while
    `op.WithGrants` leaves out `refresh_token`, `op.WithPARTTL` while neither
    `op.WithFeature` nor a profile turns PAR on, and
    `op.WithIDTokenScopeClaims` while `op.WithGrants` enables none of
    `authorization_code`, `refresh_token`, device code and CIBA. They had no
    effect. Remove the option or enable what it configures; a value inside
    `op.WithDefaults` does not count.
  - an `op.ExternalStep` whose `KindLabel`, or any type its authenticator's
    `Prompts()` returns, is over 64 characters, holds a NUL byte or is not
    valid UTF-8. On MySQL a longer one failed every sign-in. A type first
    returned at run time ends the attempt with a server error on every store,
    and the log names the step.
  - an entry in the `MTLSEndpointAliases` field of `op.DiscoveryMetadata` for
    an endpoint the discovery document leaves out.
  - an `op.ConfidentialClient` with `op.AuthNone`. Use `op.PublicClient`.
  - an `op.AssertionIssuer.JWKS` that holds a private or symmetric key or a
    key whose `use` and `key_ops` permit nothing, or that has no key the OP
    can verify an assertion with, such as only a P-384 key or an `alg` the
    active profile leaves out. An RSA key under 2048 bits, an `alg` that does
    not fit the key's type or `use`, and an unknown `use` are refused even
    beside a usable key.
  - options that need the `authorization_code` grant while `op.WithGrants`
    leaves it out: `op.WithClientIDMetadataDocuments`, `op.WithFeature` with
    `feature.PAR` or `feature.JARM`, `op.WithPARTTL`, `op.WithLogoutUI`,
    `op.WithLoginAttemptObserver`, `op.WithMFAEncryptionKeys` and
    `op.WithAuthorizationDetailTypes`. The error is
    `op.ErrAuthorizationCodeGrantRequired`, as for `op.WithLoginFlow` and
    `op.WithUI` before, and names the options. The keys stay valid when the
    login flow supplies the claims for the device code or CIBA grant, and the
    detail types while client_credentials or refresh_token is enabled. Add the
    grant or remove the options.
  - `op.WithBackchannelLogout` with a nil-pointer `Transport`,
    `op.WithGrantManagement` over a store without a `GrantStore`, and an
    `op.WithLogoutUI` template that drops the field names or fails to render.

- **BREAKING:** `op.New` holds the URLs it publishes for other pages to one
  rule. Each must have a port from 1 to 65535, no userinfo, only characters a
  URI can carry, and a host that a browser reads as written, so `127.1` and
  `日本.example` are refused. Percent-encode other characters and write an
  international host name in its `xn--` form. The error names the member.
  - `JWKSURI` in `op.WithProtectedResources` must be an absolute `https` URL
    without a fragment. It was not checked.
  - `ResourceDocumentation` there must be an absolute `http` or `https` URL.
    It was not checked either.
  - `VerificationURI` in `op.WithDeviceCodeGrant` must be an `http` or `https`
    URL without white space around it. Any scheme with a host was accepted;
    users of a private-use scheme need a web address. White space, such as a
    line break read from a file, was trimmed: trim the value yourself.
  - the URLs of `op.WithDiscoveryMetadata`, `MTLSEndpointAliases` included,
    keep their `https` rule (`http` for loopback) and gain the common one. A
    trailing bare `#` is refused too.

- **BREAKING:** `op.New` refuses a changed `op.WithPairwiseSubject` salt with
  `op.ErrSubjectModeMismatch`. Another salt used to be accepted and gave every
  user of a pairwise client a new `sub`. The OP records a one-way fingerprint
  of the salt in the store's `MetadataStore`; a store last used by v1.5.0 has
  none and takes the salt it is started with. Of two instances that start at
  the same moment with different salts or subject modes, the one whose record
  was replaced fails to start. Put the original salt back, or set up a new
  issuer with its own store. A store without a `MetadataStore` only gets a
  warning, and a changed secret inside an `op.WithSubjectGenerator` is not
  detected.

- **BREAKING:** `profile.FAPICIBA` requires PKCE when the OP also serves the
  authorization-code flow, and `profile.RequiresPKCE` returns true for it. A
  confidential client could omit `code_challenge` there. Relying parties send
  an S256 challenge.

- **BREAKING:** a sign-in for a subject the configured user store does not
  hold ends with 400 and creates no session. The browser used to get a code
  that the token endpoint refused, and kept a live session. Create the account
  before the login chain ends; `Redirector.Callback` may do so.

- **BREAKING:** the login chain checks what custom code returns. A factor's
  `AuthTime` more than 60 seconds ahead, or older than a sign-in the request
  demanded, ends the attempt, and so does a custom interaction that approves a
  scope the request did not carry. A `Primary` factor that was given no
  subject must name one. All were accepted before.

- **BREAKING:** `/authorize` refuses requests it used to serve. A pushed
  `request_uri` needs `client_id` beside it, as RFC 9126 section 4 requires.
  An outer parameter sent twice next to `request` or `request_uri` is refused,
  at `/par` too. A request object may hold an array only for `scope`,
  `prompt`, `acr_values` and `ui_locales`. A loopback `redirect_uri` may
  differ from the registered one in the port only, not in a bare `?` or `#`.

- **BREAKING:** a request parameter with a control character (U+0000-U+001F,
  U+007F) or invalid UTF-8 is refused with `invalid_request` at `/authorize`,
  `/par` and the token, device, CIBA, introspection, revocation and
  end-session endpoints, ahead of the parameter's own rule. Line breaks are
  allowed in `subject_token` and `actor_token`. The parameters the OP decodes
  or compares itself (`request`, `client_assertion`, `assertion`,
  `id_token_hint`, `client_secret`), `binding_message` and the `token` of
  introspection and revocation keep their own answers, and a parameter only a
  custom grant defines is still the handler's to check. A `login_hint_token`
  with such a character reached the `HintResolver`; one that ends in a line
  break, as when it is read from a file, is refused too, so a client must trim
  it. At `/authorize` and `/par` such a `state`, `nonce`, `login_hint`,
  `acr_values`, `ui_locales`, `claims` or `grant_id` was accepted, and
  PostgreSQL then failed on a NUL or invalid UTF-8. Such a `resource` got
  `invalid_target`, a `scope` `invalid_scope`, a `response_type` or
  `response_mode` its `unsupported_` code, a pushed or registered
  `request_uri` `invalid_request_uri`, a `subject_token` or `actor_token`
  `invalid_grant`, and `authorization_details`
  `invalid_authorization_details`; a client that branches on these codes must
  expect `invalid_request`. A value that is text but not acceptable keeps the
  code of its parameter. `/authorize` sends the refusal to the client, also
  for `claims` and `max_age`, and leaves out a malformed `state`; for a
  malformed `request_uri` or a repeated `resource` it shows an error page. In
  the JSON of `claims` and `authorization_details`, tabs and line breaks may
  stand between values; inside a string they are a JSON error with the
  parameter's own code. Any other raw control character, invalid UTF-8 and an
  escaped NUL (`\u0000`) get `invalid_request`, and in `claims` so does a
  claim name with an escaped control character. Elsewhere an escaped control
  character such as `\u0001` is still accepted.

- **BREAKING:** only a space separates the values of `scope` at the
  backchannel authentication endpoint, as RFC 6749 section 3.3 defines. A tab
  was accepted as well and is now refused with `invalid_request`.

- **BREAKING:** a grant holds at most 256 KiB of `authorization_details` as
  JSON. There was no limit. An authorization that passes the limit drops the
  oldest elements; a token for a dropped element loses it at the next refresh,
  and the audit event `consent.details_dropped` records the number. A Grant
  Management merge that passes it is refused with `invalid_request`. The names
  of claims approved one by one count towards the 256 KiB, so a merge that
  adds such a claim can be refused too. In both, `<`, `>` and `&` count as six
  bytes each, so a grant with many of them reaches the limit earlier; the 16
  KiB limit on the `authorization_details` of one request counts them as sent.
  Tokens issued after a merge carry the whole merged list, so a JWT access
  token grows with the grant and may stop fitting in a request header.

- **BREAKING:** a number in `authorization_details` that is neither a signed
  64-bit integer nor exactly the shortest decimal of a float64 is refused with
  `invalid_authorization_details`, because not every store returns it
  unchanged. Examples are `18446744073709551615` and `1e400`. A client sends
  such a value as a string.

- A user who signs in again and already holds a grant that covers the request
  is no longer shown the consent page. v1.5.0 asked again when the browser had
  no session. `prompt=consent`, a Grant Management action and adding an
  account from the chooser still show the page. For a client of
  `op.WithFirstPartyClients`, a grant recorded without the page counts too,
  also when the browser arrives from another site; v1.5.0 already accepted
  such a grant when the browser had a session.

- Numbers in `authorization_details` have one spelling on every store: `10.50`
  becomes `10.5`, `1e2` becomes `100` and `1e300` becomes `1e+300`, as MySQL
  already returned them. The consent page, the grant, the token response and
  introspection show that spelling; the validator of a detail type still sees
  what the client sent. A JWT access token issued earlier is introspected as
  it was signed. The 16 KiB limit on the `authorization_details` of a request
  counts each number at the longer of that spelling and its plain decimal
  form, so about 54 numbers of the size of `1e300` reach it; a request over
  the limit gets `invalid_request`.

- **BREAKING:** `authorization_details` is refused with `invalid_request` at
  the device and CIBA initiation endpoints and on the jwt-bearer, device-code
  and CIBA grants, when a type is registered. It was accepted and dropped, so
  the client got a token without the details it asked for. Send it on the
  authorization-code flow. The refused code, `auth_req_id` or assertion stays
  usable.

- **BREAKING:** under a FAPI profile, an `authorization_details` element whose
  `locations` names anything but the client's registered `Resources` is
  refused with `invalid_authorization_details` at `/par`, `/authorize` and
  `/token`. The type's validator used to be the only check, and still is
  without a profile. Register the resources on the client; a client with none
  may send only elements without `locations`.

- **BREAKING:** dynamic registration refuses more metadata. An update must
  carry the `client_id` of its client, as RFC 7592 section 2.2 requires; an
  update without it was applied, and one that names another client now gets
  `invalid_client_metadata` instead of `invalid_request`. No URI member may
  name a port outside 1 to 65535, or end in a bare `#`. A `#` with text after
  it is still accepted in `request_uris` only, where it carries the hash of
  the request object; a bare one in a redirect or post-logout URI was refused
  already. An `http` loopback redirect or post-logout URI of a native or
  public client may name port 0. `request_object_encryption_alg` must name an
  algorithm one of the OP's keys decrypts. `require_signed_request_object:
  true` is accepted only where the OP enforces it. The URI and encryption
  rules also apply to static clients at `op.New`.

- **BREAKING:** dynamic registration refuses, with `invalid_client_metadata`
  naming the member, what the OP cannot do for the client: a signed or
  encrypted authorization or introspection response, encrypted ID Token or
  UserInfo responses, or `request_uris`, when the discovery document does not
  advertise the feature. These were stored and never used. The
  `authorization_code` grant is refused at an OP that does not enable it; the
  other grants that dynamic registration does not offer were refused already.
  Some members are left out instead, and are absent from the response: the
  algorithms of request objects at an OP where no endpoint takes them,
  `refresh_token` beside another grant at an OP without that grant, and
  `token_endpoint_auth_signing_alg` of a client whose
  `token_endpoint_auth_method` is not `private_key_jwt`. A Client ID Metadata
  Document drops a grant type or response type the OP lacks, and is refused
  when none is left or for a member that registration refuses. An update that
  sends the stored values back is accepted. Without the `authorization_code`
  grant no new client can register; clients registered earlier can still be
  read, updated and deleted. Enable the feature, or have the client leave the
  member out.

- **BREAKING:** dynamic registration separates the values of `scope` on the
  space only, as RFC 6749 section 3.3 defines. A value with a tab or a line
  break is refused with `invalid_client_metadata`. It was answered with 201
  and stored as one scope that no request could name.

- **BREAKING:** an `application_type` other than `web` and `native` is refused
  with `invalid_client_metadata`. Any word was stored and then read as `web`.
  An update that sends the stored value back is accepted.

- **BREAKING:** registration, updates, Client ID Metadata Documents and static
  clients refuse metadata that one of the shipped stores cannot hold: a
  `client_name` over 255 characters; a single-valued URI member, a
  `tls_client_auth_*` member or `jwks` over 65,535 bytes; a NUL character or
  invalid UTF-8 in a text member; and more than 350 KiB of metadata in total,
  with `jwks` counted twice. On MySQL such a write failed with a server error
  or was cut, depending on `sql_mode`. The error is `invalid_client_metadata`
  and names the member; for a static client, whose seed has no `client_name`,
  `op.New` fails. An update that sends a stored value back is accepted.

- **BREAKING:** a JSON body, document or JWT with a string that is not Unicode
  is refused as malformed: a byte that is not UTF-8, or an escape that names
  half of a surrogate pair, such as `\ud800`. The character was replaced with
  U+FFFD before, so two different values, such as two subjects or two
  usernames, could become one. Registration and its updates answer a 400
  `invalid_client_metadata`; the `claims` and `authorization_details`
  parameters `invalid_request`; Shared Signals management, verification and
  poll requests a 400 `invalid_request`; and a JWT gets the error its place
  already has for an invalid one. A Client ID Metadata Document, a sector
  identifier document and a fetched key set count as malformed, and `op/rs`
  answers 503 for such a discovery document or introspection response.
  `interaction.JSONDriver` returns `ErrSubmissionMalformed`.

- **BREAKING:** registration, an update that changes `jwks`, and static
  clients refuse a `jwks` that holds a symmetric key or a malformed private
  key, even beside a usable public key. Such a key was ignored, and the
  document was stored with the secret in it. An RSA key that carries `p`, `q`,
  `dp`, `dq`, `qi` or `oth` without `d` counts as private too; it was read as
  a public key. Remove the key, and replace it if the document was shared.
  Fetched key sets ignore a symmetric key as before.

- **BREAKING:** registration, an update that changes `jwks`, and static
  clients refuse a set in which no key is usable because the only one is a
  P-384 or P-521 key. That holds for a key meant for signing (`use` of `sig`,
  or `alg` of `ES384` or `ES512`) with any `token_endpoint_auth_method` but
  `self_signed_tls_client_auth`, where the key only names a certificate, and
  for a key without `use` and `alg` when the client uses `private_key_jwt`.
  Such a client was registered, but the OP never accepted a signature made
  with the key. Publish a P-256, Ed25519 or RSA key as well. A P-384 key
  beside a usable one is accepted as before.

- **BREAKING:** a `client_id` URL that ends in white space or is not valid
  UTF-8 is no longer resolved as a Client ID Metadata Document. A reader
  cannot see the white space, and some stores compare the URL with and without
  it as equal.

- **BREAKING:** a client update that would change the subjects of its users is
  refused with `invalid_client_metadata`: a different `subject_type`, also
  when the update leaves it out, or another host for the pairwise sector. A
  live refresh chain used to switch to the new `sub`, which OpenID Connect
  Core section 12.2 forbids. Send the registered `subject_type` in every
  update, and register a new client to change it.

- **BREAKING:** the enrolment kits refuse a subject that begins or ends with
  white space, because no sign-in accepts one: `totpkit.NewEnrolment` with
  `ErrInvalidSubject`, and `recoverykit` and `passkeykit` with their
  `ErrSubjectRequired`. `recoverykit.Replace` returns `ErrSubjectRequired` for
  an empty subject too, where the error had no name. The text of the three
  errors changed, so match them with `errors.Is`.

- **BREAKING:** `devicecodekit.ApproveUserCode` and `DenyUserCode` return
  `ErrUnknownDeviceCode` for an empty or malformed code, as for a code nobody
  issued. They returned `ErrInvalidArgument`, which now only reports a mistake
  of the calling code. Match the new sentinel on the verification page.

- **BREAKING:** the `op/devicecodekit` helpers check expiry by `Deps.Clock`
  and answer an expired code, or one without an expiry, with
  `ErrUnknownDeviceCode`. They relied on the store before. A deployment that
  pins the store's clock passes the same one in `Deps.Clock`.

- `devicecodekit.Revoke` also works after the device code record is gone, so
  removing a device long after its approval ends its tokens, and a revocation
  that stopped partway can be retried at any time. Without a record it returns
  nil when an access token was revoked or the consent record was still held,
  and `ErrUnknownDeviceCode` when nothing was found. It returned
  `ErrUnknownDeviceCode` and revoked nothing once the record had expired, 10
  minutes after issuance by default. Set `Deps.Grants`: without it, refresh
  tokens and, under the default revocation strategy, JWT access tokens are
  revoked as well, but not reported as found.

- With `Deps.GrantRevocations` set, `devicecodekit.Revoke` writes a grant
  tombstone under every revocation strategy, not only under the default one,
  so that a code or refresh token still in use is refused. The
  `device_code.revoked` event then carries `grant_tombstone_written` under
  every strategy.

- **BREAKING:** `store.SessionStore` refuses a zero `ExpiresAt` on `Save` and
  `Touch`, in every bundled adapter. A session without an expiry used to be
  stored and never ended. A bring-your-own store returns an error for it.

- **BREAKING:** the OP treats any code, token, session or request that a store
  returns without its `ExpiresAt` as expired. A zero value used to mean no
  expiry in several places. A bring-your-own store returns the value it was
  given. Only `store.GrantTombstone`, `store.RevokedJTI` and the `jti`s of
  `store.ConsumedJTIStore` may have none. Of a `store.AccessTokenRecord` the
  OP reads `Revoked` only; the token carries its own expiry.

- **BREAKING:** `op/store/contract` has new cases, so a store that passed in
  v1.5.0 can fail. `contract.Run` covers the substores of `store.Store`. These
  have functions of their own: `RunSSF` for Shared Signals, `RunPasskeys`,
  `RunAuthnLockouts`, `RunEmailOTPs`, `RunTOTPs` and `RunRecoveryCodes`. The
  new cases cover:
  - every record with an expiry: it is gone at the exact instant of
    `ExpiresAt` and comes back with the value it was saved with. Four reads
    differ: `PushedAuthRequestStore.Consume` still redeems an expired record,
    `InitialAccessTokenStore.GetByHash` still returns one, `EmailOTPStore.Get`
    returns one until `RetainUntil`, and `OpaqueAccessTokenStore.Find` may
    return one. A session refuses a zero value; an interaction keeps one.
  - grants: a save replaces `Claims`, also with none, and a claims value may
    be a list. A `store.GrantTombstone` without `RevokedAt` is refused, one
    without an expiry outlasts every other, and repeating a revocation of a
    `jti` keeps its first expiry. `RevokeByGrant` of the refresh and access
    token stores revokes nothing for an empty grant ID, so tokens without a
    grant stay.
  - exact values: an identifier in another letter case or with a trailing
    space is another value. This holds for a client ID, a subject, a grant ID,
    a session ID, a chooser group, an interaction ID, a stream ID and a
    `user_code`, in lookups, lists, writes and deletes: listing or deleting by
    a subject leaves the records of the other spelling alone, and so do the
    cascades by client and by grant. A lookup of a record answers
    `store.ErrNotFound`, and `GrantRevocationStore.IsRevoked` answers `false`
    without an error. A MySQL column with a `_ci` or `utf8mb4_bin` collation
    fails these cases; `utf8mb4_0900_bin` passes them.
  - device codes and CIBA requests: a poll that races a redemption never
    undoes it.
  - tokens: `IssuedSubject` comes back as saved. An initial access token comes
    back with its `HashedValue`, admits every use it allows, and reports each
    count once.
  - clients: `UserInfoSignedResponseAlg` and the signed-response algorithms
    for authorization and introspection are each stored in a field of their
    own, and a `jwks` byte for byte.
  - lockouts, passkeys and one-time codes: `FirstFailureAt` and `LockedUntil`
    come back as saved; a counter that does not advance raises the clone
    warning, also when two uses race; a code that was replaced by one since
    expired is answered as not found.
  - interactions and consumed `jti`s: a save replaces every field, `CreatedAt`
    included, an interaction with a nil `RawState` is saved, which a `NOT
    NULL` column refuses, and `CompareAndSwap` accepts a new record that has
    already expired. A `jti` marked again with a past expiry is still a
    replay.
  - Shared Signals: `ClaimDue` returns the earliest due events across all
    streams, `ClaimDue` and `Pending` return each event with its `StreamID`,
    and `ListActive` returns each stream with its `ClientID`. Stream
    identifiers are compared byte for byte in every queue operation, letter
    case and trailing spaces included, and `Ack` compares the event
    identifiers the same way.
  - Shared Signals, deleting expired events: a `DeleteExpired` that its
    context cuts short has kept a part of 1100 expired events deleted, and
    never reports more than are gone.
  - access tokens, opaque access tokens and grant revocations: a `GC` that its
    context cuts short has kept a part of 1100 expired records deleted.
  - transactions: grant lookups see writes of the same transaction, deleting a
    missing grant returns `store.ErrNotFound` as it does outside a
    transaction, and every call after a commit is refused with
    `store.ErrTxRequired`, except `Rollback`, which does nothing and returns
    nil. That holds also for an empty key, so check the transaction before the
    arguments.
  - races, redeemed once: of several transactions that consume or save the
    same authorization code, or consume the same refresh token or pushed
    request, one commits. The first save of an email code past its retention,
    the first lockout failure and `RegisterClient` have one winner too. When
    several calls take over an expired `jti` marker, `user_code` or CIBA
    request ID, one succeeds and the others get `store.ErrAlreadyConsumed` or
    `store.ErrAlreadyExists`, not a deadlock error. `DeviceCodeStore.Save`
    must refuse a `user_code` that is taken; its documentation said it may,
    though the suite already required it.
  - races, revoked for good: a refresh token rotated while its chain, grant or
    client is revoked leaves no successor that can be redeemed, in a
    transaction or not. A late write never brings back a deleted client,
    grant, session, interaction, passkey or Shared Signals stream, nor an
    acknowledged event.
  - races, one-time codes: `RecoveryStore.Put` replaces the batch in one step;
    two at once both succeed and leave one whole batch, and a code of the old
    batch marks nothing in the new one. Codes of different slots used at once
    are all marked. A failure count from an outdated read undoes neither a
    used email code nor a used TOTP step.
  - the four optional store extensions listed under Added. A store without one
    skips its cases.

- **BREAKING:** a custom `GrantStore` must let at most one of two transactions
  create the first grant of a user and a client. Both look with
  `FindBySubjectClient` and find nothing; the second then waits and is given
  the grant of the first, or fails with `store.ErrConflict` from `Save` or
  `Commit`. A store that guards only changes to an existing grant ends up with
  two, and the consent in one of them is no longer used. Lock the pair, look
  again after the insert, or write a record of the pair on a condition. Of
  several grants with the same `UpdatedAt`, `FindBySubjectClient` returns the
  same one on every call. The contract suite checks both rules.

- A store may answer `store.ErrConflict` from `BeginTx`, from any call in a
  transaction and from `Commit` when the database gave the transaction up for
  another one, for example after a deadlock. The OP rolls back and runs the
  transaction again. Any other error is a server error for the request. The
  SQL adapter does this for every call; it used to do so only when saving a
  grant. So does the store of `examples/26-byo-store-from-scratch`. If you
  copied it, translate the lock errors of the database in `BeginTx`, in every
  statement of a transaction and in `Commit`, and open SQLite with
  `_txlock=immediate` (a DSN option of `modernc.org/sqlite`).

- With SQLite, a transaction of the SQL adapter takes the write lock when it
  begins and waits for it up to `busy_timeout`, so set that in the DSN. It
  used to fail at its first write when another connection had written in
  between. A transaction that writes nothing takes about 0.1 ms longer.

- With PostgreSQL, every transaction of the SQL adapter runs as READ
  COMMITTED, whatever `default_transaction_isolation` says.

- **BREAKING:** `UserStore.FindBySubject` must return a record whose `Subject`
  is the one asked for, byte for byte. A store that leaves `Subject` empty, or
  returns it in another letter case or without its spaces, worked before. Now
  a sign-in is refused as for an unknown user, an email code is not sent,
  `/userinfo` answers `invalid_token`, and the token endpoint answers
  `server_error` and keeps the grant. Set `Subject` to the value you stored,
  and return `store.ErrNotFound` for a spelling you did not issue.
  `FindByUsername` may still normalise usernames.

- **BREAKING:** `SSFEventStore.Pending` must return each event with its
  `StreamID`, byte for byte the stream asked for. The OP did not look at the
  field there, so a store that left it empty worked. Now such an event is not
  sent, and a poll answers 500 as long as SETs are queued. Fill the field from
  the stored row; the bundled adapters do.

- **BREAKING:** `SSFEventStore.DeleteExpired` must keep its progress when its
  context ends. The OP calls it once an hour and now ends the call after 30
  seconds. A call that was cut short after deleting some events is repeated
  every few seconds, with 5 seconds each, until none is left. A store whose
  delete the context can cut short deletes in steps of at most 1000 events
  that each take effect by themselves, and returns the number deleted so far
  together with the error. A store that deletes everything in one statement
  never gets through a backlog that takes longer than 30 seconds, because each
  run is undone. Add a row limit and a loop. A store that finishes a delete
  once it has begun needs no change.

- The SQL adapter deletes expired security event tokens 500 rows at a time,
  each batch committed by itself. It used one statement for all of them. No
  migration is needed. On PostgreSQL a sweep passes over rows that another
  instance is deleting, and on MySQL a batch that loses a deadlock is run
  again, up to four attempts in all.

- **BREAKING:** the SQL adapter no longer deletes expired device codes and
  CIBA requests when it saves a new one. The first save after a start and
  every 64th one deleted all expired rows in one statement, and failed when a
  large backlog made that run out of time. A save now removes only an expired
  row that holds the same key. `Store.GC` deletes the rest and counts them in
  the new fields `GCStats.DeviceCodes` and `GCStats.CIBARequests`, which
  `Total` includes. If you use the device-code or the CIBA grant, schedule
  `Store.GC` or run `Store.RunGC`: without it, `oidc_device_codes` and
  `oidc_ciba_requests` only grow.

- **BREAKING:** `GC` of `AccessTokenRegistry`, `OpaqueAccessTokenStore` and
  `GrantRevocationStore` must keep its progress when its context ends, as
  `SSFEventStore.DeleteExpired` must. A store whose delete the context can cut
  short deletes in steps of at most 1000 records that each take effect by
  themselves, and returns the number deleted so far together with the error. A
  delete that is undone as a whole never gets through a backlog that takes
  longer than its limit. The OP does not call these methods. The contract
  suite checks the steps; it does not check the count returned with the error.

- `Store.GC` of the SQL adapter deletes at most 500 rows per statement and
  commits each batch. A run whose context ended used to be undone, so a
  backlog that took longer than the limit never shrank. Now it keeps what it
  deleted, returns the counts together with the error, and the next run goes
  on from there. A complete run over a large backlog takes longer: one million
  expired access tokens took 4 to 5 minutes on MySQL, where one statement took
  about 1.5, and 21 seconds on PostgreSQL, where it took 1.2. A run of 30
  seconds deleted between 33,500 and 67,500 of them on MySQL. The refresh
  tokens are swept last. A process that runs `Store.GC` once and exits needs a
  limit that also covers reading the expired refresh tokens it has to keep,
  which took up to 20 seconds for 500,000 on MySQL.

- `op/store/contract` no longer requires that usernames match byte for byte.
  `store.UserPasswordStore` leaves letter case and spaces to your directory,
  but the suite failed a store that ignored letter case. Another spelling may
  now be unknown or find the user, always the same one. The shipped SQL and
  in-memory stores still compare bytes.

- **BREAKING:** an `AccessToken` or `IDToken` that a custom grant handler
  returns with a character outside printable ASCII (0x20 to 0x7E) gets
  `server_error`. JSON replaced a byte that is not UTF-8, so the client
  received another credential than the handler issued, with status 200. Encode
  binary tokens, for example in base64url.

- **BREAKING:** a custom-grant handler, token-exchange policy or ID-JAG policy
  that returns a lifetime between zero and one second gets `server_error`. The
  token was issued with `expires_in: 0`. Return at least one second, or zero
  for the default.

- **BREAKING:** the JWKS entry of an EC encryption key without a declared
  `Algorithm` has no `alg` member. It said `ECDH-ES`, although the key
  decrypts three `ECDH-ES` variants and discovery lists all of them. A relying
  party that picks the algorithm from the JWKS reads
  `request_object_encryption_alg_values_supported` instead, or the operator
  sets `EncryptionKey.Algorithm`. RSA keys are unchanged.

- **BREAKING:** an audience returned by a custom grant is issued in canonical
  form with repeats dropped, as in the built-in grants. It was issued as the
  handler spelled it. A resource server that compares the old spelling adjusts
  its expected value; names that are not URIs are unchanged.

- **BREAKING:** a custom grant handler that returns an empty `Scope` entry, or
  one with a space, is answered with a 500 `server_error`. An entry with a
  space went out as two scopes. `Client.Scopes` in the handler's request
  leaves such entries out.

- **BREAKING:** an ID-JAG policy decision is answered with a 500
  `server_error` when a scope entry is empty or holds a space, or when its
  client ID, email or a scope entry is not valid UTF-8 or holds a NUL byte. An
  entry `chat.read chat.write` reached the assertion as two scopes, and an
  invalid byte as a replacement character. Return one scope per entry.

- **BREAKING:** protected-resource metadata publishes `resource` in the
  canonical form that tokens carry in `aud`, instead of as configured. A
  configured trailing slash or upper-case host, for example, is no longer
  published. A client that compares the member with the old spelling adjusts.

- A record is expired from the exact instant of its expiry, for authorization
  codes, refresh tokens, email codes, initial access tokens, CSRF tokens and
  request objects and in every bundled adapter. Some were still accepted at
  that instant.

- Tokens from the device-code and CIBA grants carry the `acr` and `amr`
  recorded at the approval. The device grant issued neither, and CIBA dropped
  `amr`.

- `offline_access` is dropped from the granted scope of client_credentials and
  jwt-bearer, which issue no refresh token. A token issued with no scope omits
  the `scope` member instead of returning an empty string.

- The token endpoint treats a parameter sent without a value as omitted, and
  one resource sent in two spellings as one. Some grants refused both.

- An `acr` requested in the `claims` parameter overrides the client's
  `default_acr_values`, which used to apply as well.

- `login_hint` fills the username on the password prompt. It selects no
  account.

- Signing in through the add-account link as an account the chooser already
  holds replaces that entry instead of listing it twice.

- Control characters and line separators are removed from every
  `error_description`, in JSON bodies, authorization errors and the HTML error
  page. A character that breaks a line becomes a space; other text, non-ASCII
  included, is unchanged.

- The error for an unsupported `acr` names the value, cut at 64 bytes and with
  `?` for each character that RFC 6749 section 5.2 bars. The value was left
  out before when it held such a character. Registration errors, and the error
  of `op.New` for a static client, name client-supplied values the same way.
  Several descriptions changed wording: `§` became `section`, and double
  quotes were dropped. Error codes and statuses are unchanged, so match on
  those.

- Error pages are sent with `Cache-Control: no-store`.

- `/userinfo` honours quality values in `Accept`: `application/jwt;q=0` no
  longer selects the JWT. A token whose client is gone is refused for the JSON
  response too.

- **BREAKING:** the endpoints that take an access token, `/userinfo` and the
  Shared Signals endpoints for streams, status, verification and polling, tell
  faults apart. A store failure answers 500 instead of `invalid_token`, so a
  client that matches on the code adjusts and can send the token again. That
  includes the client lookup that `/userinfo` and the Shared Signals endpoints
  make for a certificate-bound token under `op.WithMTLSRootCAs`, when the
  certificate does not chain to those roots. It also includes the `sub` of an
  opaque token whose record holds none, such as one issued before the upgrade,
  when it cannot be derived from the client; an `op.WithSubjectGenerator` that
  returns an unusable `sub` therefore gives 500 for such a token until it
  expires. On these endpoints, two `Authorization` headers answer 400, a token
  that is not DPoP-bound is refused under the DPoP scheme, and the challenge
  names the scheme that was used. A refused client that used HTTP Basic always
  gets a `WWW-Authenticate: Basic` challenge.

- **BREAKING:** a request object whose `jti` could not be recorded because the
  store failed is answered with a 500 `server_error`. It was a 400:
  `invalid_request_object`, or `invalid_request` at `/bc-authorize`. The
  object is not used up and can be sent again. `/bc-authorize` no longer
  records such a failure as `ciba.authorization.rejected`. A client that
  matches on the old codes adjusts.

- **BREAKING:** `/bc-authorize` answers a request with an `id_token_hint` with
  a 500 `server_error` when the subject generator fails. It was a 400
  `invalid_request` that blamed the registration of the client, and the event
  `ciba.authorization.rejected` with the reason
  `id_token_hint_projected_subject`; the event is now `endpoint.server_error`.
  A client whose subject identifiers are projected is still refused with the
  400. A client that matches on the code adjusts.

- **BREAKING:** a store failure while a pushed `request_uri` is redeemed for a
  signed-in browser is a `server_error` redirect; it was `access_denied`, as
  if the `request_uri` were used up. When the store no longer knows the
  `request_uri` after a login page, the client gets `access_denied`; the
  browser got a 500 that no reload could clear. When the store fails while a
  login completes with a `request_uri` that was already used, the browser gets
  a 500 `server_error` and can retry; the client got `access_denied` and the
  interaction was lost. A client that matches on the codes adjusts.

- **BREAKING:** a token exchange whose `subject_token` or `actor_token` cannot
  be checked because a store or the subject generator failed is answered with
  a 500 `server_error`. It was a 400 `invalid_grant`, which tells the client
  that its token is unusable. A client that matches on the code adjusts, and
  can send the same token again.

- **BREAKING:** `ExtraClaims` of a custom grant response, a bound access token
  or a token-exchange decision whose JSON holds a NUL character, or is not
  Unicode text, get `server_error`. The token used to be signed with them.
  Only a `json.RawMessage` or a type that writes its own JSON can produce the
  latter; an invalid byte in a Go string still becomes U+FFFD. Encode binary
  data, for example in base64url, before returning it.

- **BREAKING:** a logout request that names its client by `client_id` is
  answered with a 503 when the client store fails. It was a 400
  `invalid_request`, as if the client did not exist.

- **BREAKING:** audit events no longer carry the text of an internal error,
  which can hold a host, a query or a credential. The member `error` is gone
  from `session.destroy_failed`, `logout.token_revoke_failed`,
  `logout.back_channel.failed`, `logout.back_channel.resolve_failed`,
  `device_code.poll_observation.failed`, `ciba.poll_observation.failed`,
  `interaction.render_failed`, `ssf.enqueue_failed`, `ssf.push_retried`,
  `ssf.push_rejected`, `ssf.push_abandoned` and the `dcr.cascade.*_failed`
  events, and `panic_value` from `custom_grant.failed`, which keeps the stack.
  `token.revoke_failed` and `refresh.grant_revoke_failed` lose the text in
  `err`, and `reason` of `refresh.chain_revoke_failed` is one of four fixed
  words. Where a step failed, `failure_stage` names it, and `retryable` says
  whether trying again can help; `ssf.enqueue_failed` has neither and the push
  events only the first. Match alerts on those. `err` of a Shared Signals push
  event is still the code the receiver sent. The error text goes to the logger
  of `op.WithLogger` instead, with those of `event`, `client_id`, `endpoint`,
  `failure_stage` and `reason` that apply, and with passwords and tokens
  masked. An error gets one line there, also when it raises two events; the
  line names the more specific one. The error of a custom grant handler or a
  token exchange policy is logged the same way, unless the answer to the
  client already says all of it. Set `op.WithLogger`: without it the text is
  recorded nowhere, and `op.New` now warns about that also when
  `op.WithAuditLogger` is set. If audit records go to the same logger, such a
  failure also gives its audit records. The handler behind either logger
  receives an error attribute as its text, no longer as an `error` value. For
  token exchange, `token_exchange.policy_error` has the fixed word
  `policy_failed` in `cause` when the policy returned an error, and an
  `*op.Error` with `server_error`, `temporarily_unavailable` or
  `configuration_error` raises it instead of `token_exchange.policy_denied`.
  `token_exchange.policy_denied` carries `error_code`, and its `reason` is the
  `error_description` the client gets, without the cause behind it.

- `Provider.Shutdown` also waits for the clean-ups a request owes after its
  client has left, such as the revocation of a replayed code's tokens.
  `Reloadable.Reload` waits for those of the outgoing Provider. Both waited
  only for back-channel logout deliveries and the Shared Signals push worker.
  They also wait for the audit records of that work, and for those that
  `RevokeSubject`, `ForgetSubject` and `EmitSecurityEvent` write about queued
  security event tokens. They do not wait for these three calls themselves, so
  let them return before you close the store. `http.Server.Shutdown` does not
  cover this work: once an HTTP/2 client has left, or `http.TimeoutHandler`
  has fired, it returns while the handler still runs, and the store could be
  closed before the revocation was written. `Shutdown` can now return the
  error of `ctx` where it returned nil, also on a Provider without
  back-channel logout. Call `http.Server.Shutdown` first and
  `Provider.Shutdown` second, and close the store only after both returned
  nil. Give each call a context of its own: the server can wait about 5
  seconds for a connection that a client opened and never used, and a short
  shared context is then spent. Allow `Provider.Shutdown` at least 90 seconds,
  and more with a longer `BackchannelLogout.FanOutBudget`. That time does not
  include your `op.WithAuditLogger` handler: each record adds the time the
  handler takes, and a handler that ignores its context has no limit.

- After its client has left, a token request goes on just long enough to find
  out whether the code or refresh token was used before. It ended at once in
  v1.5.0. A request that finds nothing holds its database connection for at
  most 5 more seconds. One that finds a replay goes on to revoke the tokens;
  with a revocation that never answered, it ended after 34.1 seconds. With a
  pool of 4 connections and 12 clients that hung up, another query waited up
  to 5.0 seconds (all measured on SQLite with added delays). The limit is per
  request: a client that keeps sending and hanging up can keep the pool of a
  slow database full, so limit the request rate in front of the token
  endpoint.

- The context given to the handler of `op.WithAuditLogger` can end as soon as
  the handler returns. For some events it could be used longer. A handler that
  writes a record later, on another goroutine, needs a context of its own for
  that write.

- The level of a log line or audit event now follows its cause: a store that
  cannot answer, or a fault inside the OP, is an error. A filter that matches
  the old level alone no longer finds them: match the event name, or warn and
  above. The first was info, the others were warn:
  - the audit event `custom_grant.failed`, when the error your handler returns
    is answered with a server error. For a refusal it stays info.
  - the audit events `token.revoke_failed` from the token endpoint,
    `refresh.chain_revoke_failed` and `refresh.grant_revoke_failed`, when a
    store failed. A grant that cannot be found, without a store fault, still
    gives warn.
  - the audit events `token_exchange.subject_token_registry_error`,
    `interaction.render_failed`, `device_code.poll_observation.failed` and
    `ciba.poll_observation.failed`.
  - the log lines `authn: factor could not evaluate the submitted credential`,
    unless the factor itself ended the attempt, and `password factor: rehash
    to argon2id failed; will retry on next login`.
  - the lines of both DPoP nonce sources, about a failed rotation in memory
    and an unavailable state in Redis.

- When a user has been deleted, `token.revoked` is raised only if everything
  was revoked. It was raised even when a store failed: beside
  `token.revoke_failed` for the tokens of a grant, and alone for an approved
  device code or CIBA request, which stayed redeemable if the user came back.
  Now `token.revoke_failed` is raised alone. For such an approval its
  `surface` is `subject_deprovisioned_approval`, its `failure_stage` is
  `device_code_redeem` or `ciba_request_redeem`, and it carries `grant_type`.
  If you count refused redemptions of deleted users by `token.revoked`, count
  these as well.

- `token_exchange.subject_token_registry_error` is raised when a store or the
  subject generator fails while the `subject_token` or `actor_token` is
  checked. The log line with the cause carries the name of this event, or
  `token_exchange.policy_error` when a policy returns a decision that cannot
  be used.

- **BREAKING:** the text of these log lines and audit messages changed, so a
  filter that matches the old text no longer finds them:
  - `password: ` at the beginning is `password factor: `, `totp: open secret:
    ` is `totp: open sealed key: `, and `authn: read client secret: ` is
    `authn: read random bytes for a client secret failed: `. The masking left
    the old forms unreadable. The rest of the line about a store that cannot
    take a new hash now ends in `stored hashes are kept`.
  - `audit emitter: downstream logger panicked` and `metrics bridge: collector
    update panicked`, both warn, are now one error line, `recovered a panic`.
    Match `unit`, which is `audit record` or `metrics update`. `panic_type`,
    `function` and `source` replace the value under `panic`.
  - `redirect_uri.mismatch` from `/authorize` reads `redirect URI is not
    registered for this client`, where it said `redirect_uri`. In
    `token_exchange.subject_token_registry_error`, `registry observation
    failed` is `could not be judged`. In `ciba.authorization.rejected`,
    `resolver returned empty subject` is `resolver returned an unusable
    subject`. Match the event name.
  - `reload: the outgoing provider did not finish its back-channel logout
    deliveries` ends in `its logout deliveries and clean-ups`. Two startup
    warnings are worded anew: the one about a missing `op.WithLogger`, and the
    one that begins `subject-mode immutability gate skipped`, whose beginning
    is unchanged.

- **BREAKING:** the log lines `authorize endpoint server error` and these 11
  are replaced by one line, `a request failed for a reason inside the OP`,
  with `event` `endpoint.server_error`: `dcr.client.register_failed`,
  `dcr.client.update_failed`, `dcr.client.delete_failed`,
  `dcr.client.lookup_failed`, `dcr.client_id.generate_failed`,
  `dcr.client_secret.generate_failed`, `dcr.rat.generate_failed`,
  `dcr.iat.lookup_failed`, `dcr.iat.increment_failed`, `dcr.rat.lookup_failed`
  and `dcr.rat.put_failed`. The message is the same for all of them, so match
  `event` together with `endpoint` (`registration`, `authorize`, `interaction`
  or `interaction_callback`) and `failure_stage`. `client_save` stands for a
  failed registration or update, `client_delete` and `client_lookup` for the
  lines of that name, `random_generate` for the three generate lines,
  `initial_token_lookup` and `initial_token_redeem` for the `iat` lines, and
  `registration_token_lookup` and `registration_token_save` for the last two.
  The `dcr.cascade.*_failed` lines keep their name, in `event` instead of the
  message, and `dcr.client.subject_snapshot_failed` is now
  `dcr.cascade.subject_snapshot_failed`. The error is under `error`, where the
  `dcr` lines had `err`.

- **BREAKING:** the other log lines of dynamic registration are renamed too. A
  refused token writes one line, with the name of its audit event in `event`
  instead of the message and with the level of that event: `dcr.iat.invalid`
  is info and `dcr.iat.consumed` is info when a concurrent registration took
  the last use, both were warn; `dcr.rat.invalid` stays warn.
  `dcr.iat.expired` is new there. The tag of an initial access token is in the
  text of `error`, no longer under `tag`. The lines
  `dcr.client.rollback_failed`, `dcr.client.update_rollback_failed`,
  `dcr.client.iat_rollback_failed`, `dcr.rat.iat_rollback_failed`,
  `dcr.rat.delete_failed_orphan`, `dcr.client.backchannel_delete_failed`,
  `dcr.client.snapshot_cascade_failed` and `dcr.client.cascade_failed` are
  error lines with a sentence as the message and `client_id`, `endpoint`
  (`registration`), `failure_stage` and `error`; they have no `event`.
  `dcr.sector_identifier.fetch_failed` is a warn line of that shape, with the
  URI in the text of `error`. `dcr.client.subject_snapshot_bounded` has a
  sentence as well, keeps `client_id` and `limit`, and gains `endpoint`. The
  warning `outbound fetch refused by the private-network deny-list` has its
  error under `error`, no longer `err`. A client that hangs up is not logged
  as a failure. Change filters that match the old names or keys.

- Registration, read and update responses return
  `userinfo_signed_response_alg`, `require_signed_request_object` and, when
  the OP signs authorization responses, `authorization_signed_response_alg`.
  They were left out.

- A client may register `userinfo_signed_response_alg` with the OP's signing
  algorithm. Without UserInfo encryption the member was refused with 400. The
  client's `/userinfo` responses are then always a signed `application/jwt`,
  whatever its `Accept` header says, and are encrypted as well when encryption
  is registered. A client that omits the member or sends `none` keeps the
  negotiation by `Accept`. `none` beside UserInfo encryption and any other
  algorithm are still refused.

- `/userinfo` and introspection name the `sub` a token was issued with. They
  derived it from the current client record, so after a change to the client
  it could differ from the ID token's `sub`, which OpenID Connect Core section
  5.3.2 forbids. A custom store keeps `store.OpaqueAccessToken.IssuedSubject`;
  one that drops it keeps the old behaviour. So does an opaque access token
  issued before the upgrade, until it expires.

- **BREAKING:** every refresh token rotated from the same sign-in keeps the
  `sub` the first one was issued with. A refresh that would change it, after
  the client's metadata changed, answers `invalid_grant` and emits
  `refresh.subject_changed`. The presented refresh token stays unspent, except
  on a store without transactions whose first read, for example from a lagging
  replica, did not find the token. It used to return an ID token with another
  `sub`. A custom store keeps `store.RefreshToken.IssuedSubject`; one that
  drops it keeps the old behaviour. Refresh tokens issued before the upgrade
  keep the old behaviour until they expire or until their next rotation.

- Of two client updates sent with one registration access token, one succeeds
  and the other gets 401, when the store implements `store.ClientRegistryCAS`.
  Both used to report success.

- Discovery under FAPI 2.0 Message Signing lists only the JWT response modes
  and publishes `require_signed_request_object`. Without an authorization
  endpoint it no longer claims `request_uri` support.

- Discovery lists what the enabled grants can use. Without
  `authorization_code` the document leaves out `response_modes_supported`,
  `code_challenge_methods_supported`, `prompt_values_supported`,
  `claims_parameter_supported`,
  `authorization_response_iss_parameter_supported`,
  `require_request_uri_registration` and `registration_endpoint`, which stays
  mounted for clients registered earlier. It also leaves out
  `ui_locales_supported`, unless `op.WithDiscoveryMetadata` sets it, and says
  `false` in `request_uri_parameter_supported`. The request object members
  remain with CIBA. An OP with only `client_credentials` and jwt-bearer leaves
  out `userinfo_endpoint` and the UserInfo and ID Token encryption members.

- `op.New` logs a startup warning when `op.WithTrustedProxies` contains
  `0.0.0.0/0` or `::/0`. Forwarded headers are then honoured from every peer
  of that address family, and audit records and login rules see the connecting
  peer instead of the client. List the addresses of the proxies instead. Space
  around an entry is ignored in this list and in `op.WithMTLSProxy`.

- The OP reads a signer's `Public()` once in `op.New` and verifies every
  signature under it before the token leaves. A key replaced behind the signer
  later answers `server_error`; rotate with a new `Keyset` entry. A PS256
  signature must use a 32-byte salt. The check costs about 35 microseconds for
  each ES256 signature and 20 for RS256. `Sign` must not panic: during a
  request the OP does not recover it. In back-channel logout and Shared
  Signals delivery the panic is logged and that delivery fails. When signing
  fails at the token endpoint the authorization code is spent, while a refresh
  token can be sent again.

- CORS preflights offer the methods each route serves instead of GET and POST
  only, so a browser client can update a registration, revoke a grant or
  change a Shared Signals stream.

- The logout confirmation form has another hidden field, `session_binding`. A
  template that ranges over `Fields` needs no change.

- `Reloadable.Reload` returns an error for a keyset with a nil signer and
  keeps the running configuration; it panicked. Changing a keyset slice in
  place no longer hides a removed key.

- The composite and DynamoDB adapters refuse a nil pointer passed as a store
  or client at construction. It failed at the first request.

- The in-memory, SQL and DynamoDB adapters refuse a `store.GrantTombstone`
  without `RevokedAt`, and the SQL and DynamoDB adapters refuse every call on
  a transaction that was committed or rolled back.

- The SQL and DynamoDB adapters keep a pushed authorization request for one
  day past its expiry, so a login already in progress can finish.

- **BREAKING:** `sslmode=verify-ca` in `pgx` checks the host name too when no
  root certificate is set, because the SQL adapter now requires v5.14.0 of the
  driver. A connection whose host does not match the server certificate fails.
  Set the root certificate of the server (`sslrootcert`, `PGSSLROOTCERT`,
  `~/.postgresql/root.crt` or `TLSConfig.RootCAs`) to keep the check as it
  was. The driver no longer supports PostgreSQL 14; the adapter still does and
  is tested on it. If your own code calls the driver, read its changelog from
  v5.12.0 on: `LoadTypes`, for example, resolves type names differently.

- Every module moves to the `go1.27.5` toolchain line and current releases of
  its cryptography, passkey and storage-driver dependencies.

### Added

- `op.New` logs a startup warning when the issuer is plain `http` on a
  loopback IP address (`http://127.0.0.1`, `http://[::1]`), as it already did
  for `localhost`.

- `op.New` logs a warning when the issuer path has characters a URL must
  percent-encode, and names the valid spelling. The issuer is still accepted
  and published unchanged, because the valid spelling is a different issuer to
  every client and token. With such an issuer the published endpoint URLs are
  not valid URIs, and a strict client may refuse them.

- `interaction.DisplayText` returns client- or request-supplied text as the
  built-in pages show it, with explicit Unicode direction controls replaced by
  U+FFFD. Custom drivers and pages can use it; HTML escaping stays with the
  caller.

- `op.StepRedirect` and the `op.Redirector` family (`RedirectInput`,
  `RedirectTarget`, `CallbackInput`, in `op/authn` and re-exported from `op`):
  a login step that sends the browser to an external URL, such as an upstream
  OpenID Provider, and completes when the browser returns to the OP callback.
  The embedder writes the upstream protocol in `Redirector`; the OP binds the
  return to the same browser, interaction and step, accepts each state once,
  and enforces `state` and an S256 PKCE challenge on the outbound URL. A
  failed callback answers a uniform 400 and is audited as
  `interaction.callback_rejected`. The callback query carries the upstream
  `code`, so it appears in embedder access logs. A fresh upstream login is
  demanded only for `prompt=login`, an unmet `acr` or an unmet `max_age`. The
  subject the step returns must exist in the user store when the login chain
  ends; `Callback` may create the account.

- `op.Endpoints.Callback` (default `/callback`): the path prefix of the
  callback, mounted as `<prefix>/<kind>` only when a `StepRedirect` is
  configured.

- `op.ErrFactorDenied`: wraps `op.ErrFactorAbort` and ends the authorization
  with `error=access_denied` at the relying party. Any factor may return it.

- `audit.InteractionCallbackRejected` (`interaction.callback_rejected`),
  emitted when a callback is refused before it reaches the `Redirector`, with
  a closed `reason` set and no query values.

- A `StepRedirect` can also bridge an embedder's own login system. What keeps
  `acr` and `auth_time` honest there: `AllowedHosts` limits where the browser
  can be sent, the OP rejects an `AuthTime` that is zero, in the future, or
  older than a required re-authentication, and PKCE is enforced by the OP
  rather than left to the `Redirector`.

- `devicecodekit.PendingRequest` returns the record a verification page shows,
  found by the code as the user typed it.
  `devicecodekit.ApproveUserCodeWithAuthContext` with
  `devicecodekit.AuthContext` records `acr`, `amr` and the authentication time
  with an approval, and returns `devicecodekit.ErrAuthContextUnsupported` when
  the store cannot keep `acr` or `amr`. `examples/31-device-code-cli` serves a
  complete verification page.

- `store.DeviceCode.ACR`, `store.DeviceCode.AMR` and `store.CIBARequest.AMR`
  hold how the approving user authenticated.

- Four optional store extensions, detected at run time. A store without one
  keeps working as before:
  - `store.ClientRegistryCAS` applies a client update and its token rotation
    in one step. Without it, concurrent updates all succeed and the last token
    written is the valid one.
  - `store.SSFStreamStoreCAS` applies a stream change only to the version that
    was read. Without it, the later of two concurrent changes wins.
  - `store.DeviceCodeStoreAuthContext` and `store.CIBARequestStoreAuthContext`
    record `acr` and `amr` with an approval. Without the second, tokens from a
    CIBA approval carry no `amr`.

  The in-memory, SQL and DynamoDB adapters implement all four and Redis
  implements `store.SSFStreamStoreCAS`. The startup log names each one the
  configuration misses.

- `op.ClientMetadata.UserInfoSignedResponseAlg` shows the registered value to
  the registration hook, and `store.Client.UserInfoSignedResponseAlg` stores
  it.

- `SectorIdentifierURI` on `op.PublicClient`, `op.ConfidentialClient`,
  `op.PrivateKeyJWTClient`, `op.TLSClientAuthClient` and
  `op.SelfSignedTLSClientAuthClient` names the pairwise sector of a static
  client. `op.New` checks the form of the value and does not fetch the
  document. A static pairwise client with redirect URIs on several hosts, or
  with none, could not receive a token before.

- `store.RefreshToken.IssuedSubject` and
  `store.OpaqueAccessToken.IssuedSubject` hold the `sub` a token was issued
  with. The in-memory, SQL and DynamoDB adapters store both.

- `store.SubjectSaltKey` names the `MetadataStore` entry that holds the salt's
  fingerprint.

- Audit events `audit.RefreshSubjectChanged` (`refresh.subject_changed`) and
  `audit.TokenPairwiseSectorUnproven` (`token.pairwise_sector_unproven`). The
  second names, at warn level and once per client and process, a stored
  pairwise client that registration would refuse today, with its `client_id`
  and sector host and without a subject.

- Audit event `audit.EndpointServerError` (`endpoint.server_error`, error
  level), raised once per request whenever a fault inside the OP changed the
  outcome the caller asked for, also beside another event that names it. That
  includes answers that do not look like a fault: an introspection that says
  inactive, a revocation answered 200, or a replayed refresh token refused
  with `invalid_grant` while its revocation was not saved. Work beside the
  outcome, such as a cleanup, keeps only its own event. The event carries the
  endpoint, a `failure_stage` from the list in the documentation of
  `audit.EndpointServerError`, `retryable`, and the `client_id` when known.
  The error text of a store or signer is not included, because it can hold
  addresses or credentials; it goes to the logger of `op.WithLogger`. A
  request that ended only because its client gave up raises nothing. That can
  hide a store that hangs longer than clients wait, so give the store's driver
  a deadline of its own. Responses are unchanged.

- The audit event `custom_grant.failed` has the reasons
  `subject_lookup_failed` and `grant_check_failed` for a store failure. It was
  recorded as a deleted user or a revoked grant.

- The audit event `redirect_uri.mismatch` is also raised at `/par` and
  `/end_session`; it was raised at `/authorize` and `/token` only.
  `/authorize` also raises it for an `http` redirect URI that the profile
  refuses. Except at `/token` it carries `registered`: `false` for a URI the
  client never listed, `true` for one the stored client lists but the OP does
  not redirect to, which stays that way until the client record is corrected.

- Audit event `audit.ConsentDetailsDropped` (`consent.details_dropped`, warn
  level) with `grant_id` and the number of elements dropped.

- Audit event `audit.ConsentClaimsDropped` (`consent.claims_dropped`, warn
  level) with `grant_id` and `dropped`, the number of claim names an
  authorization pushed out of a grant whose approved names passed 16 KiB.

- `profile.RequiresHTTPSRedirectURI` reports whether a profile restricts
  `http` redirect URIs to native clients on a loopback address, and the log
  record `startup.profile`, which `op.New` writes, carries
  `https_redirect_required`.

- `interaction.PasskeyPromptData.RPID` (`rp_id`) and `UserVerification`
  (`user_verification`), which the browser's passkey call needs for
  credentials enrolled under a parent domain.

- `interaction.PasswordPromptData.IDTokenHintSub` (`id_token_hint_sub`) and
  `IDTokenHintLocked` (`id_token_hint_locked`) name the account a request is
  fixed to.

- `interaction.ConsentScopePromptData.AuthorizationDetails`
  (`authorization_details`) and
  `interaction.ConsentTemplateData.AuthorizationDetails` list the RFC 9396
  elements the user is asked to approve.

- `interaction.ConsentScopePromptData.Claims` (`claims`) and
  `interaction.ConsentTemplateData.Claims` list the claims the user is asked
  to approve by name.

- `interaction.ConsentTemplateData.Locale` and
  `interaction.ChooserTemplateData.Locale`, so a custom template can set the
  page language.

- Audit events `audit.CORSOriginRejected`, `audit.DeviceCodePollAbuseLockout`,
  `audit.ClientCredentialsGranted`, `audit.ClientCredentialsRejected` and
  `audit.DCRCascadeSSFStreamDeleteFailed`. `audit.ClientCredentialsGranted` is
  one more info record for each token of the `client_credentials` grant.

- The audit event `dcr.rat.invalid` carries `reason`, which says why the
  registration access token was refused: `client_not_found`,
  `non_dynamic_client`, `rat_missing` or `hash_mismatch`.

- `logout.client_lookup_failed`, and `introspection.error` for a token lookup
  that a store could not answer, carry `failure_stage` and `retryable`. Their
  `reason` stays.

- Audit event `audit.DCRCascadeSubjectSnapshotFailed`
  (`dcr.cascade.subject_snapshot_failed`, error level). A client was deleted,
  but the users who hold its grants could not be listed, so its Back-Channel
  Logout was not sent or the hook that receives them was not called. A client
  with neither raises nothing. Its credentials are revoked all the same. Only
  a log line reported this.

- The log record `startup.profile` carries `access_token_revocation`, and
  lists `shared_signals` and `client_id_metadata_document` among the features.

### Fixed

- One unusable key in a Client ID Metadata Document, such as an RSA key under
  2048 bits, a private key or an `alg` that does not fit the key, is skipped.
  The document was refused as a whole, although a usable key stood beside it.

- A signing key held in a KMS or HSM, or behind any `crypto.Signer` that hides
  its concrete type, works. `op.New` accepted such a key and every signature
  then failed. The fix also covers `rs.IntrospectionConfig.PrivateKey` and the
  `SignedJWT` method of the provider in `op/testkit`.

- A registration update that sends back a scope the client already holds is
  accepted when `op.WithScope` no longer registers that scope. It was refused
  with `invalid_client_metadata`.

- A `dpop_jkt` that is not a base64url SHA-256 thumbprint is refused with
  `invalid_request` at `/authorize` and `/par`. It was stored, and the
  exchange failed at the token endpoint.

- A stored redirect URI that is not a valid URI, such as
  `https://rp.example.com/a\b`, is percent-encoded where it was sent as
  stored: as the target of a `form_post` response and in a post-logout
  redirect without `state`. A browser reads the backslash as a slash. The
  other redirects encoded it already.

- `verification_uri_complete` spells the path as `verification_uri` does and
  keeps the order and encoding of a configured query.

- A `WWW-Authenticate: DPoP` challenge from the userinfo, Grant Management and
  Shared Signals endpoints carries `algs`, the list discovery publishes as
  `dpop_signing_alg_values_supported` (RFC 9449 section 7.1).

- An OP without `feature.DPoP` answers a request that uses the `DPoP` scheme,
  or presents a DPoP-bound token, with a `Bearer` challenge. It used to name
  `DPoP`, which it does not accept. Status, error code and description are
  unchanged.

- Introspection answers `token_type` `DPoP` for an access token bound to a
  DPoP key, as RFC 9449 section 6.2 requires. It answered `Bearer`. A resource
  server that insists on `Bearer` must accept `DPoP` for such a token; `op/rs`
  does not read the member. Tokens bound to a client certificate keep
  `Bearer`.

- `op/rs` compares `aud` with `rs.Config.Audience` in the canonical form the
  OP issues. An `Audience` written with a trailing slash, an upper-case host,
  a default port or another percent-encoding matched no token issued for the
  resource. A value that is not an absolute URI is compared byte for byte, as
  before.

- The redirect to the interaction page spells the issuer path as
  `op.WithIssuer` has it. It carried the decoded path.

- The OP does not redirect to an `http` or `https` URL without a host, such as
  `https:/\host/cb` or `https:///host/cb`, also when the stored client lists
  it. A browser reads a host from such a URL that the OP had not compared. An
  authorization request gets the `redirect_uri` error, and a logout ends on
  the OP's own page. Registration refuses these URLs, so only a client record
  written by your own code can hold one.

- `/authorize` no longer answers `server_error` when the store returns the
  grant of another subject or client, as a collation that ignores case or
  trailing spaces can, or neither a record nor an error. The request goes on
  as if there were no grant: the user is asked for consent, `prompt=none` gets
  `consent_required`, and approval creates a new grant. The grant of the other
  subject or client is neither used nor changed.

- `/authorize` no longer answers `server_error` when a grant is deleted, or
  loses a scope the request needs, while a request that needs no page is being
  answered. The request is decided again: `prompt=none` gets
  `consent_required`, and any other request gets the consent page.

- A `grant_id` or Shared Signals `stream_id` over 255 characters, with a NUL
  byte or with invalid UTF-8 is answered as not found, and a `grant_id` over
  255 characters in an authorization request with `invalid_grant`. One with a
  control character or invalid UTF-8 gets `invalid_request` there. The same
  holds for a `grant_id` or `stream_id` in another letter case on a store that
  ignores case, as a MySQL collation can: grant management and the Shared
  Signals endpoints acted on the record, and the authorization endpoint
  answered `server_error`. A session found under another ID is no session, and
  the user signs in again. `invalid_grant` is also the answer when your store
  returns neither a grant nor an error. A username with a NUL byte or invalid
  UTF-8 is an unknown user. PostgreSQL refused such values, and the request
  ended with a server error.

- A token that is not valid UTF-8 or holds a NUL byte is unknown to
  introspection, revocation and the endpoints that take an access token, and
  the store is not asked for it. The answers are those of v1.5.0. PostgreSQL
  refused the lookup, so any client could make the audit log report a store
  failure.

- A stored scope entry that contains a space is no longer granted. A client
  record that held `a b` as one entry got the scopes `a` and `b` from the
  client credentials, JWT bearer and device authorization grants when the
  request named no scope. Redeeming a stored grant, introspection and the
  grant query leave such an entry out too. A JWT access token issued before
  the upgrade keeps the scopes until it expires, and reading a client
  registration still shows the stored value.

- An `acr` or `amr` from an ACR policy that no shipped store can hold counts
  as not satisfied. A voluntary request reports the level reached, and an
  essential one fails with `unmet_authentication_requirements`.
  `devicecodekit.ApproveUserCodeWithAuthContext` refuses such a value with
  `ErrInvalidArgument`.

- `Provider.IssueInitialAccessToken` returns a configuration error for a `Tag`
  over 255 characters, or a `Tag` or `AllowedScopes` entry with a NUL byte or
  invalid UTF-8. It returned `server_error`, which is documented as worth
  retrying.

- Passkey registration refuses a credential ID over 512 bytes with
  `ErrAttestationInvalid`; MySQL refused the write before. A sign-in without a
  username that names a credential ID over 1023 bytes is answered as an
  unknown credential.

- Passkey registration drops a `transports` entry that cannot be a transport
  name: an empty one, one over 32 bytes, or one with a character other than a
  lowercase ASCII letter, a digit or `-`. A malformed value was stored and
  sent to browsers at each sign-in. The registration still succeeds, and
  unknown names that fit are kept.

- A client whose `jwks` holds a key for an algorithm this OP does not offer,
  such as `RS384` or `RSA-OAEP`, beside a usable key can register. The whole
  set was refused.

- `Provider.RevokeSubject`, `Provider.ForgetSubject` and logout no longer
  revoke the grants or delete the passkeys of another subject when the store
  lists them with the user's own. The account chooser no longer shows, selects
  or signs out a session of another browser that the store lists with the
  group.

- On a store that compares keys ignoring letter case or trailing spaces, the
  OP no longer uses the record of another key for the one it asked about. This
  covers the grant behind a token at token exchange, at the token endpoint and
  at introspection, the revocation record of a JWT access token, and the
  request `devicecodekit` finds by `user_code`. A revoked access token could
  pass as active there, and the device page could show another request. The
  digest of an initial access token is compared as well, so a store has to
  return `HashedValue` with it, as the field's documentation already said.

- The OP uses an interaction only if the store returned it under the ID asked
  for. Another record is answered as a missing interaction: 404 on the
  interaction page, 400 on the callback of an upstream login.

- Logout of the current session, and removal of an account from the chooser
  group, delete nothing when the store answers with a session under another
  ID. On a store that ignores letter case the delete could end another session
  of the group. It is now reported as a store fault.

- `Provider.ForgetSubject` returns a `server_error` when a user store answers
  with the record of another subject. It reported that the subject still
  resolves, and refused again on every retry. As before, nothing is erased.

- A store that returns neither a record nor an error no longer causes a panic
  at dynamic registration or when a refresh token is replayed.

- When registration or `op.New` refuses a `jwks` for one key, the error names
  the key's `kid`, and a private key is no longer reported as malformed JSON.

- A client stored with `application_type` in another case, such as `Native`,
  is read as native by registration too, so it can be updated with its own
  redirect URIs.

- A store that answers a missing client with neither a record nor an error is
  read as having no such client. A static client seed, `op.SyncStaticClients`
  and the registration management endpoint panicked on it, and the JWT access
  token of a deleted client still passed the revocation check. The contract of
  `store.ClientStore` asks for `store.ErrNotFound`, so a conforming store sees
  no change.

- `devicecodekit.Revoke` and `DenyUserCode` return `ErrInvalidArgument` for a
  reason over 64 characters, or one with a NUL byte or invalid UTF-8. `Revoke`
  denied the device code first, so on MySQL the grant could then fail to be
  revoked for the same reason, and its JWT access tokens stayed valid.
  `Revoke` reports a `Deps` without a tombstone store as an error even when
  the device code is unknown.

- An OP without the `authorization_code` grant no longer mounts or advertises
  PAR and JARM that a FAPI profile turned on, and does not need a store for
  pushed requests. No request could use them.

- The consent page, account chooser, sign-in page, error page, logout
  confirmation template, and the data of login, consent and account chooser
  templates show Unicode direction controls (U+202A-U+202E, U+2066-U+2069) in
  text that a client, a request or your configuration and user data supply as
  U+FFFD, or as a `\uXXXX` escape in the `authorization_details` JSON, instead
  of letting them reorder the page. Custom drivers and SPAs receive the
  original values and must do the same; `interaction.DisplayText` does it in
  Go. When `id_token_hint` holds the sign-in to one account and `login_hint`
  contains such a control, the prompt carries no username: the user types it,
  and only that account is accepted.

- A user claim that does not encode as JSON, or whose own JSON is not Unicode
  text, such as a `json.RawMessage` with an invalid byte or half a surrogate
  pair, is left out of the ID Token and `/userinfo`, with one warning for each
  claim name. The other claims are released. The log gives a fixed reason, the
  claim name and the Go type that failed. It repeats neither the value nor the
  text of an error or a panic, your own `MarshalJSON` included; the same holds
  for each claim of `ExtraClaims`. The OP encodes a value once for each
  response and sends that JSON, so a `MarshalJSON` that answers differently on
  a later call, fails or panics there changes nothing. With a value that
  failed to encode, panicked or contained itself, `/userinfo` answered 500 or
  broke the connection, and so did `/token` when the ID Token carried the
  claim. After a panic, the error log of the HTTP server held its text. An
  invalid byte made both responses malformed, and with half a surrogate pair
  the OP refused its own ID Token as `id_token_hint`.

- When your code panics and the OP recovers it, the log line gives a fixed
  reason, the Go type of the panic value and the function, file and line. It
  never gives the text of the value, which can quote a secret or personal
  data; that text was logged, in some places masked. This covers the log
  handlers, the metrics, the rules and the `Decider` of a login flow, login
  attempt observers and custom grants. An error that a custom grant handler
  returns still appears in the log with its text; only its panic does not. The
  reports of the audit log handler and of the metrics now go to the logger of
  `op.WithLogger` instead of `slog.Default()`. Without that option these two
  and the reports of login attempt observers are discarded, like the other
  lines of a request.

- The login flow reports to the logger of `op.WithLogger`, as the
  documentation of `op.Rule` and `op.Decider` says. It was built without that
  logger, so these lines were lost: a panic of a rule, of the `Decider` or of
  a login attempt observer, a refused subject, a login the `Decider` denied,
  an unknown step, a dropped `amr` value and the messages about risk scores.
  When a factor could not be checked because of a fault, such as an
  unreachable store, the cause was lost as well. It is now one line with
  secrets masked.

- A panic of your code outside a request no longer ends the process. This
  covers a store, a `SubjectGenerator`, a signer or a transport during
  back-channel logout, the fetch of a remote document such as a client's
  `jwks_uri`, and the rotation of the DPoP nonce. A panic for one client costs
  that client its notification, and the others are still notified. A panic of
  the transport of `op.WithJWKSHTTPTransport` while the keys of a client are
  fetched is answered with a 503 `server_error`, and so is one while a
  `request_uri` is fetched. During the fetch of a `sector_identifier_uri` it
  makes a registration answer 500 `server_error`, and a client metadata
  document that asked for it can be tried again. Other fetches fail as they do
  on an error. The previous nonce stays in use. A panic in a TLS callback of
  an `http.Transport` still ends the process, because `net/http` runs it on a
  goroutine of its own.

- More faults are written to the logger of `op.WithLogger`; the answers stay
  as they were. These are the reason a `jwks_uri` or a `request_uri` could not
  be fetched when a request was refused for it, the issuer keys of a
  jwt-bearer assertion included (at warn level when the remote host failed, at
  error level when the OP or your transport did), the cause of
  `cimd.fetch_failed`, and a fault met while a logout hint is compared with
  the session. In a sign-in they are, at error level, a store that fails after
  a wrong email code, while the enrollment for an optional factor is read,
  while the account chooser reads a name or the chosen session, while the
  recorded grant is read before the consent page, or while an attempt without
  a verdict is taken back from the lockout count. Also logged are a refused
  interaction that cannot be deleted, the read that follows a failed commit of
  an authorization without a page, a hinted username that cannot be checked
  for the sign-in page, an error of the CIBA hint resolver, a lockout for
  polling too fast that cannot be stored, and a parent refresh token that
  cannot be read while its chain is revoked. The same holds for the CIBA
  request or device code of a deleted user that cannot be used up, and for the
  grant of such a redemption that issued nothing and cannot be deleted. When
  the store cannot schedule the retry of a failed security event token push, a
  warn line, `security event token push failed`, names why the push failed.

- `token.revoke_failed` is also raised when a used authorization code comes
  back and the store fails while the grant of that code is looked up, so its
  tokens stay valid. Its `failure_stage` is `code_lookup`. Nothing reported
  this.

- A request that ends because its client closed the connection is no longer
  logged or audited as a fault while a sign-in factor checks a submission, a
  password hash is upgraded, a prompt is rendered, or a device or CIBA poll is
  recorded. A store that fails for a reason of its own at that moment still
  is, also when it ran into a time limit.

- The registration errors about `post_logout_redirect_uris` name the real
  terms of loopback `http`: `127.0.0.1` and `[::1]` for every client,
  `localhost` only with `op.WithAllowLocalhostRedirectURIs`. They offered
  `localhost` to everyone, and one said that a web client could not use
  loopback `http`. What is accepted is unchanged.

- The SQL adapter keeps the refresh token records of a grant until ten minutes
  after the grant's last refresh token expired. A refresh accepted just before
  that expiry could finish while `Store.GC` deleted the older records, and a
  later replay on that chain was then not traced and revoked nothing.

- A configuration error states its reason once. The text of an `op.New` error
  about a static client, a login step or the keys of an assertion issuer, and
  of an error from `op.HashHighEntropyClientSecret`, ended with the same
  reason twice. `Error.Description` and the wrapped cause are unchanged. Only
  code that compares the whole text is affected; compare `Error.Code`, or the
  cause with `errors.Is`.

- The events of a failed revocation say whose tokens may still be valid.
  `token.revoke_failed` for the grant of a deleted user, and
  `refresh.grant_revoke_failed` and `refresh.chain_revoke_failed` for a
  refresh token that was used twice, carry the client and the user;
  `token.revoke_failed` for an authorization code that was used twice carries
  the client. They named neither. When the refresh token itself could not be
  read, both stay empty.

- Introspection raises `endpoint.server_error` when an
  `op.WithSubjectGenerator` returns an error of its own store, such as
  `store.ErrNotFound`. It was taken for an unknown token and nothing was
  reported. The answer stays inactive.

- Introspection answers inactive for a refresh token whose grant was revoked
  or whose user the user store no longer holds. The same holds under
  `op.WithStrictOfflineAccess` for one without `offline_access`, and for one
  whose client would now get another `sub`. The token endpoint refuses such a
  token, but introspection called it active. The `scope` member leaves out a
  scope the client may no longer use, and a token with no scope left is
  inactive; a refresh has to name the scopes that are left. Introspecting a
  refresh token now also reads the grant revocations and the user store. If
  one of them cannot answer, the token is reported inactive and
  `introspection.error` names the failed read in `failure_stage`.

- The Redis adapter's log line about an unavailable DPoP nonce state names the
  cause.

- A token request with `authorization_details` whose grant cannot be read gets
  `server_error` before the authorization code is used up, so the client can
  send it again.

- In `op/rs`, `Config.Logger` also receives the refusal of a JWK Set fetch by
  the private-network deny-list. It was discarded.

- The `value` and `values` members of the `claims` parameter match a user
  claim by its JSON, whatever Go type the user store returns. A `[]string`, a
  named string, a pointer, a `json.RawMessage` or a type with its own
  `MarshalJSON` never matched, so the claim was left out of the ID Token and
  `/userinfo`. The claim still needs the user's consent. Integers compare
  exactly, except that a `float64` claim, and a `uint64` claim above
  `math.MaxInt64`, still match a requested integer that rounds to the same
  `float64`. The value released is the claim's own.

- When encoding `ExtraClaims` panics, for example in a claim's own
  `MarshalJSON`, the request gets `server_error` and an
  `endpoint.server_error` event. A custom grant dropped the connection without
  an answer.

- `inmem` copies a value that contains itself. The copy used to run until the
  stack was exhausted, which ended the process.

- `/userinfo` finds the user through the token's grant when no subject
  projector is configured. Tokens issued while `op.WithPairwiseSubject` or
  `op.WithSubjectGenerator` was configured were answered with `invalid_token`
  after the option was removed. This is reachable only on a store without a
  `MetadataStore`, since `op.New` refuses the change otherwise.

- A `client_assertion` or plain jwt-bearer assertion may name a published
  `mtls_endpoint_aliases` URL as its `aud`, wherever the endpoint's main URL
  is accepted. A client that called an endpoint through its alias was refused
  with `invalid_client`. The FAPI 2.0 profiles and ID-JAG still accept the
  issuer alone.

- With `response_mode=form_post`, a callback that redirects to another origin,
  or one on an IPv6 loopback host or a private-use scheme, works. The page's
  `form-action` policy blocked it after the code was delivered.

- TPM authenticators can enrol under an AAGUID allowlist with attestation
  roots. Their certificate chain never verified.

- The passkey prompt leaves out credentials that would be refused, and a clone
  warning is recorded as a failed credential.

- An email code stays usable across a reload or a captcha shown in between,
  and a sign-in retried after another tab used the session completes.

- The logout confirmation form can be sent again after a 503. Logout appends
  `state` to `post_logout_redirect_uri` without rewriting the registered
  query, and authorization responses keep the registered `redirect_uri` query
  as well.

- A login step that cannot begin because its store cancelled the call raises
  `login.step_begin_failed`. It raised nothing, as if the browser had left.

- A request whose client left before the answer raises no
  `introspection.error`, `logout.client_lookup_failed`,
  `client_authn.failure`, `token_exchange.subject_token_registry_error` or
  `token_exchange.policy_error`. Each was recorded as if a store had failed. A
  deadline that passes, and a store that cancels a call itself, are still
  recorded.

- When the host of a `request_uri` answers with another content type than a
  request object's, `error_description` shows that type in the characters RFC
  6749 section 5.2 allows, cut at 64 bytes. It repeated the whole value
  before.

- A client update whose `jwks` equals the stored one keeps the stored
  document. It was replaced by the bytes the client sent, and a repeated
  member could leave a key set the OP cannot read.

- A client whose clock runs slightly ahead can use the full five-minute client
  assertion lifetime, and fractional dates in assertions and tokens are
  accepted.

- A DPoP proof with a fractional `iat` or a bare `?` in `htu` is accepted.

- A request object verifies when several client keys share a `kid` or none is
  named, and `application/JWT` is accepted as a `typ` wherever `JWT` is.

- A request object with a lifetime of exactly 60 minutes under a FAPI profile
  is accepted when the client's clock runs a few seconds ahead.

- A signed request object whose `iat` lies slightly in the future can no
  longer be used twice in the last seconds of its validity when the clock of
  the replay store is ahead of the OP's. The replay record outlives the object
  by the clock-skew allowance.

- `op/rs` honours an `nbf` with a fraction, and refetches the key set for a
  token without a `kid` after a key rotation.

- An oversized CIBA `requested_expiry` is capped. It wrapped negative and
  issued an expired request.

- A custom grant whose ID token fails leaves no refresh token behind.

- Integers above 2^53 in `authorization_details` survive the login, and
  numbers copied from a request into signed claims stay JSON numbers.

- Numbers in `authorization_details` are compared by value. MySQL returned
  `10.50`, and MySQL and PostgreSQL `1e2`, in another spelling. An approved
  request then asked for consent again or got `consent_required` for
  `prompt=none`, each approval added another copy to the grant, and `/token`
  refused details that were granted.

- Numbers with large exponents in one request no longer push unrelated details
  out of the user's grant on PostgreSQL, and numbers with thousands of
  trailing zeros can no longer make a grant impossible to save on DynamoDB.

- A forwarded client certificate folded onto one line is accepted, and a
  certificate from the TLS handshake is validated through the intermediate
  certificates the client sent.

- Trusted-proxy checks match IPv4-mapped prefixes, link-local zones, and
  `X-Forwarded-Host` entries with a port or an IPv6 literal.

- Rejected device and CIBA polls, scope and resource rejections, refused
  public clients, and tokens refused for audience or sender constraint are
  audited. A code replay names its client, and a failure before the first
  factor names no user.

- Back-channel logout does not panic when a logout starts while
  `Provider.Shutdown` returns. Deleting a client with more users than one
  notification run covers emits `logout.back_channel.overflow`; the rest were
  skipped with only a log line.

- Client deletion and registration rollbacks finish after the caller
  disconnects.

- Shared Signals: a paused, disabled or re-pointed stream stops receiving at
  once, concurrent changes no longer overwrite each other on a store with
  `store.SSFStreamStoreCAS`, a disconnect no longer loses the verification or
  session-revoked event, and `moreAvailable` is right for a poll with
  `maxEvents` 0. The status reason is cut to 256 characters, as the
  description is, and a NUL character in a management or poll request answers
  400.

- Shared Signals: a store that stops answering no longer holds up push
  delivery for good, nor makes `Provider.Shutdown` time out. Each store call
  of the push worker now has a limit of 5 seconds, and the hourly deletion of
  expired events one of 30 seconds. A call that reaches its limit is logged
  and the worker goes on. A deletion that ran out of time after deleting some
  events is logged once as a warning with their number in `deleted`. The
  worker goes on with it after the deliveries of each following round, for 5
  seconds at most, until no expired event is left. Any other failed deletion
  stays the error line `ssf: delete expired SETs`, which now has `deleted`
  too. When the store cannot record a delivery, the remaining events of that
  stream wait until their lease of 60 seconds ends. An event that would
  outlast its lease is not begun, so another instance does not push it at the
  same time.

- Shared Signals on MySQL: when the database gives up an acknowledgement, a
  retry or a claim of a queued event because of a deadlock, the statement is
  run again, up to four attempts in all. A lost acknowledgement was logged as
  an error and the event was delivered a second time.

- Shared Signals: stopping the provider while the push worker reads a stream
  no longer logs `ssf: load stream for push` as an error.

- A refresh no longer waits for a second database connection while its
  transaction holds one. It read the user inside the transaction, so with the
  user store on the same connection pool, as many simultaneous refreshes as
  the pool has connections blocked each other and none was answered. With a
  pool of one, a single refresh was enough. The user, the `sub` from a subject
  generator and the keys for an encrypted ID Token are now read before the
  transaction, and so is the answer of an `op.ACRPolicy` for an authorization
  without a screen. A pool of one connection is enough for a request.

- The audit records of a refresh reach the handler of `op.WithAuditLogger`
  after its transaction has ended, in the same order. A handler that writes to
  the same database could block the refresh.

- The audit records of a replayed code or refresh token, and of a revocation
  that failed, reach a handler of `op.WithAuditLogger` that checks its context
  after the client has left. They were passed on with the context of the ended
  request, so such a handler dropped them.

- The back-channel logout after a client is deleted stays within
  `BackchannelLogout.FanOutBudget`. The time spent on finding the `sub` of
  each user did not count.

- Shared Signals: a panic of the store, the signer or the transport while an
  event is pushed no longer ends the process. A panic during the delivery
  spends one attempt of that event, which is retried or abandoned as after any
  other failure, and the other streams go on. A log handler that panics
  changes no delivery.

- Shared Signals: on a store that compares keys ignoring letter case or
  trailing spaces, a receiver no longer gets the events of another stream,
  neither pushed to its endpoint nor by polling. A poll for which the store
  returns only events of other streams answers 500. A stream or event the
  store returns as nil is skipped, and an event with a negative `Attempts` is
  abandoned once its push fails.

- Shared Signals: the audit event of a refused push replaces each character of
  the receiver's `err` that an error code cannot hold by `?`, and leaves `err`
  out when the receiver's answer is not valid Unicode.

- A sector document is read again when a redirect URI is missing from the
  cached copy, a registration refused because too many fetches run at once
  gets an error the client can retry, and a fetch that times out is not
  repeated at once. When two loads of one document overlap, a failure or the
  older result no longer replaces the newer one.

- The SQL adapter runs a Shared Signals stream change, an event enqueue, a
  passkey assertion, a recovery-code regeneration and the static-client update
  at startup again when the database aborts it for a lock conflict, such as a
  deadlock. The caller got the error before. A MySQL lock-wait timeout is
  returned after one attempt, where a token rotation or revocation could wait
  it out four times.

- With the SQL adapter, two generations of recovery codes for one user at once
  both succeed and leave one whole batch. On PostgreSQL, and on MySQL under
  READ COMMITTED, one could fail with a duplicate key error.

- `op.LoadPublicJWKS` gives a key derived from a private one the matching
  public operations in `key_ops`, such as `verify` for `sign`.

- A nil-pointer optional substore or `MetadataStore` counts as absent, and a
  nil `*op.Error` can be unwrapped and classified.

- Startup errors about a missing substore name the method of `Store` that has
  to return it, such as `Store.AuthorizationCodes()`, and errors about the
  issuer and the signing keys name `WithIssuer` and `WithKeyset`. The refusal
  of an issuer path names the character the OP cannot route.

- `totpkit.Verify` reports `ErrCodeRejected` when concurrent checks exhaust
  its retries, and `op/devicecodekit` treats a missing record as an unknown
  code.

- A protected-resource path with a space or a brace no longer makes `op.New`
  panic.

- `op.WithScope` with a name that begins or ends with white space no longer
  makes `op.New` panic; it returns a configuration error.

- `Accept-Language` weights are read without regard to case, and an error page
  is not followed by a JSON body when its renderer fails halfway.

- Where sender-constrained tokens are required, refreshing a token that is not
  bound to a client certificate gets an error that tells the client to present
  a DPoP proof, or to obtain a new authorization when the OP does not offer
  DPoP.

- Two first logins of one user at the same client at the same time, in two
  tabs for example, leave one grant with the scopes of both. On PostgreSQL and
  DynamoDB each could store its own, and the consent in one of them was no
  longer used. Instances of v1.5.0 do not follow the rule during a rolling
  upgrade. Nothing is merged: where two are left, the one with the latest
  `UpdatedAt` is used, and of equals the one with the greater ID. More than
  one grant for a user and a client is not a fault in itself, because Grant
  Management, the device code grant and CIBA create such grants on purpose. Do
  not delete one for that reason; live refresh tokens can depend on it.

- Users who sign in at the same moment no longer get a server error because
  their transactions collide in the database. In a test with 16 users at once,
  v1.5.0 failed 120 of 320 first logins on SQLite, and 128 of 320 on MySQL
  when the subjects sorted next to each other, as ascending numbers do; random
  subjects did not collide there. In the same test now, none of 64 failed on
  either. The user saw an error page after the consent page and could mostly
  reload it to finish. A login, a silent authorization or a refresh that meets
  a conflict is run again after a short random wait, up to eight times, and no
  attempt starts later than 3 seconds after the first. When all of them fail,
  the answer is 503 instead of 500, still with `server_error`. One attempt
  still lasts as long as the database lets it wait for a lock, 50 seconds by
  default on MySQL.

- Parallel `/authorize` requests of one browser no longer fail when they
  extend the same session at the same time. When the session store answered
  `store.ErrConflict` to `Touch`, as the DynamoDB and Redis adapters do once
  their own attempts run out, the client got `server_error`, or the user a 500
  after the consent page. The OP now reads the session again and goes on with
  it as stored. A session that has ended or expired meanwhile counts as no
  session. If your own code saves a session with another `AuthTime`, `ACR` or
  `AMR` while an authorization that uses it is being completed, the client now
  gets `login_required`; v1.5.0 could issue a code with the old values. The OP
  itself writes these to a new session ID only.

- Signing in again is no longer undone by another tab. An `/authorize` request
  that still carried the cookie of an ended session cleared the session cookie
  in its answer. When that answer arrived after the new sign-in, the browser
  lost the new session and the user had to sign in once more. `/authorize` now
  clears the cookie only when it cannot be read or does not belong to the
  session it names. A cookie that names an ended session stays in the browser
  until a sign-in replaces it, a logout clears it or it expires; it signs
  nobody in. A logout from that browser can still end the other accounts
  signed in there.

- `consent.granted` is recorded only when the user approved a consent page in
  that login. A login that an earlier grant covered recorded it too, for
  example with `prompt=login`, so the audit log held an approval that nobody
  gave. Such a login now records `code.issued` alone, which names the grant. A
  count of `consent.granted` will be lower.

- The SQL adapter admits every concurrent registration within an initial
  access token's limit, reports a failed read as an error instead of an
  already used token, and lets several processes run `Store.Migrate` on one
  new SQLite file. On MySQL a long `nonce`, `state`, denial reason or `acr` no
  longer fails the write.

- The relying party in `sample/` and the one the examples share send no
  credentials for a client without a secret. The `oauth2` package tried HTTP
  Basic first, so every normal login recorded a `client_authn.failure` event
  and needed a second token request. If you copied `sample/rp.go`, set
  `AuthStyle` of the endpoint to `oauth2.AuthStyleInParams` for a public
  client.

- On PostgreSQL, a session ID with a NUL byte, posted from the account
  chooser, is refused like any unknown session. It was answered with a 500.

- In the SQL adapter, `Commit` on a transaction whose context has ended
  returns the context's error instead of `sql.ErrTxDone`. On DynamoDB, a write
  that waits for a transaction in progress returns the context's error when
  the request ends during the wait. A request its client gave up on is
  therefore not reported as a fault of the OP.

- On DynamoDB, a write that the AWS SDK sends again after a lost response is
  no longer refused by its own first attempt. A code, token, `jti` or passcode
  redeemed once could be reported as already used, and an authorization code
  redeemed once could revoke its own grant. Two recovery-code replacements at
  the same time leave one complete batch.

- On DynamoDB, a grant or passkey saved a moment earlier is found at once, a
  write that collides with a transaction is retried, a retried passkey write
  is not read as a cloned authenticator, and a failed read is reported as an
  error, not as a conflict or an already used code. A static client whose key
  set is only formatted differently no longer conflicts.

- On DynamoDB, a device code or CIBA request that is revoked or denied while a
  poll redeems it is reported as `store.ErrConflict`, not as already redeemed.
  The token endpoint answers `invalid_grant` for a device revoked at that
  moment; it answered `expired_token`. No token was issued before either.

- On DynamoDB, saving an authorization code, pushed request, refresh token or
  access token under a taken ID inside a transaction returns
  `store.ErrAlreadyExists` from the call, as the store contract asks. An ID
  already in the table was reported by `Commit` as `store.ErrConflict`, so
  trying the transaction again could not help, and a second save in the same
  transaction replaced the first. Each such save costs one more consistent
  read.

- On DynamoDB, records are stored without HTML escaping, so 256 KiB of
  `authorization_details`, a pushed request or a verification `state` fits an
  item whatever characters it contains. Records written by v1.5.0 are still
  read. A lookup or delete under a key over 2048 bytes, and a poll that
  acknowledges such a `jti`, answers not found instead of a service error.

- On Redis, a script that the client sends again after a lost response is no
  longer refused by its own first attempt. A fresh DPoP proof or client
  assertion could be reported as a replay, and an interaction update as a
  conflict.

- On Redis, session indexes live as long as their sessions, a replay of a live
  `jti` with a past expiry is refused, an interaction with a zero or past
  expiry is stored as given, and due Shared Signals events are taken in order
  across streams.

- The in-memory adapter replaces the username and password when a user is
  rewritten; the old ones kept working.

## [v1.5.0] — 2026-11-05

Configurations that started and looked correct but were not safe now either
behave safely by default or fail at `op.New`. Authentication is composed
through `op.WithLoginFlow` alone. The login and interaction surface that was
experimental is now covered by the SemVer promise; Grant Management, ID-JAG,
Client ID Metadata Documents and the RISC account events stay experimental.

Before upgrading, check each item that applies to the deployment:

- [ ] Option names. Compile errors on `op.WithAllowPrivateNetwork*`,
      `op.WithAllowInsecure*ForDev`, `op.WithBackchannelLogout*`,
      `op.WithPARLifetime`, `op.WithDeviceCodeExpiry`,
      `op.WithClaimsParameterSupported`, `op.WithAllowLocalhostLoopback`,
      `op.MTLSProxyConfig`, `op.Resolver`, `op.WithLocale`,
      `op.RegistrationOption`, the `op.Audit*` names and the removed
      `feature.DynamicRegistration`, `feature.RAR` and
      `feature.GrantManagement` are renames; the `Changed` and `Removed`
      sections map each old name to its replacement.
- [ ] `op.WithCIBA`, `op.WithDeviceCodeGrant` with its separate options, and
      `op.RegisterTokenExchange` become `op.WithCIBAGrant`,
      `op.WithDeviceCodeGrant(op.DeviceCodeGrant{...})` and
      `op.WithTokenExchangeGrant`; see `Changed`.
- [ ] An OP built without `op.WithProfile` that admits relying parties unable
      to send PKCE declares `op.WithProfile(profile.OIDCCore)`. Code or
      dashboards that match the profile string `baseline` for `profile.OAuth21`
      match `oauth21`.
- [ ] `op.WithGrants` without `grant.AuthorizationCode` is not combined with
      `op.WithLoginFlow`, `op.WithInteractions`, `op.WithUI` or
      `op.WithFirstPartyClients`.
- [ ] A `op.WithCustomGrant` that names the jwt-bearer URN moves to
      `op.WithJWTBearerGrant`.
- [ ] A jwt-bearer or token-exchange request that sends a `scope` outside the
      client's registered `Scopes` now gets `invalid_scope`.
- [ ] The symbols listed under `Removed` for deprecated APIs, the
      `BackchannelLogoutSessionRequired` client field and
      `(*oidcsql.Store).Close` are no longer used.
- [ ] `(*oidcsql.Store).Migrate` applies the migration files and records a
      version table; read its entry under `Changed` before running it against
      an existing database.
- [ ] `op.WithACRValuesSupported` entries that are not canonical AAL URIs
      (`op.AAL1.ACRURI()` and so on) are declared with
      `op.WithACRPolicy(op.ACRLevels{"<value>": op.AAL2})`.
- [ ] Every UI option moves to `op.WithUI`; the `Removed` section maps each
      old call.
- [ ] A login flow with a passkey step uses `op.SPAUI` or an `op.DriverUI`
      whose driver runs the WebAuthn ceremony.
- [ ] A custom SPA bundle served through `op.SPAUI` that loads external
      scripts, uses inline scripts or a `<base>` element sets
      `SPAUI.ContentSecurityPolicy`.
- [ ] A custom SPA that reads the prompt JSON switches to the snake_case
      keys listed under `Changed`.
- [ ] `op.WithAuthenticators`, `op.WithCaptchaVerifier` and
      `op.WithRiskAssessor` are replaced by their `op.WithLoginFlow`
      equivalents, listed under `Removed`.
- [ ] A deployment that relied on the store's `Users()` differing from the
      store behind `PrimaryPassword` passes `op.WithUserStore(st.Users())`;
      see `Changed`.
- [ ] A shared base option list followed by an override that repeats a
      single-valued option wraps the base in `op.WithDefaults`.
- [ ] `op.WithAllowInsecureOutboundForDev` runs against a development
      issuer.
- [ ] A static `op.ConfidentialClient` with a plaintext `Secret` shorter than
      32 bytes gets a new one from `op.NewClientSecret`.
- [ ] A bring-your-own store behind a login flow with a password or
      second-factor step implements `AuthnLockouts()` or is paired with
      `op.WithAuthnLockoutStore`.
- [ ] A DynamoDB deployment creates the `cascade_links` table and adds the
      `by_subject` index to the sessions table (both from
      `Store.TableDefinitions`); `ValidateSchema` requires them.
- [ ] A SQL database missing an index of the reference DDL, typically MySQL
      upgraded by an earlier release's `Store.Migrate`, gets it first; `op.New`
      names each one.
- [ ] SQL migration `000006` adds the previous-secret and five
      `tls_client_auth_*` columns to the clients table, the `ssf_streams` and
      `ssf_events` tables, and the sessions-by-subject index.
      `Store.Migrate` applies it; a database managed with another tool applies
      the files from `Store.Migrations()` or writes them with `op-schema
      export`. The first `Store.Migrate` call on an existing database whose
      schema is complete records it in the version table, which
      `oidcsql.WithNaming` can name through the `schema_migrations` key; see
      `Changed`.
- [ ] A FAPI 2.0 deployment (`profile.FAPI2Baseline`,
      `profile.FAPI2MessageSigning`) has its clients send the issuer
      identifier alone, as a string, in the `aud` of a client authentication
      assertion, and has them keep the refresh token they were given:
      refresh responses carry no `refresh_token`. `op.WithRefreshGracePeriod`
      under these profiles is an `op.New` error.
- [ ] Every client that sends a DPoP proof to the OP signs the endpoint URL
      the OP advertises in discovery (or its `mtls_endpoint_aliases` URL),
      whatever the profile. A proof signed for any other URL, such as the
      internal address behind a proxy, is refused.
- [ ] `op.WithMTLSProxy` and `op.WithMTLSRootCAs` are used with
      `feature.MTLS`, and a deployment with `feature.MTLS`,
      `op.WithDynamicRegistration` and `op.WithMTLSProxy` also sets
      `op.WithMTLSRootCAs`; `op.New` refuses both otherwise.
- [ ] Code that read `op.MTLSProxyConfig` reads `(*op.Provider).MTLSProxy()`
      instead.
- [ ] A bring-your-own client store persists the five `store.Client` TLS
      client authentication fields if it should serve `tls_client_auth`
      clients; `op/store/contract` covers them.

### Security

- A client listed in `op.WithFirstPartyClients` now skips the consent screen
  when the request has to sign the user in first (no session, `prompt=login`,
  `max_age` or an ACR step-up), not only when a session already exists. The
  grant is bound to the subject that sign-in establishes and recorded as
  `consent.granted.first_party`. `prompt=consent`, `offline_access`, a
  navigation whose `Sec-Fetch-Site` is not trusted, new registration
  (`prompt=create`) and the account chooser still show the consent screen.

- **BREAKING:** `op.New` refuses a static `op.ConfidentialClient` whose
  plaintext `Secret` is shorter than 32 bytes, the minimum OpenID Connect Core
  §16.19 sets for a secret used as an HS256 key. `op.NewClientSecret` returns
  a secret for `Secret` and a hash for `SecretHash`. `PreviousSecret` is
  exempt, so a short secret can still be rotated out; `SecretHash`, clients
  read from a store and dynamic registration are not affected.

- An account picked at `prompt=select_account` now goes through the same
  `LoginFlow` rules, `Decider` and risk step-up as a returning session. A
  pick used to complete the login without them. A pick that re-authenticates
  rotates the picked session with the new `auth_time`, `acr` and `amr`.

- A grant revoked while a code exchange, refresh, token exchange, or
  device_code or CIBA poll is in flight no longer leaves a live credential: the token endpoint re-checks
  the grant after persisting and revokes what it just issued. Grant
  revocation now records this under every access-token revocation strategy.

- `/end_session` with a matching `id_token_hint` asks for confirmation when
  the logout would also end other accounts signed in on the same browser.

- Signed `/userinfo` responses always carry the OP's `iss` and the client's
  `aud`, and a claim source can no longer supply `iss`, `aud` or another
  reserved JWT claim name.

- First-party consent skipping applies only when the client record resolved
  for the request is static, admin-managed or legacy, so a listed client ID
  served by a dynamically registered record gets the consent screen.

- The ID Token no longer carries an `acr` the authentication did not
  satisfy. `op.DefaultACRPolicy` used to report the first requested
  `acr_values` entry once any factor had run, so a password-only login
  answered a request for a stronger context with that context. It now
  satisfies only the canonical AAL URIs at or below the level reached; an
  unmet voluntary request reports the level actually reached, and an unmet
  essential request still ends with `unmet_authentication_requirements`.
  The same applies when a custom `op.ACRPolicy` returns `ok = false` for a
  voluntary request.

- `op.New` refuses an `acr_values_supported` entry the built-in policy
  cannot resolve, so a relying party cannot be told a context is offered
  that no login can produce.

- Password failures now count toward the per-subject cross-factor lockout
  (30 failures in 24 hours lock the account for an hour, 90 for a day). A
  locked account is refused even with the right password and answered
  exactly like a wrong password, so the lock does not reveal which
  accounts exist. A successful password login does not reset the shared
  budget, which would otherwise let anyone who knows the password refill
  their second-factor guesses.

- The lockout store is wired automatically from `op.WithStore` when the
  store exposes `AuthnLockouts()`: the in-memory, SQL and DynamoDB
  adapters and `composite.Store` (which routes its `AuthnLockouts` kind). It
  was previously off unless `op.WithAuthnLockoutStore` was set. `op.New`
  refuses to construct, with `op.ErrAuthnLockoutStoreRequired`, when a
  step that counts failures (password, second factor, or an `ExternalStep`
  with `CountFailures`) is configured and no lockout store resolves,
  instead of running with per-subject brute-force limiting off. Specific
  step errors are reported before it. A bring-your-own store implements the new `store.AuthnLockoutProvider`
  (`AuthnLockouts() store.AuthnLockoutStore`), or the embedder passes
  `op.WithAuthnLockoutStore`.

- A TOTP, recovery-code or email-OTP step required of a user with no
  enrolment (or an unconfirmed TOTP enrolment) ends the attempt with a 4xx
  instead of a 500. The step is never skipped.

- Passkey user verification is read from the flags of each assertion
  instead of being copied from the stored credential. An assertion that
  proved user presence only, against a credential registered with user
  verification, used to be recorded as user-verified (`amr` `hwk`, AAL2).
  It now counts as presence only (`swk`) and does not reach AAL2.

- A login that continues an existing session is bound to that session's
  subject. A rule step (typically an `op.ExternalStep`) whose result names
  another subject now ends the attempt with a 4xx. It used to sign that
  other account in on the strength of the first account's session.

- `go-jose` moves to v4.1.7 in every module, picking up the upstream fixes in
  GHSA-r39w-98wm-9pp6, GHSA-c67m-wr4h-2ccg, GHSA-p9j4-2j95-j4rv,
  GHSA-v6h2-qj3f-2h6v and GHSA-27pc-rm86-68pq. The SQL and DynamoDB adapters
  also leave v4.1.5 behind (GHSA-mgcc-cww5-fp2q).

- A client JWK Set member that decodes but is not a valid key (an RSA key
  with exponent 0, say) is now ignored like any other unusable member. One
  registered in a client's JWKS used to panic the token request during
  `self_signed_tls_client_auth`, and one served from a `jwks_uri` did the
  same when the keys were refreshed. Dynamic registration that sends such a
  member next to usable keys now registers the usable ones; it was rejected
  before.

- A DPoP proof longer than 8 KiB is rejected as a malformed proof (400
  `invalid_request`, like any other malformed proof) before
  its embedded `jwk` is parsed. Only the embedder's HTTP header limit used to
  bound the key the JOSE layer would decode. A proof carrying a 4096-bit RSA
  key is under 2 KB.

- A standard claim whose value from the user store does not have the JSON
  type OpenID Connect Core §5.1 gives it is left out of the ID Token and
  `/userinfo`, with one WARN per claim name on the logger set with
  `op.WithLogger`. Before, it was released as is:
  a `TINYINT` `email_verified` arrived as a number that strict relying-party
  libraries reject, and a string `"false"` arrived as a value a relying party
  that only tests truthiness reads as verified. Custom claims are not checked.
  `store.StandardClaims` builds the map with the right types.

### Changed

- `op.New` reports every missing or invalid required option in one error
  (issuer, store, keyset, cookie keys and login flow), each still matched by
  `errors.Is` against its sentinel. A single problem is returned as before.

- A confidential client refused at `/authorize` for a missing
  `code_challenge`, when only the active profile made PKCE mandatory, logs one
  WARN per `client_id` naming `op.WithProfile(profile.OIDCCore)`.

- **BREAKING:** the jwt-bearer and token-exchange grants reject a requested
  `scope` that names a value outside the client's registered `Scopes` with
  `invalid_scope`, as the authorization-code, client-credentials, device and
  CIBA grants already did; they used to drop the value and issue the rest.
  jwt-bearer also rejects a requested `openid` instead of dropping it. An
  omitted `scope` still defaults to the registered set without `openid`
  (jwt-bearer) or to the subject_token's scope narrowed to the registered set
  (token exchange). A
  token-exchange refusal records `token_exchange.scope_inflation_blocked`.

- **BREAKING:** an OP built without `op.WithProfile` now runs
  `profile.OAuth21`, so every authorization-code request needs PKCE. The
  start-up warning about the PKCE-optional default is gone with it. A
  deployment that admits relying parties unable to send PKCE declares
  `op.WithProfile(profile.OIDCCore)`, which keeps the OpenID Connect Core 1.0
  shape and cannot be combined with another profile.

- **BREAKING:** `store.Store` no longer has `Users()`. End-user records come
  from `PrimaryPassword.Store` in `op.WithLoginFlow` or from
  `op.WithUserStore`, and `op.New` refuses a configuration that can resolve an
  end user (any grant other than `client_credentials`) when neither is set.
  The bundled adapters keep `Users()` and `UserPasswords()` on their concrete
  types, so a deployment that relied on the store's own user table passes it
  explicitly: `op.WithUserStore(st.Users())` or
  `op.PrimaryPassword{Store: st.UserPasswords()}`. A bring-your-own store
  drops the method; `op/store/contract` takes the user store in the new
  `Backend.Users` field. The composite adapter loses its `Users` kind, and the
  start-up `claim_source` line has two values.

- **BREAKING:** `op.New` refuses a browser sign-in option set explicitly while
  the grant set has no `authorization_code`: `op.WithLoginFlow`,
  `op.WithInteractions`, `op.WithUI` (in every mode, `op.DriverUI` included)
  and `op.WithFirstPartyClients`. `op.WithGrants` replaces the defaults, so
  these options used to be dropped without a trace. Options
  that arrive through `op.WithDefaults` are not counted, and neither is a
  login flow that only serves as the claim source of `device_code` or CIBA.
  Fix it by listing `grant.AuthorizationCode` in `op.WithGrants` or by
  removing the options. The error wraps `op.ErrAuthorizationCodeGrantRequired`.

- **BREAKING:** every grant is configured the same way, one struct passed to
  `op.With<Name>Grant`, as `op.WithJWTBearerGrant(op.JWTBearerGrant{...})`
  already was:
  - `op.WithCIBA(op.WithCIBAHintResolver(r), op.WithCIBAPollInterval(d), ...)`
    becomes `op.WithCIBAGrant(op.CIBAGrant{HintResolver: r, PollInterval: d, ...})`.
    `WithCIBADefaultExpiresIn` and `WithCIBAMaxExpiresIn` become the
    `DefaultRequestTTL` and `MaxRequestTTL` fields; `op.CIBAOption` and the
    `op.WithCIBA*` sub-options are gone.
  - `op.WithDeviceCodeGrant()` with `op.WithDeviceVerificationURI(u)`,
    `op.WithDeviceCodeExpiry(t)` and `op.WithDeviceCodePollInterval(i)`
    becomes `op.WithDeviceCodeGrant(op.DeviceCodeGrant{VerificationURI: u, TTL: t, PollInterval: i})`.
    A zero `TTL` or `PollInterval` takes the default; a negative one is
    refused. The three separate options are gone.
  - `op.RegisterTokenExchange(policy)` becomes
    `op.WithTokenExchangeGrant(op.TokenExchangeGrant{Policy: policy})`.

- **BREAKING:** `op.RegistrationOption` is renamed `op.DynamicRegistration`,
  and `op.WithLocale` is renamed `op.WithLocaleBundle` after the type it takes.

- **BREAKING:** `feature.DynamicRegistration`, `feature.RAR` and
  `feature.GrantManagement` are removed. `op.WithDynamicRegistration`,
  `op.WithAuthorizationDetailTypes` and `op.WithGrantManagement` turn the
  feature on, so there is no second way to enable it. The discovery and
  start-up audit strings are unchanged.

- **BREAKING:** the audit event catalogue moves to the new package
  `op/audit`: `op.AuditEvent` becomes `audit.Event`, `op.AuditEventDefinition`
  becomes `audit.EventDefinition`, `op.AuditEventCatalog()` becomes
  `audit.Catalog()`, and each `op.AuditXxx` constant becomes `audit.Xxx`
  (`op.AuditLoginSuccess` is `audit.LoginSuccess`). The event strings written
  to the log are unchanged.

- **BREAKING:** `profile.OAuth21.String()` returns `"oauth21"`, which the
  discovery metadata, the start-up audit record and the startup log carry. It
  returned `"baseline"`, which read as FAPI 2.0 Baseline.

- The `op.New` error for a FAPI 2.0 Message Signing configuration using DPoP
  without a nonce source names the fix: `op.WithDPoPNonceSource` with
  `op.NewInMemoryDPoPNonceSource` on a single replica or a shared source, or
  mTLS sender-constraining with `op.WithFeature(feature.MTLS)`.

- Two `op.New` errors read more plainly. A static client whose stored record
  differs from its seed no longer ends with `store: concurrent modification`,
  the text of `store.ErrConflict`; the error still matches it through
  `errors.Is`. In the schema check, every line a store reports carries that
  store's label, so a store that owns two tables names itself on both.

- The SQL adapter's sessions table gets `idx_oidc_sessions_subject` on
  `subject`, so deleting a subject's sessions does not scan the table. It is
  in migration `000006_v1.5.0` and in `v1.sql`. `Store.Migrate` applies it;
  with a migration tool, apply the file. `op.New` names the index when it is
  missing.

- The DynamoDB sessions table gains a `by_subject` global secondary index.
  A table managed outside the adapter must add it; `Store.CreateTables` adds
  it automatically, and `Store.ValidateSchema` refuses a sessions table
  without it.

- The Redis adapter keeps a set of session ids per subject. A session written
  before the upgrade joins that set, and the DynamoDB index, on its next
  `Touch`; one never touched again stays out of `ForgetSubject`'s reach and
  expires at its normal time.

- Construction errors name profiles by their Go identifier
  (`profile.OAuth21`, `profile.FAPI2Baseline` and so on) instead of the wire
  slug. Several hints were corrected: the CIBA and device-code substore
  hints, the default access-token revocation strategy, the dynamic
  registration substore, and the FAPI DPoP requirement.

- When more than one of the core and grant-gated substores is missing
  (Clients, ConsumedJTIs, AuthorizationCodes, RefreshTokens, Grants,
  DeviceCodes, CIBARequests, PushedAuthRequests, the user store and the
  authorize-endpoint capabilities), `op.New` reports them together in one joined error instead of
  stopping at the first.

- `op.New` logs one warning per static client that names a grant the OP has
  not enabled, naming the option that enables it (a seed that leaves
  `GrantTypes` empty is warned about the defaults it received), and one when neither
  `op.WithLogger` nor `op.WithAuditLogger` is set, because request-time logs
  and audit records are then discarded.

- The `op.WithAllowPrivateNetwork` targets are documented as network
  reach for relying parties on a private network. Each listed target logs one
  line at startup: INFO, or WARN (SSRF exposure) when the destination is
  caller-chosen through open dynamic registration or Client ID Metadata
  Documents, which includes a registered `backchannel_logout_uri`.

- An outbound fetch refused by the private-network deny-list names the option
  that lifts it (`; pass WithAllowPrivateNetwork(op.OutboundSector) to admit
  private-network targets`, and `rs.Config.AllowPrivateNetwork` in `op/rs`).
  A refused relying-party JWKS, JAR `request_uri` or Client ID Metadata
  Document fetch logs one WARN through `op.WithLogger`
  (`outbound fetch refused by the private-network deny-list`, with `fetch`,
  `client_id` where known, and `err`), at most once per URL per negative-cache
  lifetime; the `sector_identifier_uri` warning, the back-channel logout and
  Shared Signals audit records, and the `op/rs` verifier's logger carry the
  same text. Cloud-metadata refusals carry no hint, because no option lifts
  them.

- The keyset error for an RSA key under ES256 suggests
  `op.WithSigningAlgorithm(op.AlgRS256)`, and the cookie-key length error
  reports the length it received.

- The SQL adapter's schema check on PostgreSQL resolves tables through
  `search_path`, as the queries do, and a missing-table error names where it
  looked (the `search_path` schemas, or the MySQL database). Index names
  produced by `oidcsql.WithTablePrefix` or `oidcsql.WithNaming` are length-checked at `New`,
  and a missing-index hint points at `Store.Schema()` when names are
  customised. Name collisions are detected regardless of case, and a
  column-level `UNIQUE` counts as an index the schema check requires.

- `oidcsql.Store.Migrate` refuses, before executing any statement, when a
  table it would create already exists without the adapter's columns, such
  as an application table that shares the prefix; it previously added
  indexes to that table before the schema check failed.

- **BREAKING:** `(*oidcsql.Store).Migrate` no longer runs `v1.sql` and leaves
  existing tables alone. It applies the files from `Store.Migrations()` in
  order and records progress in `<prefix>schema_migrations`
  (`oidc_schema_migrations` by default), a version table laid out as
  golang-migrate's, so it creates and upgrades the schema and is meant for a
  deploy job with a context long enough for the DDL. A team that uses
  golang-migrate sets `x-migrations-table` to the same table and continues
  with `migrate up`, without `migrate force`. MySQL no longer needs
  `multiStatements=true` for `Migrate`. The advisory locks use
  golang-migrate's keys; behind pgbouncer use session pooling or a direct
  connection. On PostgreSQL the version table and the lock live in the first
  `search_path` schema, where the OP's tables should be. `Store.Schema()` and
  `v1.sql` remain as the reference for the complete current schema.
- **BREAKING:** `Migrate` refuses `WithTablePrefix("")`, because the version
  table would be `schema_migrations`, golang-migrate's default table. Apply
  `Store.Migrations()` with a migration tool for such a store.
- **BREAKING:** the errors `Migrate` returns when the database has the
  adapter's tables but no version table, or a version table is dirty, are new
  and begin `oidcsql: Migrate changed nothing`. They give the `INSERT INTO
  <prefix>schema_migrations` that records the release the schema is at, name
  the migrations to apply first, or give the `UPDATE` and `migrate force N` to
  run after checking a dirty version.

- Upgrade note for `Migrate`: a database created by an earlier `Migrate` or
  `Store.Schema()` is recorded at the current release on the first v1.5.0
  `Migrate` call, when its schema is complete. A deployment that skips v1.5.0
  and calls `Migrate` first on a later release records the release it was
  created at with that `INSERT` once.

- `MIGRATIONS.md` covers keeping the OP's migration history separate from
  the application's, and `store.UserPasswordHashUpdater` documents that
  rewritten hashes are argon2id.

- `op.New` now warns at construction when `feature.PKCE` is passed to
  `op.WithFeature`, which has no effect (PKCE for confidential clients is
  required unless `op.WithProfile(profile.OIDCCore)` is declared), and when
  `op.WithAllowLocalhostRedirectURIs` is set.

- The sentinel errors for missing required options now carry a remedy in
  their messages, and the missing-`LoginFlow` construction error wraps the
  new `op.ErrLoginFlowRequired`, so a caller can match it with `errors.Is`.

- Without `op.WithLogger`, the diagnostics `op.New` emits once at construction
  now go to `slog.Default()` instead of being discarded: the line naming the
  ID Token claim source, the missing optional store capabilities and the
  other configuration warnings.
  Request-time records are still discarded until a logger is set. A process
  that never configured a logger sees these lines on its default handler.

- The SQL adapter's schema check, run by `op.New` and `Store.ValidateSchema`,
  now also requires every column the reference DDL indexes to lead some index
  of its table, under any index name. A MySQL database upgraded by an earlier
  release's `Store.Migrate` never received its indexes, because MySQL declares
  them inside `CREATE TABLE`; such a database now fails at startup naming each
  table and column, and needs the index statements from the migration files.

- When every schema gap is something a later release added, the schema check
  closes with the release the database matches and the `migrate force <N>`
  number that brings a database golang-migrate does not track yet under its
  control.

- `op.New` refuses a `WithEncryptionKeyset` entry whose public key is also a
  signing key in `WithKeyset`. Signing and encryption keys were already
  documented as distinct; a configuration that reused one EC key for ES256
  signing and ECDH-ES decryption now fails at startup and needs a separate
  encryption key.

- Dynamic client registration rejects a `*_signed_response_alg` other than the
  OP's signing algorithm with `... is not supported (the OP signs with ES256)`
  (or `RS256`) instead of `... (ES256 only)`.

- The OP's own verification of its access tokens, of `id_token_hint` and of
  token-exchange subject tokens rejects a JWS whose header `alg` differs from
  the algorithm of the key it names. Tokens the OP issued are unaffected.

- The SQL adapter's schema check, at `op.New` and in `Store.ValidateSchema`,
  now requires every column the reference DDL declares on every table it
  checks. It used to check only the refresh-token table in full and, on the
  others, the columns a later release added, so a hand-made table missing an
  original column started and then failed its first request with a 500.
  Columns an embedder added are still allowed. When a table is missing, the
  error ends with one line saying how to create it.

- An invalid issuer is reported with the value and the rule it broke, such as
  `issuer "https://idp.example.com/": must not end with a trailing slash`.
  `errors.Is(err, op.ErrIssuerInvalid)` still matches.

- `op.New` checks, at construction, the schema of every store the
  configuration uses and fails naming the missing table. With the SQL
  adapter only the tables the configuration uses must exist: 13 for the
  default configuration, `users` is not needed with your own user store, and
  `authn_lockouts` is not needed with `op.WithAuthnLockoutStore`;
  `op/storeadapter/sql/schema/TABLES.md` lists the condition for each table.
  A database that holds all the tables is unaffected. A MySQL DSN without a
  default database makes every table look missing, so `op.New` now fails
  where only a `ValidateSchema` caller failed before. Calling `ValidateSchema`
  at startup is no longer needed; `Store.ValidateSchema` still validates all
  tables and suits a deploy gate or CI.

- **DynamoDB adapter: `op.New` checks the tables the configuration uses.**
  Each must exist and be active, match the key schema in
  `Store.TableDefinitions`, and carry every queried index in the active
  state. A missing table or index, or one still being created, now fails
  `op.New` by name instead of the first request that touches it. The check
  calls `DescribeTable`, so the OP's IAM policy needs `dynamodb:DescribeTable`
  on its tables. Tables the configuration does not use may stay
  unprovisioned.

- `Store.ValidateSchema` and the substores' `ValidateSchema` on MySQL fail
  when an identifier column's collation is not `utf8mb4_bin` or
  `utf8mb4_0900_bin`, naming the column and the migration file to apply. Its
  hints for a missing column or table name the migration file instead of a
  section of `MIGRATIONS.md`.

- The SQL of `op/storeadapter/sql/schema/MIGRATIONS.md` moved into the
  per-release files under `schema/migrations/<dialect>/`; the document now
  describes how to apply them.

- **BREAKING:** an option that takes a value is single-valued unless its
  documentation says it is additive. Passing it twice, or passing two options
  that set the same setting (`op.WithSubjectGenerator` and
  `op.WithPairwiseSubject`), makes `op.New` fail with `<Name> may be called at
  most once` or `<Name> conflicts with prior <Other>`. Before, most such
  options let the later call silently replace the earlier one, so a
  deployment-specific `op.WithKeyset`, `op.WithCookieKeys` or
  `op.WithIssuer` composed from several helpers could vanish. The options
  that already refused a repeat now report it in the same words.
  `op.WithEndpoints` may be repeated, but each path is single-valued, and so
  is each key of an `op.WithLocaleBundle` locale. To layer overrides on a shared
  base list, wrap the base in `op.WithDefaults` (see `Added`).
  `op.WithTokenExchangeGrant` still reports a repeat as
  `op.ErrTokenExchangeDuplicate`.

- `op.WithTrustedProxies` is additive: repeated calls accumulate CIDRs, as
  `op.WithTrustedProxyHosts` accumulates hosts. It used to keep only the
  last call's list.

- `op.New` refuses `op.WithAllowInsecureOutboundForDev(op.OutboundBackchannel)` unless the
  issuer is a development host: a loopback IP literal, `localhost`, or a name
  under `.localhost`, `.test`, `.invalid` or `.example`. It used to accept
  any issuer and only log a warning.

- SQL deployments must add two columns to `oidc_clients`,
  `previous_secret_hash` and `previous_secret_expires_at`, before upgrading;
  the statements per dialect are in `000006_v1.5.0.up.sql` under
  `op/storeadapter/sql/schema/migrations/`.
  `ValidateSchema` reports both as missing until they exist. A bring-your-own
  `store.ClientStore` that does not persist the new `store.Client` fields keeps
  working; it only cannot honour a previous secret.

- An RFC 7592 client update that clears or replaces the client's secret also
  drops its previous secret, so a rotation window cannot be revived by a later
  switch back.

- `totpkit.ErrCodeRejected` reads "code was not accepted" and now also covers
  a code `totpkit.Verify` finds wrong or already used; `errors.Is` comparisons
  are unaffected.

- Referrer-Policy: no-referrer on the page that submits a login or logout
  form makes the browser send `Origin: null`, which the same-origin check
  refuses. The Provider now logs a WARN naming the cause the first time it
  sees one, once per Provider.

- With the lockout store wired automatically, TOTP, email-OTP and
  recovery-code steps of deployments that did not set
  `op.WithAuthnLockoutStore` now share the cross-factor counter too: a
  locked subject is refused at `Begin`, the remaining-attempts hint is the
  smaller of the factor's and the shared count, and a successful second
  factor resets the shared count.

- `op.New` rejects a passkey step behind the built-in HTML interaction
  driver (including `interaction.TemplateOverlayDriver` passed by value or
  pointer) instead of logging a warning; no user could complete it.

- The SPA login shell served under `op.SPAUI` carries a default
  `Content-Security-Policy`
  (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`).

- When `op.WithTrustedProxies` is not configured, the first request
  carrying `X-Forwarded-For`, `X-Forwarded-Proto` or `X-Forwarded-Host`
  logs one warning per Provider that those headers are ignored. It goes to
  `slog.Default()` when no `op.WithLogger` is set.

- **BREAKING:** every member of the prompt JSON served on the SPA state
  route (`LoginMount/state/{uid}`) is snake_case. The envelope (`type`,
  `state_ref`, `csrf_token`) already was; the members inside `data` and
  `inputs` used to carry the Go field names. A custom SPA must read the new
  keys. Most are the field name in snake_case, with an initialism kept as
  one word. The ones easy to get wrong:

  | Go field | JSON key |
  |---|---|
  | `PasskeyPromptData.AllowCredentials` | `allow_credentials` |
  | `CaptchaPromptData.SiteKey` | `site_key` |
  | `ChooserPromptData.AddAccountURL` | `add_account_url` |
  | `ChooserAccount.SessionID` | `session_id` |
  | `ClientView.ClientID` | `client_id` |
  | `ClientView.LogoURL` | `logo_url` |
  | `ClientView.TosURI` | `tos_uri` |
  | `FieldSpec.MaxLen` / `MinLen` | `max_len` / `min_len` |

  `FieldSpec.Kind` (`kind`) is now a string, one of `text`, `password`,
  `otp_code`, `email` and `hidden`, instead of an integer. Byte fields
  (`challenge`, a credential's `id`) stay standard base64.

- A login in progress while the OP is upgraded has to start over. Its
  stored interaction state uses the old field encoding and no longer
  decodes.

- An interaction whose stored state cannot be decoded is answered like an
  expired one (404, start the login again) instead of with a 500.

- Rules whose `Then` is an `op.StepCaptcha` are evaluated before every
  other rule, whatever their position in `LoginFlow.Rules`. Rules of each
  kind keep their declared order among themselves.

- When an established session is reused, a rule's step counts as done if
  the session's `amr` already carries what that step records: `pwd` for a
  password, `otp` for TOTP, recovery codes and email OTP, `hwk` for a
  passkey (`hwk` or `swk` when the step does not require user
  verification). A `RuleAlways(op.StepTOTP{...})` flow no longer asks for
  TOTP on every SSO once the session holds it; a password-only session is
  still asked. The three `otp` factors stand in for each other, so a
  session created with email OTP satisfies a rule that names TOTP: the ID
  Token reports them with the same `amr` and level. An `op.StepOneOf`
  counts as done when any of its steps would. An `op.ExternalStep` (and an
  `op.StepCaptcha`) is never satisfied by the session and is asked again
  on every login. A relying party that needs a fresh factor sends
  `max_age` or `prompt=login`, or requests an essential `acr` above the
  session's level.

- An established session satisfies `acr_values`, and an essential `acr`
  claim, when the configured `op.ACRPolicy` accepts one of the requested
  values for the session's level. It used to require the session's `acr`
  to appear in the request verbatim, so a custom `op.ACRLevels` ladder
  re-authenticated on every request: with
  `op.ACRLevels{"urn:example:mfa": op.AAL2}`, an AAL2 session is now
  reused for `acr_values=urn:example:mfa`, and an AAL1 session still
  re-authenticates. A custom `op.ACRPolicy` has its `Satisfies` consulted
  for this decision, with the session's level and the steps the session
  stands in for as `completed`, and its `Resolve` receives the same
  `completed` when the response is served from the session. A policy
  whose `Satisfies` is loose lets sessions through to the same degree.

- An `op.StepOneOf` with `IfNoneEnrolled: op.UnenrolledSkip` no longer
  blocks SSO for a user enrolled in none of its steps: `prompt=none`
  returns a code instead of `interaction_required`. If the enrollment
  check fails, the step is treated as required.

- Without `op.WithUserStore`, the Provider reads claims from the
  `PrimaryPassword` store of the login flow's `Primary` (the store's
  `Users()` was the source before). To keep the old source, pass
  `op.WithUserStore(st.Users())`.

- Without `op.WithSessionDurabilityPosture`, the posture follows what the
  session store reports through `store.SessionDurabilityReporter`. SQL and
  DynamoDB deployments therefore label `bcl.no_sessions_for_subject` as
  durable where it used to be volatile. An explicit durable posture on a
  store that reports itself volatile makes `op.New` log a warning.

- `oidcsql.GCStats` gained fields, so a positional struct literal no longer
  compiles; code that only reads the returned value is unaffected.
  `Store.GC` sweeps more tables and each run takes longer.

- Collectors registered through `op.WithPrometheus` may be unregistered and
  registered again when `op.Reloadable` hands them to a new Provider.

- Example `29-passkey` signs in with a password or a passwordless passkey.

- `op.New` logs one INFO line, on the logger set with `op.WithLogger`, naming
  where ID Token and `/userinfo` claims are read from (`claim_source`:
  `WithUserStore` or `LoginFlow.Primary PrimaryPassword.Store`). It used to
  log only when an inferred `PrimaryPassword.Store` differed from `Users()`.

- Example `24-byo-userstore` wires the members table through
  `PrimaryPassword.Store` alone, as `53-production-sql` does, instead of also
  passing it to `op.WithUserStore`. Both examples build their claims with
  `store.StandardClaims` and set `op.WithLogger`.

- `op.New` refuses an `op.WithDiscoveryMetadata` `Extra` map that contains
  `prompt_values_supported`. The OP now publishes that member itself, so the
  key is controlled like the other protocol-defining metadata; drop it from
  `Extra`.

- **BREAKING:** `op.WithCustomGrant` naming
  `urn:ietf:params:oauth:grant-type:jwt-bearer` is refused by `op.New`, in
  either option order, whether or not `op.WithJWTBearerGrant` is set. The URN
  now belongs to the built-in grant like the other built-in grant types. An
  embedder that registered its own handler for it should move the trust and
  subject mapping to `op.WithJWTBearerGrant`.

- **BREAKING:** under `profile.FAPI2Baseline` and `profile.FAPI2MessageSigning`
  a client authentication assertion is accepted only when its `aud` is the
  issuer identifier as a single JSON string (FAPI 2.0 Security Profile
  §5.3.2.1). An array, the token endpoint URL and any other endpoint URL are
  refused with `invalid_client`, at every endpoint that authenticates the
  client. Every other profile keeps accepting the issuer or the endpoint URL.
  `profile.RequiresIssuerAssertionAudience` reports the rule, and
  `profile.FAPICIBA` is not covered by it.

- **BREAKING:** under `profile.FAPI2Baseline` and `profile.FAPI2MessageSigning`
  the refresh token grant does not rotate refresh tokens (FAPI 2.0 Security
  Profile §5.3.2.1). The response carries a new access token, and an ID token
  where one is due, but no `refresh_token`; the presented token stays valid
  until it expires or is revoked. Replay detection never fires, since no token
  is superseded, while revocation, grant revocation and logout still end the
  chain. DPoP binding of the refresh token is unchanged.
  `op.WithRefreshGracePeriod` has no window to set under these profiles, so
  `op.New` refuses it. The start-up profile audit record carries
  `refresh_rotation`. `profile.ForbidsRefreshTokenRotation` reports the rule;
  `profile.FAPICIBA` still rotates.

- **BREAKING:** the OP checks the `htu` of a DPoP proof against the endpoint
  URL it advertises in discovery (issuer origin, mount prefix, endpoint path),
  or against its `mtls_endpoint_aliases` URL where one is configured, instead
  of a URL rebuilt from the request. This covers the token, pushed
  authorization, userinfo, CIBA, device authorization and Shared Signals
  management endpoints, and it no longer depends on `op.WithTrustedProxies`.
  A client that signed a different URL, such as an internal address behind a
  proxy, is refused in every profile. The URL comparison itself is unchanged
  (case, default ports, query and fragment). The resource-server helpers that
  guard an embedder's own paths still use the request URL.

- **BREAKING:** `op.WithMTLSProxy` and `op.WithMTLSRootCAs` without
  `feature.MTLS` are an `op.New` error. They used to log a warning and leave
  tokens as plain bearer tokens.

- **BREAKING:** `op.WithMTLSProxy` takes one `op.MTLSProxy{HeaderName,
  TrustedProxies}`. An empty `TrustedProxies` uses the CIDRs of
  `op.WithTrustedProxies`, and `op.New` refuses the option when both are
  empty. The effective value is read back with `(*op.Provider).MTLSProxy()`,
  which replaces the package function `op.MTLSProxyConfig`; its
  `TrustedProxies` holds the CIDRs after the fallback. `op/rs` follows:
  `rs.Config.MTLSProxy` is an `*op.MTLSProxy`.

- **BREAKING:** `op.New` refuses `feature.MTLS` with `op.WithDynamicRegistration`
  and `op.WithMTLSProxy` when `op.WithMTLSRootCAs` is not set, because a
  client could register `tls_client_auth` and a forwarded certificate is
  trusted only after chain verification against those roots. A static
  `tls_client_auth` client behind `op.WithMTLSProxy` needs the roots as well.

- The authentication method errors of a FAPI profile name the profile and the
  static client types that fit (`op.PrivateKeyJWTClient`, and with
  `feature.MTLS` `op.TLSClientAuthClient` or `op.SelfSignedTLSClientAuthClient`).
  Profile validation messages spell a feature as `feature.DPoP` rather than
  `dpop`.

- **BREAKING:** options that did one job under several names are folded.
  Each old name is listed with its replacement under `Removed`.
  - `op.WithAllowPrivateNetwork(targets ...op.OutboundTarget)` replaces six
    options, `op.WithAllowInsecureOutboundForDev(targets ...op.OutboundTarget)`
    replaces two, and `op.WithBackchannelLogout(op.BackchannelLogout{...})`
    replaces three. An empty or unknown target list is an `op.New` error;
    repeated calls add up.
  - `op.WithGrantManagement` takes an `op.GrantManagement` and
    `op.WithSupportedEncryptionAlgs` an `op.EncryptionAlgs`, in place of two
    positional arguments.
  - `op.WithPARLifetime` is `op.WithPARTTL`, matching the other lifetimes
    (`op.WithDeviceCodeExpiry` becomes `DeviceCodeGrant.TTL`, above).
  - `op.WithClaimsParameterSupported(bool)` is `op.WithClaimsParameterDisabled()`.
  - `op.WithAllowLocalhostLoopback` splits into
    `op.WithAllowLocalhostRedirectURIs()` for native-app redirect URIs, which a
    production deployment may need, and `op.WithAllowLocalhostIssuerForDev()`,
    which `op.New` refuses unless the issuer is an `http` URL on `localhost`.

- **BREAKING:** `op.Resolver` is renamed `op.LocaleResolver`, so the name says
  what it resolves.

- The login-flow, risk, captcha, AAL and login-attempt contract types
  (`op.Authenticator`, `op.BeginInput`, `op.RiskAssessor`, `op.RiskInput`,
  `op.CaptchaVerifier`, `op.LoginAttempt`, `op.AAL` and the types around them)
  are declared in the new package `op/authn`, and the CIBA hint types in
  `op/ciba`. Package `op` re-exports each as an alias, so the two spellings are
  one type and existing code compiles unchanged; godoc now shows the fields
  and methods under the `op/authn` page.

- `oidcsql.WithNaming` accepts the key `schema_migrations`, so the version table
  `Store.Migrate` records in can be renamed together with the other tables.
  With `oidcsql.WithNaming` replacing every name, no `oidc_schema_migrations`
  table is left behind.

- A stored password hash that is neither argon2id nor claimed by a configured
  scheme logs one WARN per process that names `PrimaryPassword.LegacySchemes`.
  The log carries neither the user nor the hash, and the login fails as
  before. A table of bcrypt hashes needs
  `LegacySchemes: []op.PasswordHashScheme{op.BcryptHashScheme()}`.

- The option index in `op/doc.go` is checked by a test against the exported
  `op.With*` constructors.

### Added

- `op.WithUI` selects how the OP renders the sign-in, consent and account
  chooser prompts, taking exactly one of `op.HTMLUI`, `op.SPAUI` or
  `op.DriverUI`; without it the built-in HTML pages render, as `op.HTMLUI{}`
  does. `op.HTMLUI{Login, Consent, Chooser}` replaces any built-in page with an
  `op.PageTemplate`, and a page left empty keeps the built-in markup. The
  `Login` page renders every sign-in prompt other than consent, the account
  chooser and passkey: password, TOTP, email OTP, recovery code, factor choice,
  captcha, custom steps and `op.WithInteractions` prompts, with
  `interaction.LoginTemplateData`; `TemplateOverlayDriver` gains
  `LoginTemplate` and `LoginCSP`. `op.DriverUI` takes an embedder
  `interaction.Driver`, and `op.New` checks a hand-composed
  `TemplateOverlayDriver`'s `Inner` and policies. `examples/37-custom-login-ui`
  shows a login template.

- The SQL adapter's version table `<prefix>schema_migrations`, written by
  `Store.Migrate`. Its columns and primary key match golang-migrate's version
  table for each dialect, so `x-migrations-table` can point at it.

- `Provider.ForgetSubject` erases an end user: it revokes the subject's
  grants and tokens as `RevokeSubject` does, then deletes the browser
  sessions, the sign-in lockout record and the passkey, TOTP, recovery-code
  and email-OTP records. It refuses to run while a configured user store
  still resolves the subject, so the lookup must return `store.ErrNotFound`
  first. The user record itself and a relying party's own copy are not
  touched, and no Back-Channel Logout is sent.

- `store.SessionSubjectDeleter` (`DeleteBySubject`) and
  `store.AuthnLockoutDeleter` (`Delete`) are optional extensions of the
  session and lockout stores that `ForgetSubject` calls. They are checked at
  that call, before anything is deleted; a bring-your-own store that never
  calls `ForgetSubject` need not implement them. The bundled adapters do, and
  `op/store/contract` covers both.

- `op.ErrAuthorizationCodeGrantRequired` is the sentinel `op.New` wraps when a
  browser sign-in option is set without the `authorization_code` grant; match
  it with `errors.Is`.

- `profile.OIDCCore` declares the OpenID Connect Core 1.0 shape explicitly:
  PKCE stays optional for confidential clients, for relying parties that
  cannot send it and for the OpenID Connect Basic certification plan.

- The composite adapter routes `store.AuthnLockoutProvider` through a new
  `AuthnLockouts` kind. Unrouted, it follows `WithDefault`, then the
  `Clients` backend, like the Shared Signals kinds.

- `oidcsql.WithTablePrefix` prefixes every table the SQL adapter creates and
  queries, mirroring the DynamoDB adapter's option, so the OP's tables can
  sit beside an application's in one schema.

- `profile.OAuth21` names the OAuth 2.1 profile: PKCE on every
  authorization-code request, and the profile an OP runs when it declares
  none. Its `String()` is `oauth21`.

- `store.AuthnLockoutProvider`, the optional interface a store implements to
  expose its lockout store (`AuthnLockouts() store.AuthnLockoutStore`), and the
  sentinels `op.ErrAuthnLockoutStoreRequired` and `op.ErrLoginFlowRequired`.

- The `op` package documentation has an "Option groups" section that sorts the
  options by purpose.

- `op.WithSigningAlgorithm` selects the one algorithm the OP signs every token
  with: `op.AlgES256` (the default) or `op.AlgRS256`. With RS256 the active
  `Keyset` entry must be an RSA key of 2048 bits or more, discovery advertises
  `RS256` in its four issuing alg lists, and dynamic registration defaults
  `id_token_signed_response_alg` to `RS256`. There is no per-client choice.
  RS256 is refused together with any FAPI profile. A key of the other type may
  stay in the `Keyset` with `NotAfter` while the OP switches algorithms, so
  tokens issued before the switch keep verifying. The `startup.profile` audit
  event records `signing_alg`.

- `op.LoadSigningKey` and `op.LoadKeyset` read RSA keys: PKCS#1 and PKCS#8
  PEM and private RSA JWKs. An omitted `kid` is the RFC 7638 thumbprint.

- `testkit.WithSigningAlgorithm` builds a test provider that signs with RS256,
  and `testkit.SignedJWT` signs with either algorithm.

- `audit.RedirectURIMismatch` is emitted when `/authorize` receives an
  unregistered `redirect_uri` and when the token endpoint receives one that
  differs from the authorization request, with `endpoint` and the presented
  `redirect_uri` in its extras. `audit.PKCEViolation` is emitted when a
  `code_verifier` fails at the token endpoint, with a `reason`. Both were
  reserved vocabulary the OP never emitted. The wire responses are unchanged.

- `store.SchemaValidator` is an optional interface for a store that can
  check its own schema. `op.New` calls it on every store the configuration
  uses, so a bring-your-own store that implements it gets the same
  construction-time check as the SQL adapter.

- `oidcdynamo.Store.ValidateSchema` checks every table in
  `Store.TableDefinitions` (presence, status, key schema, secondary indexes)
  for a deploy gate or CI, and each DynamoDB substore implements
  `store.SchemaValidator` for its own tables.

- `(*oidcsql.Store).Migrations()` returns the configured dialect's
  per-release migration files as an `fs.FS` with any `WithNaming` overrides
  applied. The files under `op/storeadapter/sql/schema/migrations/<dialect>/`
  (`000001_v1.0.0` to `000006_v1.5.0`) follow golang-migrate's naming, so its
  `iofs` source reads them directly and Atlas reads them after
  `atlas migrate hash`. golang-migrate's MySQL driver needs
  `multiStatements=true` in the DSN. A database created before adopting the
  files is first recorded at the last release it applied (`migrate force N`).

- `op.LoginFlow.Registration` makes a request carrying `prompt=create`
  (OpenID Connect Initiating User Registration, 1.0) start at an account
  creation step instead of `Primary`. It must be an `op.ExternalStep` with
  `CountFailures` unset and a `KindLabel` that no other step uses. The step
  runs whether or not a session exists, receives no inherited subject, and
  binds the subject it creates; rules, consent and code issuance then proceed
  as after `Primary`, and the ID Token carries the new subject, the
  registration's `auth_time` and the step's `AMR()`. Without `Registration`,
  `prompt=create` is still refused with `invalid_request`, and `create`
  combined with any other `prompt` value is refused. `interaction.PromptCreate`
  is the value.

- The discovery document carries `prompt_values_supported`: `none`, `login`,
  `consent` and `select_account`, plus `create` when `LoginFlow.Registration`
  is set.

- `store.StandardClaims` is the typed form of the OpenID Connect Core §5.1
  standard claims, with `store.Address` for the address claim. Its `Map()`
  returns a `User.Claims` map that leaves unset fields out, releases
  `email_verified` and `phone_number_verified` only alongside the value they
  qualify, and gives every claim the JSON type the specification fixes.

- `op.WithDefaults(opts...)` marks options as defaults: a single-valued option
  inside it gives way when an option outside it sets the same setting,
  whatever their order, while additive and flag options inside it apply as
  usual.

- An `interaction.Prompt` shown again after a rejected submission carries
  `error` (`interaction.PromptError`, with `Code` and `Message`) on the SPA
  wire. `interaction.PromptErrorCredentialsRejected` is the code for a
  rejected credential, and `interaction.PromptErrorMessageKey` returns the
  i18n catalogue key of a code. `interaction.FieldSpec.LabelText` and
  `interaction.FactorOption.LabelText` (`label_text`) carry the label
  resolved in the prompt's locale. The built-in HTML driver renders the
  notice as an alert.

- `op.LogoutUI` and `op.WithLogoutUI` replace the RP-Initiated Logout
  confirmation and signed-out pages with `html/template` templates, executed
  with `interaction.LogoutConfirmTemplateData` and
  `interaction.LogoutSignedOutTemplateData`. The confirmation template must
  render every `interaction.HiddenField` of `Fields` inside its form;
  `op.New` rejects one that does not. Applies in every `op.WithUI` mode.

- Client secret rotation overlap. `op.ConfidentialClient.PreviousSecret`
  (or `PreviousSecretHash`) with `PreviousSecretExpiresAt` keeps the
  outgoing secret valid until the expiry, so callers can switch over without
  an outage. `store.Client.PreviousSecretHash` and
  `store.Client.PreviousSecretExpiresAt` hold it, and `op.SyncStaticClients`
  carries the previous hash across a rotation. Authentication with the
  previous secret emits `audit.ClientAuthnPreviousSecret`
  (`client_authn.previous_secret`) so operators can find clients that have
  not switched.

- `op.WithIDTokenScopeClaims` writes the claims of the listed scopes
  (`profile`, `email`, `address`, `phone`, or a custom scope with claims)
  into the ID Token of the `authorization_code`, `refresh_token`,
  `device_code` and CIBA grants. This deliberately departs from OIDC Core
  1.0 section 5.4 so a single-page application whose access token is
  audience-bound to a resource server can read its profile; it enlarges the
  ID Token. `op.New` rejects `openid`, `offline_access`, unregistered names,
  a custom scope releasing a reserved ID Token claim, an empty list and a
  second call.

- `totpkit.Verify` re-checks a confirmed TOTP code outside the login flow,
  for example before replacing or removing the factor. It shares replay and
  failure accounting with the login step and returns `totpkit.ErrLocked`,
  `totpkit.ErrNotEnrolled`, `totpkit.ErrStoreRequired`,
  `totpkit.ErrCodecRequired` or `totpkit.ErrCodeRejected`.

- `op.ACRLevels`, an `op.ACRPolicy` that maps deployment-specific `acr`
  values to an `op.AAL`.
- `op.ErrFactorRetry` and `op.ErrFactorAbort`, so an `op.ExternalStep`
  authenticator can report a rejected credential (counted, prompt shown
  again) or a user-caused terminal failure (4xx). Any other error remains a
  server error.
- `audit.LockoutEngaged` (`lockout.engaged`), emitted once with the
  subject as ActorID when a failed attempt newly locks the account.
- `SPAUI.ContentSecurityPolicy`, validated with the same rules as the
  consent and chooser page policies.

- The login and interaction surface graduates out of its experimental
  marker and is covered by the SemVer promise from this release:
  `op.LoginFlow`, `op.WithLoginFlow`, `op.WithInteractions`,
  `op.WithLoginAttemptObserver`, `op.WithUI` with `op.HTMLUI`, `op.SPAUI`,
  `op.DriverUI` and `op.PageTemplate`, the whole `op/interaction` package, and the DynamoDB
  storage adapter (`op/storeadapter/dynamodb`, its package and `Store`).
  Grant Management (`op.GrantManagement`, `op.GrantManagementAction`,
  `op.WithGrantManagement`), ID-JAG, Client ID Metadata Documents and the RISC
  account events stay experimental: they follow IETF drafts whose wire format
  may still change.

- `op.StepOneOf` asks for any one of several steps. Only the steps the
  user is enrolled in are offered; with two or more the user picks one
  through the new `auth.choose_factor` prompt
  (`interaction.PromptTypeChooseFactor`, `interaction.FactorChoicePromptData`,
  submitted in `interaction.FactorChoiceField`), and with one it runs
  directly. `IfNoneEnrolled` decides what happens when none is enrolled:
  `op.UnenrolledDeny` (the zero value) ends the attempt with a 4xx,
  `op.UnenrolledSkip` passes over the step without raising the level. An
  `op.ExternalStep` whose authenticator implements `op.EnrollmentChecker`
  reports its own enrollment; otherwise it counts as enrolled. The HTML
  driver renders the choice as a plain form.

- `PrimaryPassword.LegacySchemes` accepts password hashes that are not
  argon2id, through an `op.PasswordHashScheme` such as
  `op.BcryptHashScheme()` (`$2a$`, `$2b$`, `$2y$`). After a successful
  login against a legacy hash, the hash is rewritten as argon2id if the
  user store implements the new optional `store.UserPasswordHashUpdater`;
  a failed rewrite is logged and the login still succeeds. The in-memory,
  SQL and DynamoDB adapters implement it. With a composite store, pass the
  user backend's `UserPasswords()` as `PrimaryPassword.Store`; a store
  without the updater leaves the legacy hash in use. Legacy hashes go
  through the same lockout as argon2id ones. Three limits:
  - bcrypt reads only the first 72 bytes, so a longer password never
    matches. A user whose password the previous system truncated to 72
    bytes before hashing cannot log in and needs a password reset.
  - A bcrypt hash stored with a cost above 15 is refused without running
    bcrypt, so one imported row cannot make a login attempt cost minutes
    of CPU. Such a user needs a password reset.
  - Until a legacy hash is rewritten, verifying it takes a different time
    from an argon2id check.

- An `op.PrimaryPasskey` placed in `LoginFlow.Primary` (or in an
  `op.StepOneOf` there) runs a passwordless login with a discoverable
  credential: the user is identified by the credential, whose user handle
  must match the stored subject. It must set `RequireUserVerification`,
  or `op.New` fails. The login reports AAL2 and `amr` `["hwk"]`.

- `ExternalStep.CountFailures` puts a custom step under the cross-factor
  lockout: a locked subject is refused before `Begin`, an
  `op.ErrFactorRetry` counts one failure, and a completed step resets the
  count. `op.New` rejects it at `LoginFlow.Primary`, where no subject is
  known yet.

- `LoginContext.AAL` and `LoginContext.SessionReused`, and
  `LoginContext.Identity.AuthenticationContext` is now filled (`amr`,
  `acr`, and `auth_time` when a session is reused). Rule predicates and an
  `op.ACRPolicy`'s `Resolve` see the same values.

- `audit.StepBeginFailed` (`login.step_begin_failed`), emitted once when
  a login step cannot begin, with `step_kind` and a `reason` of
  `not_enrolled`, `aborted`, `locked`, `not_enrolled_skipped` or `error`.

- `op/rs`, a verifier and `net/http` middleware for resource servers. It
  checks RFC 9068 JWT access tokens against the issuer's JWKS, opaque
  tokens through introspection, and DPoP and mTLS sender constraints, and
  answers with RFC 6750 / RFC 9449 / RFC 9470 `WWW-Authenticate`
  challenges. `RequireScope`, `RequireACR` and `RequireMaxAge` add
  per-route requirements.

- `(*op.Provider).Routes`, the request patterns the Provider registered,
  so each can be mounted on the embedder's own router.

- `DefaultMaxAge`, `RequireAuthTime` and `DefaultACRValues` on
  `op.PublicClient`, `op.ConfidentialClient` and `op.PrivateKeyJWTClient`,
  with the same meaning as the dynamic-registration metadata. `op.New`
  rejects a negative `DefaultMaxAge` and a default `acr` value that is not
  advertised.

- `op.LoadSigningKey`, `op.LoadKeyset` and `op.LoadSymmetricKeys` read
  signing keys and symmetric keys from files, so key material need not be
  built in code.

- `op.Reloadable` (`op.NewReloadable`, `(*op.Reloadable).Reload`) swaps in a
  Provider built from new options without restarting the process. It hands
  the Prometheus collectors over to the new Provider and drains the
  outgoing one. `op.ErrReloadIncompatible` reports options that cannot
  replace the running ones: a changed issuer or route set, a cookie key list
  or keyset without the running active key (the same `KeyID` with a different
  key counts as missing), a missing MFA encryption key the running
  configuration holds through `op.WithMFAEncryptionKeys` or a `StepTOTP`, or
  a `op.WithDPoPNonceSource` that is not the same instance. The current
  Provider keeps serving; retire an MFA key by restarting once every TOTP
  record is re-sealed.

- `op.SyncStaticClients` inserts or updates static clients in a store from
  a list of seeds, for use from a deploy job or an admin command. It never
  deletes a client and never touches one that is not static. When `op.New`
  refuses a static seed that differs from the stored client, the error names
  the differing fields and points at `op.SyncStaticClients`;
  `store.StaticClientDifferences` lists those fields for a custom backend.

- `cmd/op-client-secret` generates a client secret and its stored hash, or
  an Argon2id hash for a plaintext read from standard input.

- `oidcsql.Store.GC` also sweeps access tokens, opaque access tokens, grant
  revocations and consumed JTIs; the new `GCStats` fields report the counts.

- `oidcsql.Store.ValidateSchema` checks that the database schema matches
  what the adapter expects, without migrating. One error lists every missing
  table and column, and a missing column's line names the migration file that
  adds it.

- `oidcsql.Store.RunGC` sweeps at startup and then on an interval until its
  context ends, reporting each sweep's `GCStats` to a callback. It blocks on
  the caller's goroutine, so the embedder still decides which replica sweeps.

- `op/storeadapter/sql/schema/TABLES.md` lists every adapter table with its
  `WithNaming` key, what it holds, the option or login step that makes the OP
  use it, and its columns, generated from the adapter source. `op.New` checks
  only the tables the configuration uses, so `oidc_users` is not needed when
  users come from your own `store.UserStore`.

- `op/storeadapter/sql/schema/MIGRATIONS.md` describes how to apply the
  per-release files in `schema/migrations/<dialect>/`. An existing database
  takes every file after the release that created it, in order.

- `store.SessionDurabilityReporter`, an optional interface a session store
  implements to report whether its sessions survive a restart.

- Examples `36-resource-server`, which protects an API with `op/rs` and
  mounts the OP route by route, and `53-production-sql`, which wires a SQL
  deployment with key files, reload, GC, a schema check, static-client
  sync and bcrypt users.

- `op.WithJWTBearerGrant` enables the RFC 7523 JWT bearer authorization grant
  (`urn:ietf:params:oauth:grant-type:jwt-bearer`, `grant.JWTBearer`). The
  embedder declares each trusted assertion issuer in an `op.AssertionIssuer`
  (an exact `Issuer`, a static `JWKS` or an https `JWKSURI`, and the
  `AllowedClients` that may redeem its assertions) and an
  `op.JWTBearerGrant.ResolveSubject` callback that maps the verified
  `op.AssertionSubject` onto a local account, returning
  `op.ErrUnknownAssertionSubject` for one that is not provisioned. Assertions
  are verified for issuer, `typ`, signature, `aud` (the issuer or the token
  endpoint URL), `exp` (at most five minutes ahead, 60 seconds of leeway),
  `nbf` and a single-use `jti`. A client authenticating with `none` or
  missing from the issuer's `AllowedClients` is refused with
  `unauthorized_client`; a refused assertion is `invalid_grant`, an
  unprovisioned subject `access_denied`, and a transient failure of the
  issuer's key source 503. The access token carries `cnf` for a DPoP or
  mutual-TLS request; no refresh token or ID Token is issued. Refusals are
  recorded as `jwt_bearer.rejected` with the failing stage as the reason, and
  grants as `jwt_bearer.granted`. `op.New` refuses an incomplete
  configuration, an issuer equal to the OP issuer, a plain-http `JWKSURI` and
  `op.WithGrants(grant.JWTBearer)` without `op.WithJWTBearerGrant`. A
  multi-node deployment must share the store's `ConsumedJTIStore`, or an
  assertion can be replayed on another node until it expires.

- Shared Signals transmitter (OpenID Shared Signals Framework 1.0, with CAEP
  session-revoked and credential-change events), enabled with
  `op.WithSharedSignals`. A receiver is an OAuth client of the OP that obtains
  an access token with `ssf.read` or `ssf.manage` through client_credentials
  and manages one stream through `/ssf/streams`, `/ssf/status` and
  `/ssf/verify`; the metadata is served at `/.well-known/ssf-configuration`
  (with the issuer path appended for an issuer that has one). Security Event
  Tokens (RFC 8417) are signed with the OP's JWKS key and delivered by push
  (RFC 8935) with retries at 1 minute, 5 minutes, 25 minutes and 2 hours, or by
  poll (RFC 8936), including long poll. The OP reports RP-Initiated Logout as
  session-revoked, and `Provider.EmitSecurityEvent` reports credential
  changes and the other supported events; both go to the receivers whose client
  holds a grant for the subject. `op.WithAllowPrivateNetwork(op.OutboundSharedSignals)` and
  `op.WithAllowInsecureOutboundForDev(op.OutboundSharedSignals)` relax the push destination
  checks. A user-delegated token carrying an `ssf.*` scope is refused, and a
  PATCH that moves a push stream to a new `endpoint_url` must supply its
  `authorization_header` again. Persistence is the optional
  `store.SharedSignalsStore`, implemented by the in-memory, composite, SQL,
  Redis and DynamoDB adapters and covered by `contract.RunSSF`; its streams and
  events must share one backend, since a stream change moves the queued events
  in the same operation. Push delivery takes at most four SETs per stream
  in each claim and keeps one push in flight per stream, so a slow or stalled
  receiver does not delay the others. A claim's cost follows the batch size
  and the number of streams with queued push events, never a stream's
  backlog, and concurrent changes to one stream leave every queued event
  matching the stream's final state. `op.New` refuses the feature on a store without it. The
  SQL adapter's v1.5.0 schema adds the `ssf_streams` and `ssf_events` tables,
  which `ValidateSchema` requires whether or not the feature is on; see the
  SQL migrations. `Provider.RevokeSubject` now emits session-revoked when the
  feature is on. The CAEP Interoperability Profile's RS256 signing requirement
  (section 2.6) is met only by an OP configured with
  `op.WithSigningAlgorithm(op.AlgRS256)`.
- `rs.IntrospectionConfig` authenticates to an OP running a FAPI 2.0
  profile. Exactly one of `ClientSecret` (client_secret_basic), `PrivateKey`
  with `KeyID` (private_key_jwt; the assertion's `aud` is the issuer) or
  `TLSCertificate` (tls_client_auth and self_signed_tls_client_auth, sent to
  the discovered `mtls_endpoint_aliases.introspection_endpoint` when
  `Endpoint` is empty) is set, and `rs.New` refuses none or several. The
  verifier asks for RFC 9701 JWT introspection responses and verifies their
  signature, `typ`, `iss` and `aud` against the issuer's JWK Set; JSON
  responses are still accepted. Under FAPI 2.0 Message Signing the OP answers
  only in the JWT form, which `rs` could not read before.
- `MIGRATIONS.md` opens with a one-line-per-release upgrade checklist.
- Examples: `38-native-app` (public client, PKCE, loopback `127.0.0.1`
  redirect), `54-fapi2-message-signing` (PAR with a signed request object,
  JARM, DPoP with the nonce challenge) and `55-mtls-proxy` (a TLS-terminating
  proxy forwarding the client certificate, `tls_client_auth` and
  certificate-bound access tokens).
- When `op.WithLogger` is set, `op.New` logs one INFO line naming the optional
  store capabilities the configuration would use and the store does not
  implement, such as `store.IssuanceRevocationChecker` or, with dynamic
  registration, `store.RevokeByClient`. Each has a fallback; the line makes a
  capability hidden by a hand-written wrapper around a bundled store visible.

- `tls_client_auth` and `self_signed_tls_client_auth` (RFC 8705 §2) are
  supported with `feature.MTLS` at every endpoint that authenticates a client:
  token, pushed authorization, introspection, revocation, CIBA backchannel
  authentication and device authorization. The certificate that authenticated
  the client also binds the access token (`cnf.x5t#S256`).
  - `tls_client_auth` accepts a certificate only after chain verification:
    `r.TLS.VerifiedChains` on a direct connection, or `op.WithMTLSRootCAs`
    for a certificate forwarded through `op.WithMTLSProxy`. The client
    registers exactly one of `tls_client_auth_subject_dn`,
    `tls_client_auth_san_dns`, `tls_client_auth_san_uri`,
    `tls_client_auth_san_ip` and `tls_client_auth_san_email`.
  - `self_signed_tls_client_auth` matches the certificate's public key against
    the client's JWKS or `jwks_uri`. It needs no chain, and such a client is
    exempt from `op.WithMTLSRootCAs`.
  - Static clients: `op.TLSClientAuthClient{SubjectDN, SANDNS, SANURI, SANIP,
    SANEmail}` takes exactly one matcher, and
    `op.SelfSignedTLSClientAuthClient{JWKS | JWKSURI}` exactly one key source.
  - Dynamic registration and RFC 7592 accept and return the five matcher
    members, and `op.ClientMetadata` carries them to a `ValidateMetadata` hook.
  - Discovery lists both methods in `token_endpoint_auth_methods_supported`
    and the introspection and revocation lists when `feature.MTLS` is on.
  - `store.Client` gains `TLSClientAuthSubjectDN`, `TLSClientAuthSANDNS`,
    `TLSClientAuthSANURI`, `TLSClientAuthSANIP` and `TLSClientAuthSANEmail`.
    The in-memory, composite, DynamoDB and SQL adapters persist them, the SQL
    adapter in five columns added by migration `000006`, and
    `op/store/contract` covers them.
  - `profile.FAPI2Baseline`, `profile.FAPI2MessageSigning` and
    `profile.FAPICIBA` allow both methods next to `private_key_jwt`; the
    `profile.AllowedClientAuthMethods` returns all three.

- `op.PrivateKeyJWTClient.JWKSURI` registers a static client by `jwks_uri`.
  Exactly one of `JWKS` and `JWKSURI` is required. The fetch goes through the
  same path as a registered client's `jwks_uri`: the private-network deny-list
  (`op.WithAllowPrivateNetwork(op.OutboundJWKS)`) and
  `op.WithJWKSHTTPTransport`.

- `Store.DPoPNonceSource` in `op/storeadapter/redis` returns an
  `op.DPoPNonceSource` whose nonces are shared by every replica that uses the
  same key prefix and rotate on the interval given. It follows the adapter's
  TLS and authentication requirements.

- `op-schema export` (`op/storeadapter/sql/cmd/op-schema`) writes the SQL
  adapter's migrations as files for a migration tool, without a database
  connection:
  `go run github.com/libraz/go-oidc-provider/op/storeadapter/sql/cmd/op-schema export --dialect postgres --format goose --out db/migrations`.
  `--format` is `golang-migrate`, `goose` or `flyway`, and `--prefix` follows
  `oidcsql.WithTablePrefix` and `--naming key=name`, repeatable, follows
  `oidcsql.WithNaming`. The files hold what `Store.Migrations()` returns
  for that dialect and prefix, with the tool's file names and header.

- `op/authn` and `op/ciba`, the packages named under `Changed` that hold the
  login-flow and CIBA contract types.

- `profile.RequiresIssuerAssertionAudience` and
  `profile.ForbidsRefreshTokenRotation`, the two predicates behind the FAPI 2.0
  behaviour above.

### Experimental

These follow an IETF draft whose wire format may still change, and are not
covered by the SemVer promise.

- Identity Assertion JWT Authorization Grant
  (draft-ietf-oauth-identity-assertion-authz-grant-06, the ID-JAG profile).
  As a resource authorization server, an `op.AssertionIssuer` with
  `Profile: op.AssertionProfileIDJAG` redeems an ID-JAG through the JWT bearer
  grant: `typ` `oauth-id-jag+jwt`, `aud` exactly the OP issuer, a `client_id`
  naming the authenticated client, requested scopes inside the `scope` claim,
  `resource` values registered for the client, and a `cnf` that matches the
  DPoP key or client certificate presented. A `tenant` claim is refused. The
  discovery document then carries `authorization_grant_profiles_supported`.

- `op.WithIDJAGIssuance` makes the OP an identity provider that issues an
  ID-JAG in exchange for one of its own ID Tokens (RFC 8693 token exchange
  with `requested_token_type` `urn:ietf:params:oauth:token-type:id-jag`). An
  `op.IDJAGIssuancePolicy` decides per request, returning the client's
  identifier at the audience server, the scope, the resource values and an
  optional email in an `op.IDJAGDecision`, or `op.ErrIDJAGUnknownAudience` /
  `op.ErrIDJAGDenied`. The assertion is signed with the OP's signing
  algorithm, lives at most five minutes, and is returned with `token_type`
  `N_A` and no refresh token. The
  scope and resource are those of the audience server and are not checked
  against the calling client's registration. The discovery document carries
  `identity_chaining_requested_token_types_supported`. A client registered for
  pairwise subjects cannot obtain one. A resource server that implements only
  the draft's RS256 baseline needs an OP configured with
  `op.WithSigningAlgorithm(op.AlgRS256)`.

- Client ID metadata documents
  (draft-ietf-oauth-client-id-metadata-document-02), enabled with
  `op.WithClientIDMetadataDocuments`. A client presents an https URL as its
  `client_id`; the OP fetches the JSON document at that URL, validates it with
  the dynamic-registration rules and serves the client without registering it.
  This is the registration route the Model Context Protocol authorization
  specification recommends, so an MCP client works with no pre-registration and
  no dynamic registration. Discovery then carries
  `client_id_metadata_document_supported`. The client may use the
  authorization code and refresh token grants, authenticating with `none` or
  `private_key_jwt`; secret-based methods and mutual TLS are refused.
  - URL: the `client_id` must be https, have a path other than `/`, and carry
    no query, fragment, userinfo or dot segment; the host must be ASCII and the
    whole URL at most 255 bytes. Anything else is an unknown client and is not
    fetched.
  - Fetch: one GET, no redirects, status 200 only, `application/json` or
    `application/*+json`, a 5 KiB body limit and a 5 second timeout. Private,
    loopback, link-local and cloud metadata addresses are refused when the
    connection is made. Unknown members are ignored; `redirect_uris` is
    required and one invalid entry rejects the document, except that `http`
    loopback hosts including `localhost` are accepted. A registered client
    with the same `client_id` always wins.
  - Cache: the lifetime follows `Cache-Control: max-age` (else `Expires`),
    clamped to between one minute and 24 hours; `no-store` uses the minimum.
    A failed or invalid document is remembered for five seconds, and
    concurrent requests for one `client_id` share a single fetch. The cache
    key is the exact `client_id` string.
  - `ClientIDMetadataDocuments.Allow` is called with the URL on every
    resolution, cache hits included, and a `false` result makes the client
    unknown. The `cimd.fetched`, `cimd.fetch_failed` and `cimd.client_denied`
    audit events record the outcome; the failure reason is not returned to the
    caller.
  - Consent: a document client is never first-party (`op.New` rejects its URL
    in `op.WithFirstPartyClients`). The consent screen shows the document host
    and the host of the requested `redirect_uri`, and warns when that
    `redirect_uri` is a loopback address. The client's `logo_uri` is not
    shown. `interaction.ClientView` gains `MetadataDocumentHost`,
    `RedirectHost` and `RedirectLoopback`.
  - PKCE is required whichever authentication method the client uses.
  - A client requesting `resource` can obtain access tokens for the resources
    declared with `op.WithProtectedResources`, so the OP and the MCP server it
    protects are served from one deployment.
  - `op.WithAllowPrivateNetwork(op.OutboundClientIDMetadata)` admits `http` and private
    addresses for development and tests only. `op.New` refuses the feature
    together with a FAPI profile.

- RISC account events through `Provider.EmitSecurityEvent`:
  `op.AccountDisabled`, `op.AccountEnabled`, `op.AccountPurged` and
  `op.CredentialCompromise`. The public RISC text is still marked as a draft,
  so these four event types are outside the SemVer promise.

### Fixed

- On DynamoDB, revoking a grant, chain, client or subject now reaches tokens
  and grants written moments earlier. Each write also records a link item in
  the new `cascade_links` table, which cascades read with a strongly
  consistent query; rows written before the upgrade are still found through
  the secondary indexes.

- On DynamoDB, a device-code or CIBA poll that loses a consume race is
  reported as already consumed instead of a server error.

- The built-in HTML login page (`op.HTMLUI`) shows the username field above
  the password field. `interaction.HTMLDriver` now renders a prompt's inputs
  in the order the authenticator lists them instead of sorting them by name.

- Two replicas reconciling the same static client at once no longer fail
  with a conflict on the SQL and DynamoDB adapters when the client records
  are equivalent.

- The SQL adapter's `Store.GC` no longer stops at the first failing sweep.
  It skips every table the configuration may leave uncreated, not only PAR,
  and returns the failures joined with the counts that did land.

- `op.New` checks the refresh-token table in every configuration, since
  revocation and introspection read it even when the `refresh_token` grant
  is off.

- A `RuleAfterFailedAttempts` captcha re-arms once failures reach its
  threshold again after a solve.

- A registered `AMR()` value of a user-defined external authenticator now
  appears in `amr`.

- A subject whose passkeys all fail the AAGUID re-check is no longer counted
  as enrolled, and the login answers with a client error instead of a
  `server_error`. An assertion whose signature counter is below the stored
  one is reported as a cloned authenticator.

- A CIBA `id_token_hint` is refused with `invalid_request` for a client whose
  subject identifiers are projected by `op.WithSubjectGenerator`, instead of
  handing the projected `sub` to the hint resolver.

- `op.New` returns a configuration error instead of panicking when the
  issuer path, mount prefix or an endpoint path contains a space, and
  rejects an undefined `op.WithSessionDurabilityPosture` value.

- Zero-argument flag options accept being passed twice.

- `op.LoadPublicJWKS` errors no longer include the file's directory.

- A 500 from the authorization or interaction endpoint, for example a store
  error during login, now logs its cause at ERROR on the `op.WithLogger`
  logger. The cause used to be discarded, leaving a `server_error` with
  nothing to trace it by. The wire response is unchanged.

- When a refresh-token replay is detected but the store fails to return the
  replayed record, the `refresh.chain_revoke_failed` audit event carries the
  store error as its `reason`. It used to report
  `chain_root_lookup_failed`, the same as a record that does not exist.

- JWT access tokens from the authorization-code and refresh-token grants
  now carry the `acr` and `amr` of the authentication, as the opaque form
  already recorded, and CIBA access tokens carry the approved `acr` in
  either form. A resource server's step-up check reads the same value
  whichever format the client was issued.

- Revoking or replaying a refresh token issued by token exchange retires
  that chain and the opaque access tokens minted from it, and no longer
  revokes the grant of the client whose token was exchanged.

- A token-exchange id_token states the subject token's `auth_time` rather
  than the time of the exchange, and refreshing an exchange chain that
  carries an `act` claim returns no id_token instead of one without the
  delegation chain.

- A `TokenExchangePolicy` whose `ExtraClaims` name a claim the OP signs on
  the access token (`scope`, `client_id`, `jti`, `gid`,
  `authorization_details`, `userinfo_claims`) has that key dropped like the
  other reserved names, instead of the exchange failing with
  `server_error`.

- A refresh request refused because the deployment requires
  sender-constrained tokens and the request carried no proof, and a code
  exchange whose `authorization_details` exceed the grant, are now refused
  before the refresh token or code is consumed, so the client can retry.

- A step-up login that finishes after the user signed out of the session
  it continued answers `login_required` instead of issuing a code.

- `/authorize` errors honour `Accept: text/html;q=0` and answer JSON.

- Discovery lists `introspection_endpoint_auth_signing_alg_values_supported`
  and `revocation_endpoint_auth_signing_alg_values_supported` whenever those
  endpoints accept `private_key_jwt` or `client_secret_jwt`.

- Introspecting a custom-grant or token-exchange refresh token reports the
  `sub` the token endpoint issued for it instead of projecting it a second
  time.

- A dynamic registration that omits `grant_types` is registered for
  `authorization_code` (RFC 7591 §2) instead of every grant type the OP
  allows.

- `/userinfo` answers 500 when the client registry cannot be read, instead
  of returning plaintext JSON to a client that may have registered
  encrypted responses.

- The Redis adapter rounds replay-marker and session TTLs up to the next
  millisecond, so a key never expires before its logical expiry.

- The `op/store/contract` suite now requires every losing `Consume` racer
  to report `store.ErrAlreadyConsumed`, the answer a sequential replay gets,
  and checks that the lockout store rejects a nil record, an empty subject
  and a version overflow. A bring-your-own store that answered a lost race
  with another error sent the token endpoint a server error instead of
  arming the replay cascade.

- Example `27-durable-mfa-store` keeps its TOTP sealing key beside the
  database in durable mode, so a TOTP login works after a restart.

- `Reloadable.Reload` shuts down a candidate provider it rejects because its
  route set differs from the running one, instead of leaving it running.

### Removed

Every symbol that carried a `Deprecated:` marker is gone. Each entry names
its replacement.

- **BREAKING:** `profile.Baseline`. Use `profile.OAuth21`; its `String()` changes, see
  `Changed`.
- **BREAKING:** `op.WithBackchannelAllowPrivateNetwork(bool)`. Use
  `op.WithAllowPrivateNetwork(op.OutboundBackchannel)`.
- **BREAKING:** `op.NewEmailOTPAuthenticator`, with `op.EmailOTPConfig`,
  `op.Mailer`, `op.MailerFunc`, `op.EmailOTPMessage` and
  `op.DefaultEmailOTPCodeTTL`. Use `op.StepEmailOTP` in a `LoginFlow`.
- **BREAKING:** `op.RiskPreFactor`, `op.RiskPostFactor` and
  `RiskOutcome.MinAAL`. A login flow consults its `Risk` assessor at
  `op.RiskAuthorizeEntry` only, and no code read the floor.
- **BREAKING:** `op.AuditDenyReasonKey`. A denied login is logged under the
  plain `reason` attribute.
- **BREAKING:** `SPAUI.ConsentMount`, `SPAUI.LogoutMount` and
  `Endpoints.Session`. None of them routed anything; use `op.WithLogoutUI`
  for the logout pages.
- **BREAKING:** `testkit.ApproveAllScopes`. Use `testkit.ApprovedScopesFrom`.
- **BREAKING:** `devicecodekit.Deps.Audit`. Use `Deps.AuditLogger`.
- **BREAKING:** `op.CIBAOption`, `op.WithCIBA` and its sub-options,
  `op.WithDeviceVerificationURI`, `op.WithDeviceCodePollInterval`,
  `op.RegisterTokenExchange`, `op.WithLocale`, `op.RegistrationOption`, the
  `op.Audit*` names and the
  `feature.DynamicRegistration`, `feature.RAR` and `feature.GrantManagement`
  flags. `Changed` names each replacement.

These three options were experimental. Each has a direct `op.WithLoginFlow`
equivalent.

- **BREAKING:** `op.WithAuthenticators`. Wrap the authenticator in an
  `op.ExternalStep`:
  `op.WithLoginFlow(op.LoginFlow{Primary: op.ExternalStep{Authenticator: a, KindLabel: "myorg.x"}})`.
  Further authenticators go in `LoginFlow.Rules`.
- **BREAKING:** `op.WithCaptchaVerifier`. Add the rule
  `op.RuleAfterFailedAttempts(3, op.StepCaptcha{Verifier: v})` to
  `LoginFlow.Rules`.
- **BREAKING:** `op.WithRiskAssessor`. Set `LoginFlow.Risk`.

The SQL adapter no longer closes the database it was handed.

- **BREAKING:** `(*oidcsql.Store).Close`. The adapter wraps the `*sql.DB`
  the application opened and does not own it, so closing the application's
  shared pool was the wrong thing for it to do. Close the `*sql.DB` itself.

The client builders lose a field they could only ever set to `false`.

- **BREAKING:** `BackchannelLogoutSessionRequired` on `op.PublicClient`,
  `op.ConfidentialClient` and `op.PrivateKeyJWTClient`. `op.New` already
  refused `true`; delete the field. The dynamic-registration metadata field is
  unchanged.

The interaction UI options give way to `op.WithUI`, whose modes do not
combine, so the rules between the old options go with them.

- **BREAKING:** `op.WithSPAUI`, `op.WithInteractionDriver`,
  `op.WithConsentUI`, `op.WithChooserUI` and the `op.ConsentUI` and
  `op.ChooserUI` types. Each call maps onto one `op.WithUI`:
  - `op.WithSPAUI(s)` becomes `op.WithUI(s)`; `op.SPAUI` keeps its fields.
  - `op.WithInteractionDriver(d)` becomes `op.WithUI(op.DriverUI{Driver: d})`.
  - `op.WithConsentUI` and `op.WithChooserUI` become the `Consent` and
    `Chooser` fields of one `op.HTMLUI`, each an
    `op.PageTemplate{Template, ContentSecurityPolicy}`; the new `Login` field
    sits beside them.
  - A custom driver with page templates, including an `interaction.HTMLDriver`
    with its own `Translator`, becomes
    `op.WithUI(op.DriverUI{Driver: interaction.TemplateOverlayDriver{Inner: d, ...}})`.
  - A SPA combined with a custom JSON driver has no replacement. A chooser
    template set alongside a SPA was never rendered; delete it.
  - `op/testkit` installs its driver through `op.WithUI` under
    `op.WithDefaults`, so a test's own `op.WithUI` replaces it. An
    `op.HTMLUI` page template wraps the built-in HTML driver, not the testkit
    driver the old page options used to wrap.

The configuration options are folded or renamed. Each old call maps onto one
new one.

- **BREAKING:** the six `op.WithAllowPrivateNetwork*` options and the two
  `op.WithAllowInsecure*ForDev` options for outbound delivery:

  | Removed | Use |
  | --- | --- |
  | `op.WithAllowPrivateNetworkJWKS()` | `op.WithAllowPrivateNetwork(op.OutboundJWKS)` |
  | `op.WithAllowPrivateNetworkJAR()` | `op.WithAllowPrivateNetwork(op.OutboundJAR)` |
  | `op.WithAllowPrivateNetworkSector()` | `op.WithAllowPrivateNetwork(op.OutboundSector)` |
  | `op.WithAllowPrivateNetworkClientIDMetadata()` | `op.WithAllowPrivateNetwork(op.OutboundClientIDMetadata)` |
  | `op.WithAllowPrivateNetworkBackchannel()` | `op.WithAllowPrivateNetwork(op.OutboundBackchannel)` |
  | `op.WithAllowPrivateNetworkSharedSignals()` | `op.WithAllowPrivateNetwork(op.OutboundSharedSignals)` |
  | `op.WithAllowInsecureBackchannelLogoutForDev()` | `op.WithAllowInsecureOutboundForDev(op.OutboundBackchannel)` |
  | `op.WithAllowInsecureSharedSignalsPushForDev()` | `op.WithAllowInsecureOutboundForDev(op.OutboundSharedSignals)` |

  `op.WithAllowInsecureOutboundForDev` takes `op.OutboundBackchannel` or
  `op.OutboundSharedSignals` only, and keeps the development-issuer
  requirement. Several targets go in one call.

- **BREAKING:** the three back-channel logout tuning options:

  | Removed | Use |
  | --- | --- |
  | `op.WithBackchannelLogoutHTTPClient(c)` | `op.WithBackchannelLogout(op.BackchannelLogout{Transport: c.Transport})` |
  | `op.WithBackchannelLogoutTimeout(d)` | `BackchannelLogout.Timeout` |
  | `op.WithBackchannelFanOutBudget(d)` | `BackchannelLogout.FanOutBudget` |

  A zero field keeps the default. Only the transport of the `*http.Client`
  was ever used, so `Transport` takes it directly.

- **BREAKING:** positional arguments and other renames:

  | Removed | Use |
  | --- | --- |
  | `op.WithGrantManagement(actions, required)` | `op.WithGrantManagement(op.GrantManagement{Actions, ActionRequired})` |
  | `op.WithSupportedEncryptionAlgs(algs, encs)` | `op.WithSupportedEncryptionAlgs(op.EncryptionAlgs{KeyManagement, ContentEncryption})` |
  | `op.WithPARLifetime(d)` | `op.WithPARTTL(d)` |
  | `op.WithDeviceCodeExpiry(d)` | `DeviceCodeGrant.TTL` |
  | `op.WithClaimsParameterSupported(false)` | `op.WithClaimsParameterDisabled()`; the default is on, so `true` needs no option |
  | `op.WithAllowLocalhostLoopback()` | `op.WithAllowLocalhostRedirectURIs()`, plus `op.WithAllowLocalhostIssuerForDev()` for a `localhost` issuer |
  | `op.WithMTLSProxy(header, cidrs)` | `op.WithMTLSProxy(op.MTLSProxy{HeaderName, TrustedProxies})` |
  | `op.MTLSProxyConfig(p)` | `(*op.Provider).MTLSProxy()` |
  | `op.Resolver` | `op.LocaleResolver` |

## [v1.4.0] — 2026-10-23

A revocation and authorization-state pass. Credentials issued by the
device-code, CIBA and token-exchange grants now sit under a grant record, so
revocation, user deletion and pairwise subject resolution reach them. Each
authorization code, refresh chain and access token carries the `auth_time`,
`acr`, `amr` and claims request of the authorization that issued it instead of
reading the shared grant, and revoking or rotating one refresh chain no longer
touches the user's other sessions on the same client. `LoginFlow` rules and the
`Decider` now also apply to authorizations served from an existing session.

Deployments that need to do something before upgrading: a SQL adapter
deployment must apply the `ALTER TABLE` statements for its engine in
[`op/storeadapter/sql/schema/MIGRATIONS.md`](op/storeadapter/sql/schema/MIGRATIONS.md),
since `Store.Migrate` refuses to start without the new columns. A statically
seeded confidential client using `client_secret_basic` or
`client_secret_post` needs a secret, and a client record must not carry both
`jwks` and `jwks_uri`. The `Changed` section lists the other configurations
`op.New` now refuses.

### Security

- `LoginFlow` rules and the `Decider` now apply to authorizations served
  from an existing session. Before minting from a session — a cached grant
  that covers the request, or the first-party consent skip — `/authorize`
  evaluates them as if the chain had just completed `Primary`; when one
  demands a step, the request runs the chain from the session's subject
  instead of minting, and `prompt=none` answers `interaction_required`. A
  `RuleClient` or `RuleScope` step-up was previously enforced only on a
  fresh login, so a session established with the primary factor alone
  reached the guarded client or scope without it. A session's earlier
  factors do not count toward a rule, matching the consent-screen path;
  risk-driven rules still fire only inside the chain.

- A factor whose `interaction.Result` names a subject other than the one an
  earlier factor or the account chooser bound now ends the chain with a
  server error. A custom `op.Authenticator` returning a different subject
  as a second factor used to switch the session to that subject while it
  kept the first factor's assurance. The same check, and the AAL3
  user-verification check, now also cover a factor that completes in
  `Begin` without a prompt, which previously bypassed both.

- Introspection no longer reports `token_type: "Bearer"` for a refresh
  token. RFC 7662 defines the member as the access-token type, and the tag
  told a resource server it could treat the value as an access token.

- A client record carrying both `jwks` and `jwks_uri` is now refused on
  every surface — request-object verification, `private_key_jwt` and
  response encryption — instead of verifying inbound requests from the
  inline set while encryption refused it. RFC 7591 §2 forbids the pair and
  dynamic registration already rejects it; the change matters only to a
  bring-your-own store that holds such a record. A `jwks_uri` used by
  several of those surfaces is now fetched and cached once.

- Authorization codes, refresh chains and access tokens now carry the
  `auth_time`, `acr`, `amr`, `authorization_details` and OIDC claims request
  of the authorization that issued them, instead of reading the one
  per-(subject, client) grant every later authorization rewrites. A code
  redeemed after a second authorization by the same user and client used to
  report that later authentication in its id_token, release the claims the
  later request asked for, and pick up `authorization_details` it never
  granted — on the token response, the access token, every refresh and
  introspection. A Grant Management `replace` still withdraws details from
  live tokens; nothing a later authorization adds reaches them. A token
  exchange's tokens no longer report the `authorization_details` of the
  subject_token client's grant at introspection, and opaque access tokens
  now report `acr` and `amr` at introspection. An authorization served
  silently without a `claims` parameter no longer releases the claims an
  earlier request on the same grant asked for.

- Revoking a refresh token at `/revoke` now revokes it however long its
  rotation chain has grown. Past 1024 rotations the chain root no longer
  resolved and the endpoint answered 200 while the token and its access
  tokens stayed usable; it now falls back to revoking the grant's refresh
  tokens, as the replay cascade already did.

- Revoking one refresh token no longer ends the user's other sessions on the
  same client. Under the default grant-tombstone strategy the access-token
  cascade of `/revoke` also refused every other refresh chain and unredeemed
  code of the shared grant, while `/introspect` still reported those refresh
  tokens active; the cascade now revokes the grant's access tokens only.

- Refreshing on one device no longer revokes the opaque access tokens of the
  user's other sessions on the same client; a rotation retires the access
  tokens of its own chain.

- On DynamoDB, two concurrent presentations of one refresh token now end with
  one success and an `invalid_grant` that runs the RFC 9700 §2.2.2 replay
  cascade, instead of a 500 that skipped it.

- A statically seeded confidential client with no secret is now refused by
  `op.New` for `client_secret_basic` and `client_secret_post`. It used to be
  built with an empty secret hash that accepted an empty `client_secret`.

- A `LoginFlow` rule predicate or `Decider` that panics now fails closed: a
  panicking `Rule.When` counts as a match, so the step is still demanded, and
  a panicking `Decider` denies. A `Decider` that returns a pointer verdict is
  honoured and one that returns nil, a nil pointer or an unknown shape now
  denies; each used to let the request through.

- Credentials minted by token exchange now live under the subject_token's
  grant, so revoking that grant (`RevokeSubject`, Grant Management revoke,
  `/end_session` teardown) revokes them, and a refresh token obtained through
  exchange stops rotating once the subject is deleted or deprovisioned. They
  previously outlived both.

- Tokens issued by the device-code grant are now revoked by
  `devicecodekit.Revoke`, which cascades under the grant the device flow
  allocates. Pass the new optional `Deps.Grants` to also delete the grant
  record.

- A step-up on a reused session keeps the session's `acr`, `amr` and
  `auth_time` in the issued tokens, instead of reporting only the step-up
  factors. Risk assessors see the entry session's methods in `AMRSoFar`, and
  ACR policy and `LoginFlow` rules see the primary step as completed, as
  after a fresh login. Step-up factors on a reused session are audited as
  `mfa.*` events rather than `login.*`.

- With the legacy `Authenticators` option, `prompt=login` or a stale
  `max_age` now requires a full re-authentication; a lone risk-required
  second factor no longer satisfies it. Picking a stale or weaker session in
  the account chooser prompts for re-authentication instead of ending the
  request in an error.

- Password login takes the same time for an account whose stored hash is
  below the Argon2id policy, or in another encoding, as for any other failed
  login. The shorter path was an account-enumeration timing signal.

- An authorization code presented by the wrong client, or failing the
  `redirect_uri` or PKCE check, no longer consumes the code or tears down the
  legitimate holder's grant; only a genuine replay does.

- Narrowing the scope on a refresh no longer permanently narrows the rotated
  refresh token; the successor keeps the scope of the token it replaces.

- Token-exchange delegation preserves the subject_token's `act` chain under
  the new actor entry (RFC 8693 §4.1) and enforces the five-level act-chain depth limit before
  the policy runs.

- A custom-grant handler receives a copy of the client, so it can no longer
  widen the scope or audience limits the token endpoint enforces after it.

- A `private_key_jwt` assertion with an empty or over-long `jti` is rejected
  as malformed, and the replay key escapes the client id so two clients
  cannot collide. Client authentication answers 503 when the client's JWKS
  fetch is overloaded or temporarily failing, and 500 `server_error` under a
  client-store outage, instead of `invalid_client`; request objects at
  `/authorize`, `/par` and `/bc-authorize` answer the same JWKS fault with 503.

- An `id_token_hint` that is a logout token or an access token (any `typ`
  other than absent or `JWT`) is rejected at `/end_session` and for CIBA.

- Request bodies with data after the first JSON value, such as a stray `}`,
  are rejected on every JSON-reading endpoint and driver.

- Outbound fetches through an embedder-supplied proxy now run the SSRF check
  on the target host before the hand-off; they used to check the proxy
  address only.

- A correct TOTP or email-OTP code is no longer rejected when a concurrent
  failed attempt commits first.

- Account lockout and reset-required events now reach the audit stream as a
  failure event.

- SQL adapter: a concurrent passkey registration from another account can no
  longer take over an existing credential; `Put` rewrites only a row owned by
  the same subject and otherwise returns `ErrAlreadyExists`. On MySQL, a
  refresh rotation racing a replay cascade now retries on a lock conflict
  instead of failing with a deadlock error.

### Changed

- `op.New` now refuses, at construction: a `LoginFlow.Primary` that needs an
  already-bound subject (`PrimaryPasskey`, `StepTOTP`, `StepEmailOTP`,
  `StepRecoveryCode`, which run as `Rule` steps after a subject-binding
  primary); a typed-nil substore; a second `WithGrantManagement` (and a
  second narrowing of the same half by `WithSupportedEncryptionAlgs`); a
  `WithInteractions` entry named `consent` or `chooser`, which are reserved
  for the built-ins; a negative `WithCIBADefaultExpiresIn` or
  `WithCIBAPollInterval`; and, under FAPI-CIBA, a CIBA default or maximum
  expiry above 10 minutes. `NewEmailOTPAuthenticator` also rejects a
  typed-nil `Mailer`, `Store`, `Users` or `Clock`. Each used to be accepted
  and either ignored the setting or failed on first use.

- Device-code and CIBA redemptions now record a `store.Grant`, and their
  tokens resolve it at introspection and `/userinfo`, which report the
  public (pairwise) subject. `/authorize` treats that grant as consent for
  that client, so a later request for the same scopes skips the consent
  screen. Tokens minted by a custom grant or by token exchange are projected
  the same way; a custom grant's own refresh rotations always mint JWT
  access tokens. A custom-grant handler must still stamp `cnf` itself.

- `devicecodekit.Deps` gains the optional `Grants` field; without it
  `devicecodekit.Revoke` leaves the grant record in place.

- Token exchange applies the configured leeway to the subject_token `exp`
  and id_token `iat` checks, and audits `token_exchange.granted` and
  `refresh_issued` only after issuance succeeds, recording
  `custom_grant.failed` otherwise. Delegation now emits the nested `act`
  chain, so the token's `act` is longer than before.

- A custom grant's credentials are bound to a grant only for the lineages
  that allocate one. `RevokeSubject` reaches a generic custom grant's tokens
  only through a grant your handler records, and pairwise `/userinfo` for
  them needs the same; the `CustomGrantHandler` documentation states both
  limits.

- `store.AuthorizationCode`, `store.RefreshToken` and
  `store.OpaqueAccessToken` gain fields for the per-authorization state
  above, marked by `AuthorizationRecorded`. A row written without them, or by
  a bring-your-own store that does not persist them, falls back to the grant
  as before, so such a store keeps working with the earlier behaviour.

- SQL adapter: `oidc_authorization_codes`, `oidc_refresh_tokens` and
  `oidc_opaque_access_tokens` gain columns, and `Store.Migrate` refuses to
  start without them. Apply the `ALTER TABLE` statements for your engine in
  [`op/storeadapter/sql/schema/MIGRATIONS.md`](op/storeadapter/sql/schema/MIGRATIONS.md)
  before upgrading. Older binaries may keep writing these tables alongside
  the new one; their rows read as predating the columns.

- JWT access tokens issued from an authorization code or its refresh chain
  carry a `userinfo_claims` private claim: the userinfo member of the OIDC
  claims request, or `{}` when it requested none. `/userinfo` releases claims
  from it; resource servers should ignore it. The name is reserved, so a
  custom grant can no longer set it through its extra claims.

- `store.RefreshToken` and `store.OpaqueAccessToken` gain `ChainID`, and
  `store.GrantTombstone` gains `AccessTokensOnly`. Two optional interfaces
  use them: `store.OpaqueAccessTokenChainRevoker` (retire one chain's opaque
  access tokens) and `store.IssuanceRevocationChecker` (an access-token-only
  tombstone does not refuse refresh or code redemption). A bring-your-own
  store that implements neither, or drops the fields, keeps the earlier
  grant-wide behaviour. The DynamoDB adapter does not implement them yet.

- SQL adapter: `oidc_refresh_tokens` and `oidc_opaque_access_tokens` gain
  `chain_id`, and `oidc_grant_revocations` gains `access_revoked_at`;
  `Store.Migrate` refuses to start without them. Apply the `ALTER TABLE`
  statements in
  [`op/storeadapter/sql/schema/MIGRATIONS.md`](op/storeadapter/sql/schema/MIGRATIONS.md)
  before upgrading. Until every node runs the new binary, older nodes do not
  see an access-token-only tombstone.

- `/revoke` reports `surface: "refresh_grant"` on `token.revoked` when it
  fell back to revoking the grant's refresh tokens, and no longer records
  `token.revoked` for a JWT access token when nothing was persisted (the
  `None` strategy, or no substore behind the active one).

- `token.refreshed` is recorded once the rotation is durable. A refresh that
  lost a concurrent presentation at commit, or rolled back, used to record a
  rotation that never happened.

### Fixed

- The registration endpoint's `WWW-Authenticate` header now sanitises the
  issuer realm like every other challenge the OP emits.

- With `AccessTokenTTL` unset, grant tombstones written by the token
  endpoint's replay cascades now outlive the access tokens they cover, like
  those written by `/revoke`, `/end_session` and grant management.

- Refresh responses for device-code, CIBA and custom-grant chains no longer
  carry a `grant_id` with no backing grant record. Pairwise `/userinfo` now
  works for access tokens from device-code, CIBA and token exchange.

- Authentication rejections caused by the submission now answer 4xx instead
  of 500: declining a required consent scope, a tampered or stale consent
  submission, an expired or foreign chooser `session_id`, and a subject
  mismatch or AAL3-without-UV rejection (which also invalidates the active
  factor token). A chooser-selected session that expired or was signed out is
  answered as `login_required`, not a transient `server_error`.

- A failed captcha under `WithLoginFlow` returns a fresh challenge instead of
  a 500. `LoginFlow` rules that check whether the primary step completed
  answer the same on a reused session as on a fresh login.

- A client-store fault at `/authorize` returns 500 `server_error` instead of
  reporting `client_id` as unregistered.

- A wrapped `op.Error` returned from a custom grant or token-exchange policy
  keeps its error code on the wire instead of becoming `invalid_grant`.

- The logout confirmation page keeps `ui_locales`, so it matches the language
  of the signed-out page.

- The startup audit record reports `dpop_nonce_required` as true whenever
  DPoP nonces are enforced, not only when a profile mandates them.

- Documentation now matches behaviour for `WithSPAUI` (no SPA-owned logout
  screen), `RiskTokenExchange` (reserved, never raised), CIBA option
  validation, `op/testkit` (a fresh signing key per provider), custom-grant
  rate limiting and TTL warnings, `TokenExchangeDecision.GrantedTTL`, and
  the profile, audit, logger and risk-rule comments; the READMEs state the
  real minimum Go version and what `make example-01` runs.

## [v1.3.0] — 2026-09-28

A conformance and consistency pass in the same spirit as the previous
release: FAPI 2.0 and FAPI-CIBA enforcement that discovery had already
advertised but the runtime did not fully wire, storage-adapter races and
consistency gaps under concurrent load, and documentation that had drifted
from the behaviour it described. Most of the FAPI-facing changes tighten a
MUST the OP was already claiming to meet; the storage-adapter changes close
a window a concurrent request or a partial failure could exploit.

Deployments that need to do something before upgrading: a FAPI 2.0 or
FAPI-CIBA deployment whose relying parties sign client assertions or
request objects with RS256 must move them to ES256, PS256, or EdDSA, and
one configuring `op.WithPARLifetime` at or above 600 seconds must lower it
below that ceiling. A relying party that signs a request object for
`/par`, `/bc-authorize`, or a FAPI-profiled `/authorize` must now carry
every authorization parameter inside the signed object, since an unsigned
query or form parameter riding alongside it is no longer merged in. A
native client redirecting to a textual `http://localhost` URI needs
`op.WithAllowLocalhostLoopback()`; without it only the IP literals
`127.0.0.1` and `[::1]` are accepted. MySQL-backed deployments must apply
the `ALTER TABLE ... COLLATE utf8mb4_bin` statements in
`op/storeadapter/sql/schema/MIGRATIONS.md` for the `client_id` and
`subject` columns before relying on case- and accent-sensitive identifier
matching. Anyone implementing their own `op/store` backend must confirm
`ConsumedJTIs()` and `Users()` return non-nil accessors — `op.New` now
refuses construction otherwise — and that `AccessTokenRegistry.RevokeByJTI`
/ `RevokeByGrant` mark a record revoked rather than delete it, which the
`op/store/contract` suite now enforces. A deployment registering
`op.TriggerBeforeToken` interactions will see them run on paths that
previously skipped them, including `prompt=none`, which now answers
`interaction_required` where it used to mint silently. A passkey step
that sets `AAGUIDAllowlist` now needs `AttestationRoots` as well, and a
test suite built on `op/testkit` or a custom `op.Authenticator` must make
sure every subject it authenticates exists in the user store, since
`/token` now refuses to redeem a grant for a subject the store cannot find.

### Security

- The token endpoint now looks the grant's subject up in the user store
  before every `authorization_code`, `refresh_token`, `device_code` and
  CIBA redemption. A subject that is no longer present gets
  `invalid_grant` and the grant's access and refresh tokens are revoked;
  a user-store fault gets `server_error` and no token. A deleted user's
  refresh chain previously kept rotating for as long as it was used, and
  approvals granted before deprovisioning still redeemed.

- A passkey step with an `AAGUIDAllowlist` no longer accepts an
  attestation merely because its type claims a third party vouched for
  it. The attestation's `x5c` chain must now verify, at the OP clock, up
  to one of the new `PrimaryPasskey.AttestationRoots`; an attestation
  without a chain (none, self, ECDAA) is refused, and the leaf
  certificate's AAGUID extension must match the authenticator data for
  every attestation format. A user could previously register a software
  key under a self-minted certificate chain naming any allowlisted
  authenticator model.

- Single sign-on, cached-grant, and consent-only re-authorizations now
  re-evaluate the ACR policy for the requesting client against the
  assurance level the session actually reached, instead of echoing an
  `acr` string an earlier client's request produced. A session records
  only the canonical `acr` of the level it reached (for example
  `urn:mace:incommon:iap:bronze`); a request whose `acr_values` names a
  non-canonical string such as `"1"` no longer silently matches an
  existing session, and triggers re-authentication instead.

- Interactions registered with `op.TriggerBeforeToken` now run after
  consent on every authorization-code `/authorize` that issues a code —
  including a live session covered by a cached grant or the first-party
  auto-grant, which previously minted a code without running them.
  `prompt=none` now answers `interaction_required` in that case instead of
  completing silently.

- Token exchange now verifies both the DPoP and mTLS proof on a
  `subject_token` that is bound to both, instead of accepting proof of
  only one — closing a path where holding just the DPoP key, or just a
  client certificate, was enough to exchange a token meant to require
  both.

- Token exchange over an opaque access token now issues the same
  public/pairwise subject introspection does, instead of leaking the
  internal OP subject identifier into the exchanged token's `sub`. Under
  pairwise subjects, an opaque access token minted on a custom-grant
  refresh chain now introspects and re-exchanges with the same `sub` as
  the rest of the chain, rather than being pairwise-projected a second
  time.

- ID tokens issued from custom grants and token exchange are now
  encrypted when the client registered for encrypted ID tokens, matching
  every built-in grant. Both paths previously left the client's declared
  `id_token` encryption preference unenforced.

- An `*http.Transport` passed to `WithJWKSHTTPTransport` or
  `WithBackchannelLogoutHTTPClient` no longer lets its `DialTLSContext` /
  `DialTLS` carry HTTPS fetches past the SSRF dial-time check: the OP's
  gated dialer now handles every connection on that transport, and a
  caller's own dial functions are not called. A `CheckRedirect` hook set
  through the same options can now only add a veto to a redirect the SSRF
  gate would otherwise allow, never replace the gate's own deny-list and
  cap decision; the redirect cap itself now admits exactly the configured
  number of redirects rather than stopping one short.

- A request object with no `iat` claim and a far-future `exp` can no
  longer be replayed once the consumed-`jti` retention window has
  expired; it is now rejected outright, or its replay marker is retained
  for the request object's actual validity.

- `NormalizeCSP` now rejects any policy string containing a comma,
  closing a bypass that let a `frame-ancestors` or `base-uri` restriction
  be silently defeated by folding a second, more permissive directive
  list into the same header value.

- MySQL now matches `subject` and `client_id` lookups case- and
  accent-sensitively, pinning both columns to `utf8mb4_bin` across every
  table that carries them. MySQL's default collation is case- and
  accent-insensitive, so two identifiers differing only in case or
  diacritics previously resolved to the same row — the same class of
  defect the reference sample's `members.email` column carried, where one
  address's login could resolve a different member's row.

- The `AccessTokenRegistry` contract no longer permits a backend to
  delete a revoked record; an adapter must keep it readable and marked
  `Revoked` until `GC` is entitled to remove it, so a custom store can no
  longer silently defeat JWT access-token revocation by dropping the row
  instead of flagging it. The `op/store/contract` harness now asserts
  `Revoked` on every revocation path, covers `Consume` through a
  transaction handle, and races `Approve` / `Deny` / `Revoke` against each
  other on the device-code and CIBA stores to pin a single winner.

- `/userinfo` now rejects a `client_credentials` access token with
  `invalid_token` instead of potentially releasing another user's claims
  when that token's `client_id` happens to match a stored subject — a
  `client_credentials` token names no end user, and its lack of grant
  lineage was not previously, on its own, grounds for refusal.

- `op.New` now fails at construction when a store's `ConsumedJTIs()` or
  `Users()` accessor returns nil, instead of silently disabling JAR replay
  protection or panicking on the first `/userinfo` request.

- The DynamoDB-backed revocation cascades (`RevokeChain`, `RevokeByGrant`,
  `RevokeByClient`) now reach refresh tokens through strongly consistent
  reads in addition to their index query, so a token written just before a
  cascade runs is reliably revoked. Records written before this upgrade
  keep the secondary index's eventual-consistency gap until they expire;
  no table or index change is needed. The device-code store's `Revoke`
  no longer overwrites a concurrent `Consume`: a status check inside the
  same guarded write now stops it from denying a record the instant it is
  claimed.

### Fixed

- `op.FAPITLSConfig` no longer caps the listener at TLS 1.2. TLS 1.3 is
  negotiated when the client offers it, as RFC 9325 §3.1.1 recommends;
  the FAPI cipher allowlist governs TLS 1.2 only, so a TLS 1.2 client is
  still held to the RSA-keyed AEAD suites.

- Under an active FAPI 2.0 or FAPI-CIBA profile, client assertions and
  request objects signed with RS256 are now rejected, matching the
  profile's advertised algorithm lockdown and DPoP's existing exclusion;
  dynamic registration and discovery agree with the two verifiers.

- Dynamic Client Registration under an active profile (FAPI 2.0, for
  example) now rejects a `token_endpoint_auth_method`,
  `token_endpoint_auth_signing_alg`, or `request_object_signing_alg` the
  profile forbids, at registration time, with `invalid_client_metadata` —
  matching what the token endpoint already enforced. An omitted
  `token_endpoint_auth_method` no longer defaults to `client_secret_basic`
  under such a profile; only a method the active profile allows can be
  persisted, whether supplied or defaulted.

- Under an active FAPI 2.0 or FAPI-CIBA profile, `op.New` now rejects a
  `WithPARLifetime` configuration that would let `/par` responses exceed
  the FAPI-required 600-second `expires_in` ceiling, instead of accepting
  it silently.

- Under a FAPI profile, and always at `/par` and `/bc-authorize`, a signed
  request object now fully replaces the unsigned outer query/form
  parameters (RFC 9101 §6.3) rather than being overlaid onto them; plain
  OIDC `/authorize` keeps the OIDC Core §6.3.3 merge, where the object's
  parameters override same-named wire values and everything else passes
  through.

- Combining a FAPI 2.0 profile with FAPI-CIBA no longer forces
  FAPI-CIBA's `jti`/`iat` requirements onto `/authorize` and `/par`; each
  endpoint now enforces only the request-object constraints of the
  profile that actually governs it.

- By default, a native client can no longer register a textual
  `localhost` redirect URI; `op.WithAllowLocalhostLoopback()` is now
  required for that, matching the option's documented DNS-rebinding
  protection and the loopback-IP-literal carve-out that already applied
  without it.

- `GET /authorize` now enforces the same 64 KiB request-size ceiling as
  `POST`, answering `414 Request-URI Too Long` for an oversized query
  instead of persisting it into the interaction record.

- The logout confirmation page's Content-Security-Policy no longer blocks
  the final redirect back to the relying party.

- The bundled sample app now wires its user store into the OP, so
  `/userinfo` and the account chooser work against real member records
  instead of failing or showing opaque subject identifiers. It also
  provides a sign-in page, so a member can reach their account page again
  after signing out or after their session expires, and example 26's
  store now returns a stable value from `Users()`, which no longer trips
  a spurious user-store mismatch warning at startup.

- `op-demo` now starts successfully with the FAPI-CIBA profile against
  composite storage.

- Example 33's documentation now matches its actual behavior — the
  process keeps running an insecure listener after the documented success
  path — and its demo listener now binds to `127.0.0.1` instead of every
  interface.

- Examples 03 (FAPI 2.0) and 51 (DPoP nonce) now display the DPoP
  confirmation thumbprint read from the issued access token's `cnf.jkt`,
  and fail instead of silently mismatching when it does not match the
  relying party's own key, rather than printing the RP's key thumbprint
  regardless of what the token actually carries.

- A custom grant handler that sets only `CustomGrantResponse.Audience`
  now gets the same audience on the initial access token as on every
  token minted by refreshing it, instead of the audience changing partway
  through the chain.

- Opaque access tokens are now invalidated when their client is deleted,
  at `/userinfo`, `/introspect`, and generally, matching the existing
  behavior for JWT access tokens; previously they stayed live at
  `/userinfo` and `/introspect` until their own expiry.

- `/revoke` now emits a `token.revoke_failed` audit event when a storage
  fault prevents looking up the token to revoke, instead of silently
  answering success.

- `/par` now rejects a request whose backfilled default ACR values are
  not advertised, instead of minting a `request_uri` that `/authorize`
  would later refuse.

- `/authorize` and `/par` now reject a client that is not registered for
  the `authorization_code` grant or the `code` response type, instead of
  letting it complete login and consent only to have `/token` refuse the
  resulting code.

- Authorization-code exchange now re-checks the client's currently
  registered scopes, matching the device-code, CIBA, and refresh-token
  paths, instead of trusting whatever scope the original `/authorize`
  request recorded.

- `/device_authorization` and `/bc-authorize` now reject a malformed or
  untrusted client certificate the same way `/token` already does,
  instead of silently falling back to treating the request as an unbound
  bearer request.

- Grant Management delete and end-session now go through the same
  revocation and token-retention logic as `/revoke`, instead of a second,
  independently drifted copy of it — every endpoint that tears down a
  grant's credentials now does so consistently.

- A brand-new device-code manual-entry attempt key is no longer reported
  as locked once the in-memory attempt limiter reaches its 4096-key
  capacity; a saturated limiter now returns a dedicated sentinel (see
  **Added**) instead of a false lockout.

- JAR `request_uri` fetches are now subject to the same concurrency cap
  and short failure caching as `jwks_uri` fetches, so a slow or tarpit
  `request_uri` can no longer force one new outbound socket per
  `/authorize` request.

- Deleting a client via `DELETE /clients/{id}` now completes within a
  bounded fan-out budget, instead of potentially blocking for minutes
  against an unresponsive back-channel logout audience.

- TOTP and recovery-code prompts now report an accurate
  attempts-remaining count that reflects the 24-hour rollover window and
  any configured cross-factor lockout, instead of a value that could
  understate or overstate what a user actually has left.

- A failed `op.New` call no longer permanently pins a fresh store's
  subject-mode strategy; a corrected retry against the same store now
  succeeds instead of being refused by a marker the first, failed attempt
  had already written.

- The MySQL refresh-token replay cascade now locks concurrently inserted
  descendants, closing a race that could leave a live descendant
  unrevoked after a replay was detected.

- A `client_credentials` request with no `scope` parameter no longer
  returns the `openid` scope, which has no meaning outside an end-user
  authorization.

- The bundled `interaction.HTMLDriver`'s factor pages — the username
  hint, attempts-remaining count, email-code destination, captcha
  provider, and Continue button — now follow the configured locale
  instead of always rendering English text.

- An issuer configured with an IPv6 literal host now has that host
  correctly allowlisted for trusted `X-Forwarded-Host` proxy headers,
  instead of never matching.

### Changed

- **BREAKING (Go toolchain).** Every module, the storage adapters included,
  now declares `go 1.26.0`. `golang.org/x/crypto` v0.57.0 and
  `go-webauthn/webauthn` v0.18.2 require it, and Go 1.25 no longer receives
  upstream security fixes. The dependencies move with it: `go-jose` v4.1.5,
  `go-webauthn/webauthn` v0.18.2, `fxamacker/cbor` v2.9.4,
  `golang.org/x/crypto` v0.57.0 and `golang.org/x/sync` v0.23.0; the SQL
  adapter moves to `modernc.org/sqlite` v1.59.0, `pgx` v5.11.0 and
  `go-sql-driver/mysql` v1.10.1, and the DynamoDB adapter to
  `aws-sdk-go-v2` v1.47.1.

- **BREAKING (configuration).** `op.New` now refuses, at construction, a
  configuration it used to accept: `op.WithPARLifetime` at or above 600
  seconds under a FAPI 2.0 or FAPI-CIBA profile, and a store whose
  `ConsumedJTIs()` or `Users()` returns nil. At runtime, the same profiles
  reject RS256-signed client assertions and request objects, and a textual
  `http://localhost` redirect URI needs `op.WithAllowLocalhostLoopback()`.
  The `Fixed` and `Security` entries above give the reason for each.

- **BREAKING (passkey AAGUID allowlists).** `op.New` and
  `passkeykit.New` refuse a `PrimaryPasskey` whose `AAGUIDAllowlist` is
  non-empty while `AttestationRoots` is empty or holds a nil entry.
  Supply the attestation root certificates of the authenticator vendors
  you allow, for example extracted from FIDO MDS3; the OP does not fetch
  metadata itself.

- **BREAKING (subjects missing from the user store).** A deployment, or a
  test suite, that authenticates subjects its `UserStore` cannot find now
  gets `invalid_grant` at `/token`. `op/testkit.NewProvider` seeds every
  subject its login authenticator accepts, so suites built on it keep
  working; one that wires `testkit.SubjectAuthenticator` into its own
  provider must seed the user.

- The Redis adapter's documentation no longer lets replay markers share
  an evicting instance with sessions and interactions: `ConsumedJTIs` must
  run on a `noeviction` Redis or a durable backend, because a
  `volatile-*` / `allkeys-*` policy can evict a live marker under memory
  pressure and reopen the replay window it exists to close. Examples 08,
  09 and 17, the reference sample and `op-demo` now leave `ConsumedJTIs`
  on their durable backend.

- **Existing MySQL installations: apply the identifier collation
  change.** `oidc_clients.id`, `oidc_users.subject`, and every
  `client_id` / `subject` column across the authorization-code,
  refresh-token, access-token, and opaque-access-token tables move to
  `utf8mb4_bin`. The statements are in
  `op/storeadapter/sql/schema/MIGRATIONS.md`; SQLite and PostgreSQL
  already compare bytes and need nothing. On a database that already
  holds identifiers that collide under the case-insensitive default, the
  `MODIFY` fails and names the rows to reconcile first.

- **BREAKING (BYO `op/store` backends implementing `AccessTokenRegistry`).** A
  backend that deletes a row on `RevokeByJTI` / `RevokeByGrant` now fails
  the `op/store/contract` suite; it must flip `Revoked` and leave the
  record readable instead. `op.New` also now requires
  `Store.ConsumedJTIs()` and `Store.Users()` to be non-nil.

- `op.WithAllowInsecureBackchannelLogoutForDev`'s effect is now visible on
  the audit stream: the `startup_profile` event gains an
  `insecure_backchannel_logout_for_dev: true` field, where it previously
  reached only the operational logger, which discards by default.

- `WithJWKSHTTPTransport` and `WithBackchannelLogoutHTTPClient`
  documentation now states the SSRF gating per transport type precisely:
  an `*http.Transport` is gated at dial time and on the URL; any other
  `RoundTripper` (an `otelhttp` wrapper, for instance) is gated on the
  request URL only, which does not cover DNS rebinding.

- `WithStrictOfflineAccess` documentation now correctly describes that a
  rejected legacy refresh token is left unconsumed, not burned, when
  strict mode refuses it.

- `WithAllowLocalhostLoopback` documentation no longer contradicts itself
  about which examples the carve-out serves — it names `http://localhost`,
  not `http://127.0.0.1` — and the README's separate local-development
  note now limits the same carve-out to `redirect_uri` and issuer
  validation, naming the opt-ins each outbound fetcher (JWKS, JAR
  `request_uri`, `sector_identifier_uri`, back-channel delivery) still
  requires for a loopback target.

- `WithCORSOrigins` documentation now correctly states that only
  `WithStaticClients` redirect URIs are folded into the automatic CORS
  allowlist; store-backed and dynamically registered client origins still
  require an explicit `WithCORSOrigins` entry.

- `AuditStartupProfile` documentation now correctly states that its
  `profiles` / `features` / `grants` lists are emitted in declaration
  order, not sorted.

- `Resolver.Message` documentation now documents the English fallback
  tier in its resolution chain, matching what it actually returns.

- The README's SemVer-exemption list now includes the DynamoDB storage
  adapter and the `op/interaction` package, matching the generated
  experimental-API inventory, and its "every example is its own module"
  claim is narrowed to only the examples that pull a dependency beyond
  the library — 15 of 44 are not.

- The mutual-TLS feature's discovery-facing documentation no longer
  claims RFC 8705 §2 client-authentication methods are published or
  supported. The JARM feature's documentation now accurately describes
  that enabling it adds signed-JWT response modes alongside the existing
  unsigned ones, rather than making every authorization response a signed
  JWT. The Revoke feature's documentation now states that `/revoke` is
  routable for both confidential and public clients, per RFC 7009.
  `resourceindicator`'s package documentation now correctly states that
  every trailing slash on a resource path is stripped, not just one.

- Store documentation across `op/store` and the bundled adapters now
  matches the contract it describes: `MapSQLNotFound` godoc states a
  non-matching error is returned unchanged; `AccessTokenRegistry.Find`'s
  `(nil, nil)`-for-absent return is documented as an intentional
  exception rather than a contradiction; `RecoveryStore.Put` godoc
  describes it as used only during batch generation, not during
  `Verify`-driven slot consumption; the composite adapter's documentation
  no longer claims the OP core avoids opening transactions; the in-memory
  adapter's package doc no longer claims initial access tokens filter
  expired rows on read; and store documentation no longer implies the
  library runs garbage collection automatically — embedders must schedule
  GC for access tokens, opaque tokens, and grant revocation records
  themselves.

### Added

- `(*op.Provider).RevokeSubject(ctx, subject)` revokes every grant a
  subject holds — its access and refresh tokens and the grant records —
  for an embedder that disables or deprovisions a user without deleting
  it. It is idempotent and leaves browser sessions alone. Device-code and
  CIBA grants keep no grant record, so their tokens are not reached; they
  stop at the token endpoint's subject check once the user is removed from
  the user store.

- `op.PrimaryPasskey.AttestationRoots`, the trust anchors an
  `AAGUIDAllowlist` verifies attestation chains against.

- `op/devicecodekit.ErrAttemptLimiterSaturated`, returned by the built-in
  in-memory manual-entry attempt limiter when it is at capacity, so a
  caller can distinguish a full limiter from a genuinely locked key.

## [v1.2.0] — 2026-09-02

A security and correctness pass across the whole surface. Most of what changed
closes a path on which the OP answered without saying it had answered wrongly:
a consent screen skipped because somebody else had consented earlier, a refresh
chain that kept minting scopes the client's registration no longer names, a
storage adapter reporting a sign-out it had not performed.

Deployments that need to do something before upgrading: existing bundled-SQL
installations (three indexes and, on MySQL, a username collation change),
existing DynamoDB installations (an index leaves `TableDefinitions`), FAPI 2.0
deployments that configure `op.WithRefreshGracePeriod`, anyone whose
`op.LoginFlow` declares a rule with no `When` predicate, anyone whose
`op.LoginAttemptObserver` switches on the attempt outcome, anyone whose
relying parties had adapted to the `auth_time` and `acr` an
incremental-consent screen used to produce, anyone whose custom
`interaction.Driver` renders the recovery-code prompt's remaining-attempt
count, anyone serving a custom grant that returns a refresh token, and anyone
who implements their own `op/store` backend — the last of these both for the
tightened redemption contract and because `op/store/contract` carries one
signature change, which is the only breaking change in this release.

### Security

- The consent decision an authorization request rides on is re-evaluated
  against the subject the request actually ends on. Consent was marked as
  already covered at the door, from the grant belonging to whichever subject
  the session cookie named at the time, and every branch that re-runs
  authentication can bind a different subject afterwards: `prompt=login`, an
  elapsed `max_age`, an RFC 9470 step-up. So a user who signed in and consented
  to `openid profile email`, followed by a relying party sending
  `prompt=login`, followed by a *different* person authenticating at the
  password screen, handed that second person an authorization code for the
  first person's whole scope set without a consent screen ever being drawn. The
  account chooser already carried a guard against exactly this, on exactly this
  reasoning; the re-authentication branches did not. The coverage predicate now
  re-runs at the terminal against the ending subject's own grant, and a subject
  with no covering grant fails closed. An answered ceremony is authoritative
  for the subject it ran under and is unaffected.

- An authorization served from a live session reports the authentication that
  actually happened. On a consent-only exit — the ordinary incremental-consent
  path, reached whenever a relying party asks for a scope the cached grant does
  not cover — no credential chain runs during the attempt, and the endpoint
  re-derived the response's authentication from that empty factor set anyway:
  `auth_time` became the moment the consent screen was answered, and
  aggregating no factors left `acr` empty and `amr` nil, so the claim vanished
  from the id_token altogether. OIDC Core 1.0 §2 defines `auth_time` as the
  time the End-User authentication occurred, and relying parties gate
  re-authentication and step-up on it, so a client registered with
  `require_auth_time` was handed a value that was simply false — while a
  relying party inspecting `acr` read nothing where it had read the value the
  login produced. It also persisted: the grant the code hangs off had all three
  fields overwritten unconditionally, and every token later minted from that
  grant reads them back off the record, so one incremental consent degraded
  every refresh-issued id_token and every introspection response for the
  remaining life of the grant. Silent authorization, the account chooser's
  re-entry and the first-party skip already copied the backing session's values
  verbatim, on the stated reasoning that the grant must not silently degrade to
  no-acr / no-amr; the consent-only exit was the fourth such path and was not
  on that list. One predicate now covers every exit that issues a code: a chain
  that ran no authenticator of its own copies `auth_time` / `acr` / `amr` from
  the session backing the response, the configured ACR resolver is consulted
  only by a chain that authenticated somebody, and a recorded authentication is
  never replaced by an empty one. A chain that reaches the code-issuing gate
  having authenticated nobody and has no live session left to describe — it
  expired, was signed out in another tab, or switched account mid-ceremony — is
  refused with `login_required` rather than answered with an invented
  `auth_time`.

- `acr_values` naming a value outside `op.WithACRValuesSupported` is refused at
  `/authorize` and `/par`, not only at `/bc-authorize`. One option fed one
  discovery array read by three request surfaces, and only one of them enforced
  it, so a caller could ask for an authentication context the OP had never
  advertised and receive an id_token whose `acr` claim asserted it — and the
  fabricated value was persisted on `store.Session.ACR`, where it then answered
  later requests. Values arriving inline, replayed out of a PAR `request_uri`,
  and back-filled from `client.DefaultACRValues` are all covered. An empty
  advertised set keeps the previous verbatim pass-through on every surface, and
  `op.WithACRPolicy` still takes precedence.

- Authorization codes no longer reach the audit stream in redeemable form. The
  silent-issuance and interactive-completion paths wrote the code itself under
  the `code_id` and `completion_id` keys, so for the code's whole lifetime it
  was readable by everyone who can read logs — the aggregation tier, the SIEM,
  whoever is on call — which for a public client using plain PKCE is a direct
  account-takeover path. Both keys now carry `audit.Fingerprint` digests, which
  is what the token endpoint's own `code_id` has always carried, so the
  issued/consumed correlation still works and neither side publishes the
  credential.

- A refresh token's scope set is re-intersected with the client's current
  registration on every rotation. Narrowing a compromised client's registered
  `Scopes` took effect at `/authorize`, `/device_authorization` and
  `client_credentials` but not on the refresh grant, so a live chain kept
  minting access tokens at the original scope indefinitely and the only lever
  left was revoking the grant outright — a much blunter instrument than the
  registration edit the operator had just made. The check runs before the
  presented token is consumed, so a refused rotation spends nothing.

- A custom grant cannot issue a refresh token the same token endpoint would
  refuse to redeem. Issuance consulted only the client's registration, not the
  provider's `op.WithGrants` set, so a deployment that had turned
  `refresh_token` off and a custom grant on handed clients a credential that
  `/token` then rejected with `unsupported_grant_type`, accumulated
  unredeemable rows in the refresh store, and published a response body that
  contradicted its own discovery document. Both gates now run for built-in and
  custom grants alike, on first issuance and on rotation; a dropped refresh
  raises an audit event rather than passing silently.

- Token exchange honours a policy decision of `IssueIDToken: false`. The
  decision was computed and then discarded, because the custom-grant response
  had no field to carry it, so the id_token was emitted whenever `openid`
  survived in the granted scope — and that id_token carried neither the `act`
  chain nor the `cnf` binding of the access token beside it. A delegation
  client could launder an act-chained credential into a clean one and re-enter
  exchange with the `MaxActChainDepth` counter reset. `IssueRefreshToken`
  already had the symmetric field; the decision now travels the same way.

- `require_auth_time` is fail-closed on the custom-grant id_token path, as it
  already was for the four built-in grants. A client that registered the flag
  and gates session freshness on `auth_time` received an id_token with the
  claim silently omitted — `omitempty` turns an unresolved value into an absent
  member rather than a refusal — and absence reads as "fresh" to a relying
  party that expects the claim to always be there.

- A device-code or CIBA record that committed to more than one confirmation
  method is re-verified against all of them. The redemption checked whichever
  binding it found first, so a record carrying both a DPoP thumbprint and an
  mTLS `x5t#S256` was redeemable by a caller holding the DPoP key and a
  different client certificate — and the issued token's `cnf` then named the
  attacker's certificate, misrepresenting what the OP had actually verified.
  Token exchange already evaluated every populated method with a conjunction,
  and its comment says why; the two grant paths now do the same, and the `cnf`
  members stamped on the issued token describe only the methods re-verified on
  that request.

- A request carrying an empty `DPoP` header ahead of a real proof is refused
  rather than served as bearer. `/par`, `/token`, `/device_authorization` and
  `/bc-authorize` tested for a proof with `Header.Get`, which returns the first
  value, so an empty first occurrence read as "no proof presented" and the
  request fell through to the unbound path — a `200` with an unbound access
  token, and at `/par` a pushed record with no `dpop_jkt`, which made the whole
  subsequent `/authorize` → `/token` chain bearer. The verifier underneath had
  always applied the RFC 9449 §4.1 single-proof rule correctly; it was never
  reached. All four endpoints now decide presence by value count and hand every
  such request to the verifier, which rejects the multi-value case as
  `invalid_request`.

- A JAR `jti` replay marker is retained for no longer than an OP-configured
  ceiling. Retention was derived from the request object's own `exp`, so a
  single misbehaving registered relying party could grow the consumed-JTI table
  by one row per authorization request with no expiry an operator could wait
  out — unbounded shared-cache memory on Redis, an unreclaimable table on SQL.
  DPoP proofs and client assertions have always clamped this unconditionally
  and say why; JAR clamped only when a profile was active, and now clamps
  always.

- A JWK a relying party published with `use=enc` is not accepted as a signature
  verification key. Registration validation enforces the RFC 7517 §4.2
  separation, and the JAR request-object and `client_assertion` verifiers
  ignored it, so a client whose inline JWKS held one RSA encryption key could
  sign request objects and `private_key_jwt` assertions with it — the OP
  verifying against a key its owner had declared encryption-only, which made
  the registration-time check meaningless at runtime. Three sibling paths in
  the same codebase already applied the filter.

- `op.New` refuses a signing keyset whose active entry has already reached its
  `NotAfter`. An embedder who rotates by stamping the deadline at the rotation
  moment got a provider that constructed successfully and then failed to
  verify every token it had just signed, at `/userinfo`, `/introspect`,
  `/revoke`, token exchange and `/end_session` — a self-inflicted outage of the
  entire JWT access-token surface with no configuration error anywhere.
  `op/keyset.go` documented this hazard precisely; nothing enforced it.

- `RequireUserVerification` reaches the passkey registration ceremony, not only
  the login one. Registration ran at "preferred" regardless, so a roaming
  authenticator with no PIN was never asked for a user-verification gesture,
  registered successfully, and then failed every subsequent login because the
  assertion's UV flag was clear — enrolling a user in a credential they could
  not sign in with. The registration and login ceremonies now build from one
  configuration value, which is what `op/passkeykit` documents.

- `/end_session` does not report a sign-out it could not perform. The
  fail-secure reasoning already applied to a session *lookup* that failed did
  not apply to a *deletion* that failed: the OP cleared the cookie, rendered
  the signed-out page or redirected to `post_logout_redirect_uri`, and left the
  session row alive to its natural expiry, so an attacker holding a stolen
  cookie kept access across the victim's deliberate logout and only the audit
  stream recorded the truth. Such a request now answers 503 and keeps the
  cookie, so a retry can still name the session. Token and back-channel
  cascades stay non-blocking as before; only a failed session-row deletion
  changes the response.

- The `/end_session` HTML pages cannot be framed. The confirmation page carries
  a one-click sign-out that revokes the session, the grants and the tokens
  behind it, and it shipped without `X-Frame-Options: DENY` or
  `frame-ancestors 'none'` — so a same-site framer could redress the button and
  force the whole cascade, with the `SameSite=Lax` session cookie and the CSRF
  token both present inside the frame. Every other HTML surface the library
  renders already carried both headers, on a rule the project had written down
  itself.

- On MySQL, two conditional inserts report success only when they actually
  installed the caller's row. Both statements are structurally no-op updates on
  conflict, and a driver configured with `clientFoundRows=true` — a supported
  mode with its own regression coverage — reports matched rows rather than
  changed rows, so both read as won. For email OTP the effect was a functional
  break with an amplification tail: creation returned nil while the stale row
  stayed, so the code that was mailed could never verify and `send_count` never
  advanced, leaving an unbounded mail path against any known subject. For the
  cross-factor lockout it was an undercount: two racing failures each reported
  success and the counter advanced once.

- MySQL matches usernames byte for byte, as SQLite and PostgreSQL already did
  and as the adapter's own godoc has always promised. MySQL's default collation
  is case- and accent-insensitive, so `FindByUsername("ALICE")` resolved
  `alice` there and nowhere else, and two usernames differing only in case
  could not both exist. See **Changed** for the migration this needs.

- Grant management answers 5xx when the store could not tell it whether a grant
  exists. A transport failure resolving the grant was reported as
  `404 grant not found`, and a client revoking a grant for incident containment
  reads that as idempotent success and stops retrying — so the grant, its
  refresh chain and its access tokens survived the containment step. 404 is now
  reserved for a store that positively reported absence and for a grant owned
  by another client. The delete path's existing rule is unchanged: 204 only
  when the whole cascade completed.

- `SaveRotationWithRetry` keeps the rotation when the parent record has been
  reclaimed, which is what plain `Save` has always done. On the SQL and
  DynamoDB adapters the missing parent failed the whole call, so a deployment
  using `store.RefreshRetryResponseStore` lost the rotation — and returned a
  storage error to the client — whenever garbage collection removed the parent
  between `Consume` and the write. An absent parent is proof that no revocation
  happened; the retry-response cache is structurally optional and its absence
  is now treated as such.

- A large `max_age` is evaluated rather than overflowed. The freshness
  predicate converted the parameter to a `time.Duration`, and the wrap makes
  the comparison non-monotonic in both directions: some values force
  re-authentication on every request (a permanent `login_required` under
  `prompt=none`), and others — `max_age=99999999999`, for instance — make the
  freshness and step-up checks pass unconditionally, so an arbitrarily old
  session sails through. `max_age` is a query parameter, so the caller picks
  which band they land in. The entry check and the chooser's terminal re-check
  both compare instants in seconds now, and they were changed together.

- The reference application under `sample/` no longer demonstrates patterns
  that are unsafe to copy. It is documented as a first-class copy-from source,
  so each of these was propagating into readers' code. Its relying-party
  screens set neither `X-Frame-Options` nor a `Content-Security-Policy`, so the
  screen that renders the verified identity claims was framable; every HTML
  surface in the process now stamps both through one helper. Its compose file
  published on `0.0.0.0` while its own header said the stack is not built to be
  exposed, and Docker's published ports bypass the host firewall, so it now
  publishes on `127.0.0.1` only. Its `members.email` column carried no explicit
  collation, which let MySQL 8.4's accent-insensitive default decide part of an
  identity rule the sample's own code claims to own — a lookup for one address
  resolved a different member's row, and the password check then ran against
  that row — and it is pinned to `utf8mb4_bin` now, matching the library's own
  schema. Changing a password and confirming a TOTP enrolment required only the
  session cookie, so one stolen cookie completed an account takeover; both now
  require the current password, and the application's own POSTs carry a
  double-submit token and an `Origin` check rather than resting on
  `SameSite=Lax` alone.

### Fixed

- A `/userinfo` request whose grant lookup fails answers `500` rather than
  serving claims. A backend that could not produce the grant was read as a
  token with no grant lineage, which is a real and ordinary case — a
  client-credentials token has none — so the handler fell through to
  scope-derived claim release and returned a payload the grant had never
  authorised. Absence and failure now travel as distinct errors, which is what
  the neighbouring user lookup already did.

- `/introspect` reports a token lookup it could not perform. The wire response
  is unchanged and stays `active: false` for every rejection, as RFC 7662 §2.2
  requires, but the audit stream now separates "no such token" from "the token
  store did not answer" — a rise in the first is a client integrating badly and
  a rise in the second is storage failing, and collapsing them left nothing to
  tell an operator which was happening.

- A silently issued authorization code reflects the `claims` parameter of the
  request that produced it. Two of the three grant-resolution paths already
  wrote the OIDC Core 1.0 §5.5 payload onto the grant and the third did not, so
  an RP that authorized once without `claims` and then asked for a specific
  projection got a `200` and a code whose grant still carried the older
  request — `/token` and `/userinfo` then returned no projection at all and
  nothing reported why. Discovery advertises `claims_parameter_supported` by
  default, which is what makes this a promise rather than a preference.

- A numeric `value` / `values` constraint in a `claims` request matches a claim
  the user store returned as `int64`. The comparison only ran when both sides
  were `json.Number`, and the request side always is while the store side is
  whatever the embedder's `store.User.Claims` holds, so
  `{"updated_at":{"essential":true,"value":1699999999}}` never matched and the
  essential claim vanished from the id_token with no error. Both sides are now
  normalised before comparison, which is what `ClaimSpec.Allows` documented.

- A chooser selection whose subject no longer matches the terminal subject ends
  the interaction instead of looping. The mismatch is permanent — that grant's
  subject will never match — but it fell into the retryable arm, so the user
  met a 500 that reproduced on every reload, with the ceremony cookie alive and
  the completed chain still on disk, escapable only by deleting the record by
  hand. It is now a terminal failure that claims the record and clears the
  cookie, alongside the two sentinels already wired that way. A genuine store
  fault stays retryable.

- One resource-indicator normalisation decides every surface. Two copies had
  been made for the custom-grant paths and neither stripped default ports or
  refused fragments and userinfo, so a client registered for
  `https://api.example.com:443/v1/` was accepted at `client_credentials` and
  refused with `invalid_target` at token exchange, for the same string. The
  canonical package says in its own header that every endpoint taking
  `resource` must go through it; the copies are gone.

- An authorization-code exchange that fails after minting retires only the
  opaque access token it just minted. It called `RevokeByGrant`, and grants are
  reused per (subject, client), so a relying party whose id_token encryption
  JWKS was briefly unreachable — refreshing with `prompt=none`, failing at the
  JWE step — took down the still-valid access tokens from its *previous*
  successful exchange, and every in-flight API call with them. The device-code
  and CIBA paths already used `RevokeByID`. The tombstone-refusal branch keeps
  its grant-wide revocation, which is the case it exists for.

- A custom grant that returns an empty `Scope` with `IssueRefreshToken: true`
  answers with its access token instead of `500`. Three sibling conditions —
  ineligible client, empty subject, multi-resource audience — already dropped
  the refresh token and raised an audit event, on the documented rule that
  asking for a refresh token on an ineligible grant is not an error; the fourth
  structural precondition of the refresh issuer was missing, so the whole
  response was discarded over something the client had done nothing wrong to
  cause.

- A replayed TOTP submission does not spend the cross-factor lockout budget. The
  verifier separates a replay from a wrong guess and says in its own comment
  that a replay must not punish a legitimate user, but the result it returned
  could not express the distinction, so the authenticator recorded a failure
  either way — a double-submitted form or a browser retry on a flaky connection
  walked the user toward the lockout the guard exists to avoid. The sibling
  email-OTP factor had already separated the two.

- RFC 7592 client management is reachable under an issuer that carries a path.
  The handler classified management requests against the mount prefix without
  the issuer's path component, so on a multi-tenant deployment every `GET` /
  `PUT` / `DELETE` an RP made against the `registration_client_uri` the OP
  itself had advertised answered 405 — and a `POST` to that URL created a
  duplicate registration instead of failing. Both the routing decision and the
  advertised URL now derive from the base the router actually mounted on.

- Back-channel logout fans out once per subject, not once per session. A
  chooser group holding several browser sessions for one account produced one
  fan-out each, so every registered RP received several logout tokens that
  differed only by `jti`, and the in-flight fan-out cap was consumed several
  times over — under load the shedding then fired and some RPs were never
  notified at all. The sibling loop in the same function already deduplicated
  on subject.

- The `claims` parameter's `updated_at` is projected into the id_token, not
  only into `/userinfo`. The two surfaces resolved claim names against
  different effective sources, so an RP using the claim to invalidate a
  locally mirrored profile saw it absent from the id_token, with no error, and
  had to fall back to a `/userinfo` round trip it had not planned for. One
  projection now serves both, on the authorization-code and refresh id_token
  paths alike.

- `composite.New` refuses a `Kind` outside the enumerated set with
  `composite.ErrInvalidKind`. The sentinel was documented as the guard against
  a future Kind whose routing table entry someone forgot, and no code path
  returned it: an unrecognised key was absorbed silently and the traffic it was
  meant to route fell through to `WithDefault`, so hot volatile traffic could
  land on the durable backend, or the reverse, with nothing said at
  construction.

- `composite.New` returns an error rather than panicking when a store's dynamic
  type is not comparable. A value-receiver `store.Store` with an incomparable
  field crashed the process at start-up with a message naming neither composite
  nor the configuration, where the constructor's own godoc lists its failure
  modes as returned errors.

- The SQL adapter reports an expired refresh token as expired even when it was
  also already redeemed. The expiry check ran after the consumed check, against
  the `op/store` contract's explicit ordering rule and against the in-memory
  and DynamoDB adapters, so an old token from a device that had been offline or
  from a restored backup was reported as a replay — which by default runs the
  chain cascade and revokes every live refresh token that client holds. A false
  positive here is not a SOC nuisance, it is an outage.

- `RefreshTokenStore.Consume` returns the record alongside
  `store.ErrAlreadyConsumed` on the SQL adapter. The interface requires it so a
  caller can recover the chain root for replay revocation; without it the
  cascade degraded from chain-scoped to a grant-wide fallback, or to nothing.

- The SQLite serialisation gate covers the transactions the substores open on
  the caller's behalf, not only the one `Store.BeginTx` opens. Five
  read-amend-write paths — passkey login, recovery, refresh rotation and the
  replay cascade, static-client sync — opened their own transactions around the
  gate, and SQLite refuses the second writer outright rather than making it
  wait, so a valid passkey login failed intermittently under concurrency with a
  raw driver error that matched no store sentinel and reached the embedder as a
  bare 500.

- `sessions.Touch` and `interactions.CompareAndSwap` do not misreport under
  MySQL's changed-rows accounting. Both are shaped so that a write can leave
  every column at its existing value — a coarse clock is enough — and MySQL
  then reports zero affected rows, which the adapter read as "no such row" and
  "somebody else won". A live session became `ErrCurrentSessionExpired`, and an
  idempotent state transition became `ErrConflict`. Four sibling call sites in
  the same package already commented on this hazard and resolved it with a
  follow-up read.

- The DynamoDB adapter's `FindBySubjectClient` returns the most recently updated
  grant. It returned whichever the index scan reached first, so on a Grant
  Management deployment a narrower re-authorization could be answered from an
  older, wider grant: the consent prompt skipped, token exchange bound to
  consent that should have been superseded, and a new `/authorize` amending the
  stale grant instead of creating one. The SQL and in-memory adapters select on
  `max(UpdatedAt)`, and the shared contract suite already expected it.

- Deleting a DynamoDB recovery-code batch is all-or-nothing. The delete walked
  slot positions in a loop, so an interruption part-way left the remaining
  slots in place — and because `DeleteItem` is silent on an absent key, the
  retry deleted the already-gone positions and returned nil while the survivors
  stayed redeemable, with the account UI still reporting recovery codes as
  active. Keys are now derived from each item's own stored slot index and
  issued as one transaction, matching what `Put` already did.

- `SessionStore.Touch` changes `ExpiresAt` and `UpdatedAt` and nothing else on
  the Redis and DynamoDB adapters. It read the whole record and wrote it back,
  so a `Touch` racing an out-of-band `Save` restored the snapshot it had read:
  a session moved between chooser groups reappeared in the group it had left,
  including in that group's secondary index, and a concurrent step-up's ACR,
  AMR, `auth_time` and subject were rolled back silently. Where the write
  cannot be proven to be against the record that was read, it now fails rather
  than overwriting with a stale snapshot.

- A `Save` carrying an already-elapsed `ExpiresAt` removes the record on Redis
  instead of being dropped. The write returned nil and did nothing, so an
  embedder terminating a session out of band was told it had succeeded while
  the authenticated session stayed live and the next `prompt=none` request
  quietly succeeded for a subject the operator believed was signed out. The
  other three adapters always replace and filter on read. The same shape
  affected `InteractionStore.Save`.

- The DynamoDB `ListClientIDsBySubject` bounds its backend work at `limit+1`
  rows. It materialised every grant the subject held and sliced the result in
  memory — the exact implementation the interface documentation forbids, for
  the exact reason it gives — and the back-channel logout coordinator calls it
  on every session termination, so a long-lived account paid its whole grant
  history in reads and latency on every sign-out. The sibling lister in the same
  file already paged natively.

- `op.New` does not panic on a store whose `Grants()` is nil. Configuration
  validation explicitly permits it for a `client_credentials`-only deployment,
  and the Redis adapter's godoc says the same, but the subject-mode probe
  dereferenced the accessor unconditionally — so a machine-to-machine
  deployment crashed on first start-up and the only workaround was implementing
  a substore it would never use. The probe reads a missing grant substore as
  "no grants", which is what the surrounding validation already concluded.

- `op.ErrPairwiseSectorUnresolved` and `op.ErrSubjectInputEmpty` match with
  `errors.Is`. The error catalog documents both as coming back from the pairwise
  `SubjectGenerator`, and nothing wrapped them, so the actionable diagnostic —
  configure `sector_identifier_uri` — was unreachable from the public API, and
  `op.IsServerError` returned false for it too. `Provider.SubjectGenerator` is a
  stable public method whose godoc invites exactly this call from an
  administrative tool.

- A failure on `/interaction/{uid}` is rendered by the configured driver when
  the caller asked for HTML. The endpoint wrote the RFC 6749 §5.2 JSON envelope
  on every failure branch, on the assumption that its callers are SPA fetches —
  which is false for the bundled `interaction.HTMLDriver`, the zero-config
  surface `op.New` falls back to. So the routine paths (back-then-resubmit,
  a CSRF failure from a second tab, an expired form, a double submit, a store
  fault) showed the user a blob of JSON as page text. The content negotiation
  and the `interaction.ErrorRenderer` delegation already existed and were not
  being called; requests that do not prefer `text/html` receive the same JSON
  envelope byte for byte.

- A consent or chooser template that fails to execute produces a 5xx, not an
  empty 200. A misspelled field or an undefined template reference fails at
  execution rather than at parse, so it survives `op.New` and appears as a blank
  page at the embedder's first browser login, reproducing on every reload with
  no log line and no audit event. The overlay driver already buffers precisely
  so the endpoint can react; the endpoint now tracks whether anything was
  committed and, when nothing was, commits a definite error response and raises
  an audit event. A driver that may have already written stays untouched.

- A `Content-Type` differing only in case does not turn into a 403. CSRF
  extraction matched the media type case-sensitively while the driver's own
  form predicate did not, and the CSRF gate runs first, so the stricter of the
  two gated the looser: a custom driver or a proxy using a different spelling
  produced an unexplainable 403 that retrying never cleared. HTTP media types
  are case-insensitive (RFC 9110 §8.3).

- The consent page renders in one language. `consent.subtitle` is a seeded
  message in both bundled locales and nothing read it — the client line was a
  hard-coded English string — so with the default HTML driver a Japanese
  speaker saw a consent screen whose title, heading and Allow button were
  Japanese and whose client line was not, with no way to fix it through
  `op.WithLocale`.

- Discovery advertises only the request-object encryption algorithms the
  configured keyset can actually decrypt with. The
  `request_object_encryption_alg_values_supported` array was published from the
  deployment's allow-list without
  consulting the keys, so an RP selecting an advertised algorithm found no
  matching recipient key in the OP's JWKS, and a request object built anyway
  was refused as `invalid_request_object` with nothing naming the cause. The
  array is now filtered by the key families present, using the same predicate
  the decrypt path applies.

- A published `use=enc` JWK carries an `alg` the deployment will actually
  accept. The narrowing from `op.WithSupportedEncryptionAlgs` is documented as
  reaching every JWE surface at once and reached all of them except the
  published key metadata, so an operator who restricted the algorithm set had
  the OP publishing keys marked with an algorithm it would refuse — locking out
  any RP that trusts the key's `alg` over the discovery array.

- Every authorization code the OP hands a relying party raises exactly one
  `code.issued`. The interactive completion path raised none, so the
  `code.issued` ↔ `code.consumed` correlation that code-injection detection
  rests on had no counterpart for any user who had seen a consent screen, and
  an operator counting issued codes missed the interactive population entirely.

- A custom grant that mints the root of a refresh chain raises `token.issued`.
  The series was permanently absent, so delegation and token-exchange chains
  were missing from refresh-chain dashboards and the audit stream had no record
  of when a long-lived chain had been created — a hole in the forensic
  question the event exists to answer, exactly the size of the delegation
  grants.

- A panicking custom-grant handler raises one `custom_grant.failed`, not two.
  The recover path emitted its own record and then returned an error that made
  the caller emit a second, so the panic-class failure rate read as double the
  real one and threshold alerts fired at half the configured level — and the
  two records disagreed with each other on level and on reason.

- `custom_grant.requested` fires at dispatch entry, for every attempt. It fired
  only on success, so the natural failure-rate expression divides by the
  success count and can exceed one. The sibling `token_exchange.requested`
  already fired at entry.

- `token_exchange.requested` fires for a request rejected during structural
  validation. Several gates — an unusable `subject_token_type`, an id_token
  whose audience does not name the client, a sender-constraint mismatch —
  rejected before the event was raised or with no audit signal at all, so a
  class of refusals was invisible and an operator could not tell "nobody tried"
  from "rejected upstream of the instrumentation".

- Audit records are timestamped from `op.WithClock`. The option's godoc has
  always listed audit timestamps among what the injected clock governs, and the
  emitter let the logging runtime read the wall clock instead: a test pinning
  the clock could not relate an audit record to the `iat` of the token it
  describes, and a deployment running a corrected clock had its audit trail
  skewed from its tokens by exactly the correction — the correspondence
  forensic reconstruction depends on.

- `testkit.ErrSignerMismatch` is returned for the case it documents. The only
  guard was a nil check, so a non-ECDSA signer assigned to the provider's
  exported `SigningKey` field produced a wrapped library error that matched
  nothing, which is the only reason the sentinel is exported.

- The reference application draws the account chooser, bounds its in-process
  caches, and reads its pending-enrolment field under the lock that guards it.
  Its `interaction.Driver` had no chooser page and `op.New` registers the
  chooser on every provider, so `prompt=select_account` answered 500. Two of
  its in-process maps dropped expired entries only on lookup, so a repeated
  unauthenticated `GET` grew one of them without bound; both reclaim on insert
  now. The per-session pending-enrolment field was read and written outside the
  mutex that guards the map holding it.

- Public godoc that described behaviour the code does not have has been
  corrected where the code is right and the text was not:
  `op.WithCORSOrigins` states that a ceremony origin must be same-site with the
  issuer, because the ceremony cookies are `__Host-` and same-site by design —
  following the previous wording produced a login UI that passed CORS preflight
  and then met 404 on every `/interaction/{uid}`; `op.WithAccessTokenFormat`
  states that it governs the built-in grants and that a custom grant's
  `BoundAccessToken` is always a JWT, resolving two public comments that
  contradicted each other; `store.Store` states that the composite adapter
  requires a transactional anchor and refuses a composition without one, rather
  than promising a conditional capability Go cannot express;
  `EmailOTPStore.CompareAndSwap` and `TOTPStore.CompareAndSwap` state the
  whole-record precondition the reference and SQL implementations enforce
  rather than a weaker version-only summary; `DeviceCodeStore.FindByUserCode`
  states that the returned record's `ID` must be blank, which is what keeps a
  malicious verification page from polling on the device's behalf;
  `Driver.ParseSubmission` states that for a form-encoded body the endpoint may
  already have parsed it, so an implementation should read `r.PostForm` rather
  than `r.Body`; the `op.AuditAccount*` block states that the library never
  raises any of those events, matching the other reserved-vocabulary blocks, so
  an operator building an account-security dashboard does not read silence as
  "no enrolments are happening"; the `op.AuditTokenExchange*` block is a
  complete sentence again and describes the current single-registry
  arrangement; the in-memory adapter's reclamation section accounts for every
  substore whose records carry an expiry; and `testkit.AutoConsentDriver` says
  that it does not auto-approve anything and points at the call that submits
  consent.

- Documentation and examples that instructed the reader into a dead end have
  been corrected: the back-channel-logout example points at the authorization
  endpoint the OP actually mounts and shares one cookie jar across its steps,
  so the logout it demonstrates now delivers a Logout Token instead of
  answering 200 and delivering nothing; the same example describes
  `op.WithAllowInsecureBackchannelLogoutForDev` as narrowing the SSRF gate to
  loopback rather than disabling it; the table-renaming example renames every
  logical table `WithNaming` accepts, including the authentication-factor
  tables it had left on the bundled prefix; the hot/cold composite example no
  longer claims its routing is identical to its sibling's, which routes
  sessions differently on purpose; the custom-consent-UI example no longer
  lists i18n among what its template seam controls; the risk-based-MFA example
  no longer suggests its rules are mutually exclusive; the demo binary points
  at the `op.DPoPNonceSource` seam an embedder implements instead of naming a
  constructor that does not exist; and the install instructions in the examples
  tree, each example's `go.mod`, and the README status line all name one
  release.

### Changed

- **BREAKING (BYO stores using the contract harness).**
  `contract.TOTPFactory` now returns a `contract.TOTPBackend` rather than a
  bare `store.TOTPStore`, matching the shape `contract.EmailOTPFactory` and
  `contract.Factory` already had. The struct carries the store alongside an
  optional `Diverge` hook, which the harness uses to write a record out of
  band and then assert that `CompareAndSwap` refuses a snapshot whose
  `Version` still matches but whose other fields no longer do — the
  field-for-field precondition the interface documents. A backend that does
  not supply the hook skips that case, as it already does for `Advance`.
  Adapt the factory to `func(t *testing.T) contract.TOTPBackend{Store: …}`;
  the case bodies are unchanged.

- **Existing SQL installations: apply three indexes.** The client-deletion
  cascade revokes with `UPDATE`s filtered on `client_id` alone against
  `oidc_refresh_tokens`, `oidc_access_tokens` and `oidc_opaque_access_tokens`,
  and none of the three had an index leading with that column, so deleting one
  dynamically registered client scanned the token tables — and on MySQL, where
  InnoDB locks every row it examines rather than every row it changes, that is
  a whole-table lock blocking concurrent refreshes and introspections until the
  deletion commits. The statements are in
  `op/storeadapter/sql/schema/MIGRATIONS.md`; SQLite and PostgreSQL acquire
  them from `Migrate()`, and on MySQL applying them by hand is the only way.
  The schema guard test now recognises `UPDATE` cascades as well as `DELETE`
  ones, which is why these three were missed.

- **Existing MySQL installations: apply the username collation change.**
  `oidc_users.username` is declared `utf8mb4_bin` so the lookup matches bytes.
  Apply it before provisioning usernames that differ only in case; on a
  database that already holds rows the `MODIFY` fails if two existing usernames
  collide under the binary collation, which names the accounts to reconcile
  first. The statement is in the same document.

- **DynamoDB schema.** The refresh table's `by_handle` index is gone from
  `TableDefinitions`, and the attribute that existed only to key it is no
  longer written. No query path ever read the index: it was a full-projection
  duplicate of the most write-heavy table in the deployment, doubling its
  storage and spending an extra write unit on every rotation — permanently
  about double on on-demand billing, and on provisioned capacity a source of
  intermittent `ProvisionedThroughputExceededException` during token refresh.
  `ReconcileIndexes` only adds indexes, so an existing table keeps it until an
  operator drops it by hand.

- **FAPI 2.0 deployments configuring `op.WithRefreshGracePeriod`.** The profile
  gate now caps the window at the library default instead of refusing every
  non-zero value. It had been refusing configurations *stricter* than the one
  the OP applies: a FAPI 2.0 deployment that configures nothing already runs
  the default grace window, so an embedder who asked for five seconds was
  pushed back onto sixty, and the option godoc and the error string described a
  zero-grace posture the audit event contradicted. A value at or below the
  default is accepted and applied; a larger one is refused, and the error names
  the cap. Pass zero for a strict no-replay posture.

- **`op.Rule` with no `When` predicate.** A nil `When` is the constant-true
  predicate, as `op.Rule` documents. The compiler read an unset predicate as
  "never fires", so
  `op.LoginFlow{Primary: pw, Rules: []op.Rule{{Then: op.StepTOTP{…}}}}`
  compiled, passed `op.New`, and authenticated every user on the password
  alone — a declared second factor that no `LoginContext` could reach. Two
  godoc comments in the same file had described the two opposite behaviours.
  **A deployment carrying such a rule will now run that step.**

- **Custom `interaction.Driver` implementations rendering the recovery
  prompt.** `interaction.RecoveryCodePromptData.AttemptsRemaining` now carries
  the remaining failed-submission budget, which is what the field's godoc says
  and what the TOTP prompt beside it has always carried. It carried the number
  of unconsumed codes in the batch: a user with a fresh batch was told "10
  attempts left" when the real budget was the cross-factor thirty, and told "1
  left" after spending nine while thirty guesses were still available — and it
  disclosed how many recovery codes an account has left to anyone who had
  cleared the first factor.

- **`op.LoginAttemptObserver` implementations.** `op.AttemptLocked` is now
  reachable: an attempt ended by the brute-force gate rather than by the
  credential is reported with that outcome, where previously the value existed
  in the orchestrator's vocabulary and no code path produced it. An observer
  switching on `Outcome` will see a third value.

- **BYO `op/store` backends.** The contract suite drives redemption as a
  generated state matrix — every combination of already-redeemed and expired,
  against every substore that declares an id-keyed `Consume` — rather than a
  hand-maintained list, so the "expired and also redeemed" cell is exercised
  everywhere it exists. `AuthorizationCodeStore.Consume` now states the same
  precedence rule `RefreshTokenStore.Consume` always has: expiry wins, so a
  code that is both expired and redeemed reads as `ErrNotFound`. The
  distinction is not cosmetic — the token endpoint treats `ErrAlreadyConsumed`
  as replay evidence and runs the RFC 6749 §4.1.2 cascade over the user's
  grant, refresh chain and access tokens. All bundled adapters already
  complied; a third-party backend written from the previous godoc may not.

- A custom-grant failure the dispatcher does not attribute to the client
  answers `500 server_error` rather than `400 invalid_grant`. A handler
  returning `ExtraClaims["scope"]`, or any failure in the OP's own response
  construction, was reported as a defect in the grant the client presented, so
  the embedder debugged their credentials instead of their handler. The
  id_token path already answered 500 for the same collision; 4xx is now
  reserved for the errors the dispatcher classifies as the client's.

- Dynamic registration refuses `tls_client_certificate_bound_access_tokens:
  true` with `invalid_client_metadata`. It was parsed and discarded, so an RP
  received `201 Created` and believed its access tokens would be
  certificate-bound while no per-client enforcement existed — and on a
  deployment that has not set `RequireSenderConstrainedTokens`, it silently
  received bearer tokens. This follows the rule the registration validator
  already applies to `dpop_bound_access_tokens`: an enforcement flag the OP
  will not honour per client is refused rather than accepted and dropped.

- The pinned Go toolchain moves to `go1.27.0` across the root module, the
  storage-adapter sub-modules, the examples, the dev-tool module, the example
  container images and CI. The declared minimum is unchanged — every module
  still carries `go 1.25.0`, so an embedder building on Go 1.25 or Go 1.26
  compiles as before and nothing is required on upgrade.

- Dependencies are raised to their current releases: `go-webauthn/webauthn` to
  `v0.18.0` (with `go-webauthn/x` `v0.3.0`), `fxamacker/cbor/v2` to `v2.9.3`,
  and the `prometheus/client_model`, `prometheus/common` and
  `prometheus/procfs` chain behind `op.WithPrometheus`. The bundled SQL adapter
  moves to `modernc.org/sqlite` `v1.57.0`, and the DynamoDB adapter to
  `aws-sdk-go-v2` `v1.45.1` with `service/dynamodb` `v1.66.0`, `credentials`
  `v1.20.2` and `smithy-go` `v1.28.1`. No call site changed; the passkey,
  JOSE and adapter suites pass unmodified on the new versions.

### Added

- `op.AuditLogoutClientLookupFailed`, raised when `/end_session` cannot reach
  the client registry. The wire answer is unchanged and stays deliberately
  uniform — a registry miss and a registry outage both refuse the request, so
  the endpoint is not an existence oracle for client identifiers — but the two
  call for opposite operator responses, and until now the audit stream could
  not tell them apart either. A registry that has stopped answering looks,
  from outside, like every relying party suddenly sending an unknown
  `client_id`. A clean miss raises nothing: every mistyped identifier would
  otherwise emit an event and bury the one that matters.

- `op.AttemptLocked`, completing the `op.AttemptOutcome` re-export so an
  embedder can write an exhaustive switch using public identifiers alone.
  `internal/authn` is not importable from outside the module, so the third
  value previously had to be spelled as an untyped constant.

- `op.MaxKidlessEncryptionTrialKeys`, the number of same-family keys a
  `op.EncryptionKeyset` may hold before a ciphertext arriving without a `kid`
  is refused rather than trial-decrypted. The limit lived in an internal
  package while the public godoc promised trial decryption across the whole
  slice, so an embedder staging a long HSM rotation past it had every kid-less
  encrypted request object refused as `invalid_request_object` with no signal
  at start-up and no way to find the cause from the public API. `op.New` now
  warns when a keyset exceeds it. The shape is legitimate — an OP whose
  relying parties all send `kid`, which is every RP that reads its JWKS, runs
  on such a keyset with no failures — so it is reported rather than refused.

- `op.VerifyPassword`, the inverse of `op.HashPassword`, so an application that
  adds a credential step of its own — a re-authentication before a password
  change, before a second-factor enrolment — checks the stored record through
  the library rather than parsing the PHC encoding itself. Passwords were
  verified only inside the OP's own login flow, and an embedder that owns the
  account pages is exactly the one that needs the comparison somewhere else, so
  the reference application had grown an argon2id parser of its own. The
  function returns a boolean rather than an error: a wrong password, a record
  that does not parse, and one whose work factors fall outside the bounds the
  verifier enforces are one answer, and a boolean leaves no error value in
  which a later change could start telling them apart. A caller gating a
  credential change on it supplies its own rate limiting — the brute-force gate
  covers the authentication flow, not an endpoint of the application's.

## [v1.1.0] — 2026-08-13

A security and correctness pass. Several of the fixes close paths on which the
OP returned a wrong answer silently: a consent ceremony that never ran, a
revoked token that kept introspecting as active, an authentication context that
described an older login than the one being served.

Eleven deployment classes need to read the Changed section before upgrading:
anyone running a BYO `store.PasskeyStore`, MFA store or CIBA request store, an
existing SQL or DynamoDB adapter installation, anyone whose OP serves only
machine-to-machine grants, anyone whose relying parties reconcile their
registration through `PUT /register/{client_id}`, anyone serving the
device-code or CIBA grant, anyone serving RP-initiated logout to browsers that
hold more than one account, anyone introspecting from a public client, and
anyone with dashboards or alerts on the OP's Prometheus metrics.

### Security

- A JWT access token with no `jti` is no longer treated as unrevoked by any of
  the four surfaces that verify one — `/userinfo`, `/introspect`, `/revoke` and
  the token-exchange `subject_token` lookup. Under a revocation strategy that
  keys on `jti` (registry or denylist) the OP cannot tell a revoked token from
  a fresh one without that claim, so accepting it bypassed revocation
  altogether. All four now derive the requirement from the configured strategy
  through one predicate rather than each spelling it out.

- The clock tolerance applied to an access token is the same at all four of
  those surfaces. Token exchange applied none, so a deployment with clock skew
  saw one token accepted at `/userinfo` and refused at exchange — under exactly
  the condition the tolerance exists to absorb. The three surfaces that did
  agree agreed by coincidence: each defined its own 30-second literal, and two
  of them documented themselves as mirroring a third with no mechanism doing
  the mirroring. There is now one source. The wider tolerance applied to client
  assertions is deliberately separate and unchanged: an assertion is minted by
  a peer whose clock this OP neither controls nor corrects, which is a
  different question from one it minted itself.

- An unresolvable client address no longer reaches a policy or an audit record
  as the string `"invalid IP"`. That is `netip.Addr`'s rendering of its zero
  value — a plausible-looking but meaningless address — where `op.LoginContext`
  and `audit.Event.IP` both document the absence of an address as empty. A
  policy comparing against it, or an operator reading it in an audit trail,
  was being shown a value that never belonged to anyone.

- Replay revocation no longer gives up when a rotation chain has lost its
  oldest records. Detecting a replayed refresh token makes the OP walk the
  chain to a node it can cascade from (RFC 9700 §2.2.2), and that walk
  abandoned the whole cascade if any ancestor was missing — so a chain whose
  earliest rotation record had been reclaimed kept every live descendant usable
  after the OP had already concluded it was compromised. Records are reclaimed
  oldest-first, so a long-lived chain — the kind an attacker has had the most
  time to work with — was the first to lose the cascade. The DynamoDB adapter
  reached this state on its own: it stamps each refresh record with a TTL at
  that record's own expiry, and the oldest record in an active chain expires
  while its descendants are still redeemable. The walk now stops at the deepest
  node it can resolve and cascades from there, which retires exactly the tokens
  a replay could still spend. A presented token that resolves to nothing, and a
  chain whose records name different clients, remain hard failures.

- Client authentication takes the same wall-clock whether the presented
  `client_id` is registered or not. Every endpoint that authenticates a client
  resolves it first, and an unresolvable id used to answer immediately while a
  registered id with a wrong secret paid the full Argon2id verification — about
  0.7 ms against 91 ms on a current laptop. The constant-time shim written to
  close exactly this gap sat behind the credential check and was therefore
  never reached from a served request, so any caller able to POST to `/token`,
  `/introspect` or `/revoke` could enumerate registered `client_id` values with
  a stopwatch and no credential of any kind. Registration-issued identifiers
  are the ones that matter here: they are unguessable by design, and the timing
  answer turned enumerating them into a single request each.
- Argon2id derivations are capped at `GOMAXPROCS` running at once, so peak
  working memory is a constant fixed at start-up instead of a figure the caller
  sets. One derivation reserves 64 MiB for the ~90 ms it runs, and because a
  wrong secret deliberately costs what a right one does, an unauthenticated
  request could commit that memory: peak heap grew linearly with concurrency,
  measured at 4.6 GiB for 72 simultaneous rejections. The cap admits no fewer
  derivations than the host has threads to run, so measured throughput is
  unchanged; callers past the cap wait rather than fail, and the timing shims
  queue with everything else so a busy OP does not answer an unknown client
  faster than a known one. Password and recovery-code verification derive
  through the same gate.
- `/bc-authorize` verifies an inbound `id_token_hint` itself before any
  `HintResolver` runs: the signature against the OP's own keyset, `iss` equal to
  the issuer, and an audience naming the client that authenticated on the same
  request (CIBA Core 1.0 §7.1). The parameter was previously handed to the
  resolver verbatim, so an implementation that read `sub` out of the payload —
  the obvious reading of the old godoc — let any CIBA-registered client address
  the authentication ceremony to a subject it was never entitled to name.
  See the note under **Changed** for what a resolver now receives.
- A detected refresh-token replay retires the whole rotation chain regardless of
  how the surrounding storage transaction settles, and regardless of how long
  the chain is. The RFC 9700 §2.2.2 cascade previously ran on transaction-bound
  substore handles, which bounded it by whatever action limit the backend's
  transaction imposes; a chain past that limit was retired only in part, and
  because the walk is breadth-first from the root, the surviving node was the
  newest one — the one an attacker presenting a stolen token holds.
- The reference relying-party implementations validate the RFC 9207 `iss`
  authorization-response parameter and fail the callback on a mismatch. The OP
  has always advertised and emitted it, but no bundled RP checked it, so the
  FAPI 2.0 example shipped without the mix-up defence the profile mandates.
- `/authorize` no longer skips the consent ceremony when the request carries
  `prompt=consent` or `authorization_details` the cached grant does not cover.
  A covering grant previously marked consent as already run before the prompt
  matrix was consulted, so an RP that asked for re-consent received an
  authorization code without the user seeing a screen, and RFC 9396 rich
  authorizations (payment amount, payee) were never displayed.
- Verifying a recovery code costs one Argon2id derivation regardless of how many
  codes the batch holds. Every unconsumed slot previously carried its own salt,
  so the only way to answer a submitted string was to derive once per slot: a
  ten-code batch turned a single short input into ten sequential 64 MiB
  derivations, letting one client drive the memory and CPU of ten at a tenth the
  request rate. Batches minted before this release keep their layout and keep
  verifying at the old cost — the OP stores only hashes, so it cannot re-derive
  a batch whose plaintext it never held, and refusing them would void every
  recovery sheet already in a user's hands at the moment they needed it. The
  affected population shrinks as users regenerate through
  `recoverykit.Replace`; the residual cost stays bounded by the batch-size cap
  and sits behind the cross-factor lockout counter. Which layout a batch has is
  a property of the batch as a whole, not of any one row: an operator who wants
  to size the remaining population compares the salt — the fifth `$`-separated
  field of the stored hash — across the slots of one subject, and finds more
  than one distinct value on the older layout. Batches minted after upgrading
  are on the new one, so the mint timestamp already on each batch is the
  cheaper filter.
- A successful recovery-code verify no longer runs faster the earlier the
  matched code sits in the batch. The scan stopped at the matching slot, so the
  elapsed time reported the slot's position — and a recovery sheet is printed in
  order, which makes that position useful to someone holding part of the list.
  Every candidate is now compared and the winner selected without a branch, on
  both batch layouts.
- A recovery slot whose stored encoding declares work-factor parameters outside
  the range the generator emits is refused before any derivation runs. A
  corrupted or tampered row could otherwise name an arbitrary memory cost and
  have the verifier honour it.
- A JARM response whose signing fails no longer falls back to delivering the
  authorization code in plain form. `response_mode=form_post.jwt` was compared
  against the string `form_post`, which never matches, so the failure path
  reached the plain-redirect branch and put the code in a URL — in browser
  history, in the `Referer` of whatever the page loaded next, and in every
  proxy log along the way. The code is now withheld entirely and the OP returns
  an endpoint-local HTTP 500 with no redirect, state, code, or OAuth error
  fields; the unredeemed code lapses at its TTL.
- A DPoP proof presented on a request that then fails client authentication is
  no longer consumed, at `/token` (every grant), `/par`, `/bc-authorize` and
  `/device_authorization` — every endpoint that requires a credential and
  accepts a proof. Proof verification
  runs before client authentication by design — RFC 9449 §8's nonce challenge
  has to be issuable before a `client_assertion`'s own `jti` is spent — but it
  also performed the replay-marking write there, which made it the only durable
  write an unauthenticated caller could drive, at their own request rate. The
  observable effect beyond the storage: a client that retried the same proof
  with corrected credentials was told the proof had been replayed. Verification
  is now split so the stateless checks stay ahead of authentication and the
  marking happens after it.
- The `Origin` allowlist enforced on state-changing `/interaction` requests no
  longer includes the origin of every registered client's `redirect_uri`. That
  list is the CORS allowlist, and reusing it here let an origin registered by
  one client post to another client's consent ceremony. The interaction gate now
  admits the issuer origin and whatever `op.WithCORSOrigins` names explicitly;
  the CORS layer is unchanged.
- The audit event raised when a JWS presents a retired key id carries the
  context of the request that presented it, so it reaches the embedder's sink
  correlated with a request id and an active trace span. It was emitted on a
  detached background context, which left the OP's highest-signal key-rotation
  event unattributable: an operator could see that a retired kid had been
  presented and not which caller did it.
- `/end_session` requires the `id_token_hint` to name the subject the session
  cookie authenticates before it skips the confirmation interstitial. Holding a
  valid hint proves possession of an OP-signed token, not ownership of the
  browser making the request, so any account holder at the same OP could
  previously force every visitor to be logged out and have their access tokens
  revoked from an `<img>` tag.
- Revoking a JWT access token now closes `/introspect` and `/userinfo` even
  when the token carries no grant id. `client_credentials` tokens have none by
  construction, so an M2M credential stayed usable for its full lifetime after
  `/revoke` (RFC 7009 §2.1).
- A passkey registration is refused when the credential ID is already held by a
  different subject, at both the library and the storage layer. The duplicate
  check previously covered only the registering subject's own credentials while
  the write was a credential-ID-keyed upsert, so a credential ID could be moved
  onto another account and unlink the authenticator of whoever held it
  (WebAuthn L3 §7.1 step 27).
- A failed WebAuthn assertion now retires the challenge it was made against.
  The orchestrator cleared the challenge on the failure path but the HTTP layer
  discarded the updated state, leaving it replayable for the rest of the
  interaction's lifetime — with no signature counter to catch the replay on the
  platform authenticators that report none.
- The brute-force counters of the DynamoDB adapter are incremented atomically.
  A read-modify-write recorded a burst of parallel `user_code` guesses as a
  single attempt, so the lockout never fired against a parallel attack.
- The credential-stuffing path can no longer be used to amplify database load:
  the lockout counter's compare-and-swap loop is bounded and honours context
  cancellation. It previously retried without limit, turning the brute-force
  defence into an O(N²) write amplifier under contention.
- Back-channel logout will not deliver to a private-network destination unless
  the deployment opts in with `op.WithBackchannelAllowPrivateNetwork`. Loopback,
  link-local, RFC 1918 and IPv6 ULA targets are refused by default, so a
  registered `backchannel_logout_uri` can no longer aim the OP's signed logout
  token at a service inside the deployment's own network.
- A panicking `LoginAttemptObserver` no longer fails the login or silently
  truncates the fan-out. Each observer is isolated, the panic is reported to the
  provider's configured logger, and the remaining observers still run — which
  matters because one of them supplies the brute-force counter. The log record
  names only the factor, so a broken observer cannot turn the operational log
  into an enumeration surface.
- Grant management refuses a client registered with
  `token_endpoint_auth_method=none`. A public client presents no credential
  beyond declaring its own `client_id`, which left the `grant_id` in the
  request path as the only thing standing between a caller and the endpoint —
  and a path segment is not a secret: it reaches proxy logs, browser history
  and `Referer` headers. Anyone who read one could enumerate what a user had
  consented to, including RFC 9396 authorization details, and delete every
  grant that subject held with that client. Confidential clients are
  unaffected; the same request from them still needs the secret or assertion.
- Fourteen bundled examples configured a provider that could not authenticate
  anyone: they enabled the `authorization_code` grant with no authenticator and
  no login flow, so `/authorize` was unreachable in practice. The interactive
  ones now carry a real password login, and the machine-to-machine ones declare
  only the grants they serve. `11-custom-consent-ui` was the starkest — the
  example is about the consent screen and had no way to reach it, and its own
  instructions told the reader to re-wire the option into a different example to
  see it work.
- `interaction.ErrorPrompt.State` is documented as attacker-controlled. It is
  the `state` parameter exactly as it arrived, unvalidated and unbounded, and on
  the error paths that fire before the client and `redirect_uri` are trusted it
  is not tied to any registered party either. A custom driver that interpolates
  it into markup without escaping turns a rejected authorization request into
  reflected XSS on the OP's own origin. The bundled drivers escape it; nothing
  said so where an embedder writing a driver would read it.
- `op.Deny.Reason` is documented as reaching the log sink unmasked. The godoc
  previously said the value sat on a redaction allow-list and was masked, and
  no such redaction exists — the reason is written verbatim to the operational
  logger under a plain `reason` attribute. **Deployments whose `Decider` puts
  an email address, an account identifier or a raw request input into
  `Deny.Reason` have been logging it in the clear** and should check what they
  put there. No behaviour changed; the guarantee never existed.
- An RP's `jwks_uri` response body is capped at 64 KiB. The previous ceiling was
  large enough that a hostile or misconfigured RP could make each fetch
  materially expensive.
- A custom grant can no longer displace the built-in token exchange.
  `op.WithCustomGrant` accepted a handler named
  `urn:ietf:params:oauth:grant-type:token-exchange` and routed to it in
  preference to the RFC 8693 implementation, so `subject_token` /
  `actor_token` validation, `act` chain construction, audience
  normalisation and `cnf` re-binding were all skipped without a word. The
  reserved set is now derived from the grants the library implements rather
  than transcribed by hand, and a test fails if a natively routed grant_type
  goes missing from it.

- An authorization request that demands fresh authentication gets it. A live
  session cookie made `prompt=login` and `max_age` no-ops on the recommended
  login-flow seam: the orchestrator read the subject the HTTP layer had
  pre-seeded from the cookie, concluded identity was already established, and
  returned a terminal result without a single credential being presented. The
  id_token then carried an `auth_time` of "now" — the moment the interaction
  record was created — with an empty `acr` and no `amr` at all, so an RP using
  `max_age` as a step-up gate before a sensitive operation was told the user had
  just re-authenticated when nobody had. Whether the chain runs is now decided by
  whether this chain bound the subject, the requirement travels from the request
  matrix into the orchestrator state, and the single terminal both surfaces share
  fails closed rather than emitting a result with no factors behind it.

- Picking a different account no longer bypasses the request's freshness and
  authentication-context constraints. The account chooser copies the selected
  session's assurance onto the response, but `max_age` and `acr_values` had been
  evaluated at entry against the *cookie* session — a different session from the
  one the chooser binds — so selecting an older or weaker account yielded an
  authorization code carrying an `auth_time` days in the past and an `acr` below
  what the request required. The constraints are now re-applied to the session
  that actually backs the response, using the dispatcher's own predicates so the
  two gates cannot drift; a stale pick ends in `login_required`, a too-weak one
  in `unmet_authentication_requirements`, and `prompt=login` runs the factor
  chain instead.

- Scopes removed at a re-consent screen are removed from the grant. Unchecking
  a scope narrowed the authorization code but left the stored grant wide, so the
  next request for the same scopes was covered by that grant, skipped the consent
  screen entirely and issued a code including the scope the user had just
  withdrawn. Consent decisions now amend the grant in both directions; silent
  re-stamping and first-party auto-grant stay widen-only. An empty approval is
  recorded as an approval of nothing rather than read as "no ceremony ran".

- `/token` enforces both the Provider's configured grant set and the
  authenticated client's own `GrantTypes`. Neither was consulted: narrowing a
  compromised client's registration left its outstanding authorization codes
  redeemable and its refresh chain rotating indefinitely, and a grant left out of
  `op.WithGrants` was accepted by the endpoint while discovery advertised the
  smaller set. Both gates now run before any credential record is read, so a
  refused request consumes nothing, and the advertised set and the accepted set
  are one projection.

- A DPoP proof cannot carry an `iat` far enough into the future to escape the
  freshness window (RFC 9449 §11.1). The check took the difference between now
  and the claim, and that subtraction saturates: a timestamp beyond the
  representable range produced a "distance" smaller than any window, so a proof
  minted with a year-9999 `iat` was accepted indefinitely. The same unchecked
  value also set how long the replay marker was retained, which on a persistent
  JTI store meant an entry that never expired. The window now compares instants,
  and marker retention is bounded by what the window itself can admit.

- `/userinfo` resolves the OIDC Core 1.0 §5.5 `claims` payload from the grant the
  presented access token descends from, not from whichever grant is currently
  active for the same (subject, client_id) pair. A client holding several grants
  for one user — Grant Management's `create` action mints a new grant per
  authorization — could read claims authorized only on a sibling grant. Applies
  to the JSON and JWT response shapes, to JWT and opaque access tokens, with and
  without pairwise subjects.

- A relying party's `Cache-Control: max-age` on its JWKS may now only shorten how
  long the OP caches that keyset, never extend it. An RP advertising a year meant
  a key it had withdrawn stayed valid for `client_assertion` authentication, and
  stayed in use as an outbound JWE recipient, until the OP process restarted. The
  ceiling is applied where the freshness hint is read and again where the cache
  stores it, so one edit cannot reopen it.

- `PUT /register/{client_id}` no longer fills an omitted `scope` member with the
  OP's entire public scope catalogue. A dynamic client registered for `openid`
  acquired every catalogued scope by submitting one update that simply left the
  member out, and could then obtain tokens for scopes it had never been granted.
  The shared metadata validator can no longer enlarge what was submitted; see
  **Changed** for what an omitted `scope` does now.

- A detected refresh-token replay retires the chain even when the OP cannot
  walk it. Resolving the chain root climbs parent pointers under a limit meant
  as a defence against a corrupted pointer graph, but nothing bounded an honest
  rotation history — refreshing every five minutes reaches the limit in a few
  days — and past it the cascade did nothing at all: the request answered
  `invalid_grant` while every live successor of the compromised chain stayed
  spendable, and the grant tombstone that would have stopped its JWT access
  tokens was skipped along with it. Any outcome in which the chain-scoped
  cascade cannot be shown to have run now escalates to revoking every refresh
  token issued under the grant, and the tombstone is written from the presented
  token's own grant rather than from a root the walk may never reach.

- The Redis session adapter decides chooser-group membership from the session
  record rather than from the secondary index. A session that moved to another
  chooser group was still listed under the group it left whenever the
  cross-group index eviction did not land — and that eviction was a bare command
  whose error was discarded — so another user's account could appear in the
  chooser, and "sign out everywhere" could destroy their session and fire
  back-channel logout for it. Rejected entries are now dropped from the index on
  read, and the eviction is issued inside the same transaction as the new
  group's index write, so a failure is reported instead of ignored.

- Device-code and CIBA redemptions no longer use the redemption secret as the
  grant's identity. `device_code` and `auth_req_id` are bearer credentials the
  store contract requires backends to keep hashed, but the redeemed record's ID
  was passed downstream as the grant identifier — so the raw value landed in the
  `gid` claim of a signed, unencrypted access token, in three storage columns as
  plaintext, and in the audit stream. The value was already consumed and could
  not be replayed, but it reached resource-server logs, APM traces and SIEMs, in
  the exact form the hash-on-store contract exists to prevent.

- A device-code or CIBA record approved without a subject can no longer produce
  a token. Such a record yielded a `200` carrying an id_token with `"sub": ""` —
  which a relying party that checks only signature, issuer and audience accepts,
  then maps to the empty-string key, conflating accounts — while a
  refresh-eligible client on the same record got a `500` instead, so the outcome
  depended on the client's registration. Rejection is now uniform, and the
  signing routines refuse an empty subject regardless of which grant asked, so a
  future grant that skips its own check cannot mint one either.

- A pushed authorization request selecting a JARM `response_mode` on an OP with
  no JARM signer is refused at `/par`, and so is a request that omits
  `response_mode` under FAPI 2.0 Message Signing. Both were previously answered
  with `201` and a `request_uri` that `/authorize` then refused, after the
  browser had already left — the relying party pushed precisely to learn this
  synchronously (RFC 9126 §2.3). The two endpoints now read one shared policy
  rather than each holding its own flag.

- The interaction ceremony routes answer cross-origin requests only for the
  OP's own issuer origin and origins passed to `op.WithCORSOrigins`. State
  changes on those routes were already guarded by that narrow list, but the CORS
  layer wrapping the same routes used the widest one — every registered
  redirect_uri origin — and returned `Access-Control-Allow-Credentials: true`,
  so a client registered on a sibling subdomain could make a credentialed fetch
  to another client's in-flight ceremony and read its CSRF token and account
  list. `SameSite=Lax` does not stop a same-site cross-origin read. The token,
  userinfo, introspection, revocation and PAR endpoints keep the wide list.

- `/end_session` no longer reports a sign-out it never performed. When the
  session store could not answer the lookup, the failure was indistinguishable
  from "this browser has no session": the OP cleared the cookie, rendered the
  signed-out page or redirected to `post_logout_redirect_uri`, raised no audit
  event, and — on a request carrying an `id_token_hint` — skipped the CSRF gate
  on the strength of having nothing to terminate. The session row and the
  subject's tokens survived behind a successful-looking logout. Such a request
  now answers 503, records `session.destroy_failed`, and keeps the cookie so a
  retry can still name the session.

- An authenticator failing because its backend is down is no longer recorded as
  a rejected credential. A store timeout or a misconfigured codec reached the
  same path as a wrong password, so `login.failed` / `mfa.failed` fired and the
  attempt was published to `op.LoginAttemptObserver` — during an outage a
  deployment driving lockout from that feed locked its users out, and the audit
  stream read as credential stuffing. Only a credential the OP actually judged
  is reported; a fault is logged and surfaced unchanged.

- The DynamoDB adapter decides replay-marker and backchannel-request ownership
  in a single conditional write. Taking over an expired marker was a read, a
  decision and an unconditional put, so two concurrent callers seeing the same
  expired record were both told they had succeeded — accepting one DPoP proof,
  or one `private_key_jwt` / `client_secret_jwt` assertion, twice. At most one
  caller now succeeds; the rest get `ErrAlreadyConsumed` / `ErrAlreadyExists`.

- A sealed refresh retry response stops being readable once the predecessor
  refresh token's own expiry has passed. The response is the token payload the
  OP replays inside the rotation grace window, and the store contract requires
  it to be retained no longer than the token it was cached against — but the
  in-memory adapter had no reclamation path for a committed entry at all, so a
  long-running process accumulated one encrypted token response per rotation
  forever, and the SQL adapter kept serving one for as long as any sibling
  chain under the same grant stayed live. A client presenting a predecessor
  that expired during the window now takes the ordinary expired-token path.

- The refresh-token replay event reaches the log with the field that identifies
  which rotation chain was replayed. The value is an irreversible fingerprint,
  but its key name contained "token", so key-name redaction replaced it with the
  sentinel and the OP's most security-relevant event arrived with nothing to
  correlate on. The same collision blanked the device-code revocation record's
  cascade tallies. Separately, the URL masker did not treat `#` as a pair
  boundary, so the first — and most sensitive — parameter of every
  fragment-mode redirect survived masking verbatim.

- `op.WithAllowInsecureBackchannelLogoutForDev` reaches loopback and nothing
  else. The option is documented as flipping both the registration rule and the
  delivery gate for `127.0.0.1`, `[::1]` and `localhost` only, but it lifted the
  deliverer's deny-list outright, so a client registered with
  `backchannel_logout_uri = "https://10.0.5.12/logout"` had a signed Logout
  Token POSTed into RFC 1918 space — a dev convenience that handed anyone able
  to register a client an SSRF probe against the OP's internal network. Link-
  local, RFC 1918, IPv6 ULA and the unspecified address are now refused under
  this option at the URL check, the DNS lookup, the dial and every redirect hop,
  and a registered `localhost` is admitted only while it resolves to a loopback
  address. Reaching a relying party on a private network remains available, as
  before, through `op.WithBackchannelAllowPrivateNetwork`; deployments that were
  relying on the dev option for that reach must name it explicitly.
- A recovery code that `store.RecoveryStore.Consume` reports as spent is
  actually spent. The bundled SQL, in-memory and DynamoDB implementations used
  the caller-supplied `ConsumedAt` as both the "still unconsumed" predicate and
  the value written, so a batch reaching `Consume` without a stamp left the slot
  redeemable while the caller was told it had been used — the same single-use
  code kept working for anyone holding it. The engines did not even agree on
  the answer: SQLite and PostgreSQL returned success and left the slot open,
  MySQL reported `store.ErrAlreadyConsumed` against a slot nobody had ever
  consumed, and DynamoDB's conditional write stored the zero its own condition
  required the slot to already hold. The same shape reached
  `store.EmailOTPStore.Consume`, which carries the same post-condition: a
  challenge written back unstamped still read as pending, and the generation the
  write advanced did not stop the next reader from redeeming it again. Each
  implementation now stamps the record itself, honouring a caller-supplied
  reading and falling back to its own clock, which also removes the dependency
  on whether a backend counts matched or changed rows. Both `Consume` contracts
  state the guarantee: a nil return means the stored record carries a non-zero
  `ConsumedAt`.

- A risk assessor's `RiskRequire` directive demands its named factors on the
  `op.WithLoginFlow` surface. Only `Decision` and `Score` were read there, so
  `RequiredFactors` was dropped without a warning: an assessor that answered a
  suspicious sign-in by demanding a second factor got a session issued on the
  password alone, at exactly the assurance it had refused. The legacy
  `op.WithAuthenticators` chain has always honoured the directive, which made
  this a silent loss of step-up for anyone who migrated to the recommended
  seam. The demand is now recorded when the assessor is consulted and
  discharged at the single point every LoginFlow grant passes through, so an
  embedder `Decider` answering `Allow` cannot release a chain that still owes a
  factor. When no declared step can produce a demanded factor type the attempt
  fails closed with `authn.ErrNoEligibleAuthenticator`. `RiskOutcome.MinAAL`
  remains non-applicable on this surface and its godoc says so.

- `/introspect` requires a confidential client, and refuses one that is public
  or registered with `token_endpoint_auth_method=none` with
  `401 invalid_client` before the `token` parameter is read. A public client
  authenticates by naming its own `client_id`, so the endpoint was answering
  RFC 7662's active/inactive question to any caller who could spell one — a
  token-status oracle over every token whose audience the deployment let a
  public client reach, and a storage lookup an unauthenticated caller could
  drive at their own request rate. The gate runs ahead of the token lookup, so
  a refused request reads nothing. See **Changed** for the migration note.

- Refresh rotation revalidates the RFC 9396 `authorization_details` selection
  inside the transaction that writes the successor token. The selection was
  computed from a read taken before that transaction, so a grant amended
  between the two — a re-consent that narrowed it, a concurrent
  grant-management action — yielded an access token stamped with rich
  authorizations the live grant no longer covered. The grant is now re-read
  after `Consume` and a divergence rolls the transaction back, leaving the
  predecessor redeemable so the client can retry. Moving the preflight read
  ahead of the transaction also removes the stale SQLite WAL snapshot it
  established, which had been failing the later `Consume` with
  `SQLITE_BUSY_SNAPSHOT`.

- Outbound relying-party JWKS loads are capped at 64 distinct URLs in flight
  across the process, with a per-component share that can only narrow that
  ceiling and never widen it. A deployment running open dynamic registration
  accepts a `jwks_uri` from anyone, and nothing bounded the fan-out: a burst of
  `private_key_jwt`, JAR or `self_signed_tls_client_auth` requests naming
  distinct unfetched URLs turned one inbound request each into an outbound
  socket and goroutine, aimed at a host the registrant chose. The gate is
  non-blocking and fails closed — a refusal surfaces as a transient error, is
  kept out of the negative cache, and releases the forced-refresh marker, so
  the next caller retries as soon as a slot frees rather than inheriting a
  cached failure.

### Fixed

- `op/storeadapter/sql/schema/MIGRATIONS.md` names every index the current
  schema carries. Nine added since `v1.0.0` — seven on `expires_at` columns
  and two on `oidc_grants`, keyed on `client_id` and on
  `(client_id, subject, updated_at)` — were only ever created by a fresh
  install. SQLite and PostgreSQL declare their indexes as separate
  `CREATE INDEX IF NOT EXISTS` statements and so acquire them on the next
  `Migrate()`, but MySQL declares them inline in `CREATE TABLE`, which
  `CREATE TABLE IF NOT EXISTS` skips outright: an existing MySQL installation
  never acquired them and had no self-healing path, leaving the retention
  sweeps and the client-scoped grant lookups running without an index. The
  document now carries the dialect-specific statement for each, and states
  that on MySQL it is the only path.

- A remote fetch collapsed behind the shared cache outlives the caller that
  abandoned it. The loader ran on the context of whichever caller won the
  race, so that caller navigating away cancelled the fetch for every other
  request waiting on the same result — they all received `context.Canceled`
  for work none of them had abandoned. The cache detaches cancellation itself
  now rather than leaving it to each caller to remember, which is what the
  sector resolver had not: the JWKS fetcher carried its own detachment and the
  sector fetcher did not. Both keep their own request timeouts.

- `/authorize` requests carrying a `request_uri` share one HTTP client. The JAR
  fetcher built a client, transport and connection pool inside the request
  path, so every such request opened a fresh connection to the relying party
  and discarded the pool afterwards. It now runs through the same guarded fetch
  envelope the JWKS and sector fetchers use, built once when the handler is
  mounted. Every gate is unchanged — SSRF checks at URL and dial time,
  HTTPS-only, no redirects, 2xx only, and the body cap — and the media-type
  rule stays at the call site because this endpoint must admit a response with
  no `Content-Type` at all, which an allow-list cannot express.

- Dynamic client registration parses the request body once. A second full
  decode into a generic map ran on every registration and update to answer a
  question nothing read, so an unauthenticated caller could charge the OP one
  allocation per member of a body they sized themselves.

- `patterns.Paginate` returns a page that does not alias the caller's slice.
  Sorting or otherwise writing to a returned page reordered the input it was
  taken from.

- The account chooser renders as a usable page on the zero-configuration HTML
  surface. `prompt=select_account` reaches an interaction the default
  `op/interaction.HTMLDriver` had no branch for, so the RP's user was served a
  page listing no accounts at all and asking them to type an opaque
  `session_id` they have never seen, labelled with a raw message key because
  the shipped locale bundles had no entry for it, under a heading that was the
  raw prompt identifier. `AddAccountURL` was not rendered, leaving an account
  outside the group unreachable. The page now emits one submit control per
  account carrying that account's session identifier, an add-account link when
  the OP would honour one, and an explanatory line instead of an empty form
  when the chooser group has no members. `ChooserAccount.DisplayName` is
  resolved from the `name` claim on the matching `store.User` — the same claim
  the `profile` scope releases at `/userinfo` — so the label a user picks by
  matches the one the RP will see; a row whose label cannot be resolved is
  still listed. The bundled `en` and `ja` catalogues gained the chooser and
  consent entries they were missing, and the captcha field key they carried
  under a name no field emits was corrected to the emitted one.

- `op.New` warns when `WithMTLSProxy` or `WithMTLSRootCAs` is set without
  `feature.MTLS`. Neither option is read in that combination, so the OP issues
  plain bearer tokens while the configuration reads as certificate-bound. The
  godoc on both options now names the dependency; the constants
  `op.AuthTLSClientAuth` and `op.AuthSelfSignedTLSClientAuth` now say they
  cannot be selected in this release and point at `op.AuthPrivateKeyJWT`.
  `AuthMethod.Valid()` is unchanged — it reports whether a name is one this
  type enumerates, which is a different question from whether this OP can
  negotiate it.

- `op.WithClaimsParameterSupported(false)` now stops the OIDC Core §5.5
  projection it always said it stopped. Discovery and the request parsers
  honoured the flag, but a grant established while the parameter was enabled
  kept releasing the claims it had recorded — into `/userinfo` and into every
  id_token, through refresh rotation, indefinitely. An operator turning the
  parameter off after an incident therefore changed nothing for the
  authorizations that already existed, which is the case the switch is for.
  The gate is on the read path: the claims stay on the grant as the record of
  what the user consented to, and turning the option back on restores the
  projection. Claims released because a scope grants them are unaffected.

- `/token` rejects a repeated `authorization_details` with `invalid_request`
  instead of resolving it to the first occurrence. RFC 6749 §3.1 forbids
  sending a parameter more than once, and the endpoint enforced that through a
  list the parameter was missing from, so a request carrying two payloads was
  answered with an access token stamped from one of them — the differential an
  intermediary reading the other occurrence relies on. `/authorize` and pushed
  authorization requests were never affected; they parse through a shared
  table that already covered it. `resource` stays repeatable, as RFC 8707 §2
  requires.

- The godoc on ten catalogued audit events no longer claims they fire. Beyond
  the four now wired above, `op.AuditMFARequired`, `op.AuditStepUpRequired`,
  `op.AuditStepUpSuccess`, `op.AuditConsentGrantedDelta`,
  `op.AuditConsentSkippedExisting`, `op.AuditConsentRevoked`,
  `op.AuditLogoutRPInitiated`, `op.AuditPKCEViolation`,
  `op.AuditRedirectURIMismatch` and `op.AuditAlgLegacyUsed` are catalogued
  vocabulary the OP does not emit, and each now says so along with the signal
  to use instead where one exists. An absent event among them means "not
  instrumented", not "did not happen" — the previous wording made the opposite
  reading reasonable, which is the worse way for an alert to be wrong.

  `op.AuditCIBAAuthDeviceApproved` and `op.AuditCIBAAuthDeviceDenied` are
  corrected the same way: the authentication device calls
  `store.CIBARequestStore.Approve` / `Deny` directly and no library code sits
  between that call and the store, so the OP has nowhere to observe the
  decision. The names stay catalogued so a deployment raising them from its
  own authentication device lands in the same vocabulary.

  A test now enforces the distinction mechanically — every catalogued name
  must either be reached by an in-tree emitter or be declared unemitted with a
  reason, and a declaration that goes stale because the emitter later lands
  fails just as loudly as a missing one.

  Step-up is the clearest case: the OP has no step-up state machine at all.
  `op.StepUpChallenge` builds the RFC 9470 challenge value and the resource
  server that sends it owns the decision, so the events belong to the
  embedder's pipeline rather than the OP's.

- A JAR failure gets the same description at every endpoint that consumes a
  signed request object. `/authorize`, `/par` and `/bc-authorize` each carried
  their own copy of the sentinel-to-description table, and the copies had
  already drifted: only one described a request object missing `iat`, and none
  described a rejected `typ` header, so those failures reached operators as a
  bare "request object verification failed" with the actual cause discarded.
  The catalogue now lives beside the sentinels it describes and a test fails
  when a sentinel has no entry. The wire code is still each endpoint's own —
  CIBA Core §13 has no `invalid_request_object` to return.
- `/authorize` and `/par` are handed one request-validation policy rather than
  each assembling its own from eight separate flags. The two are consecutive
  gates on a single request, so a requirement honoured at only one of them
  lets `/par` mint a `request_uri` whose one-time value the client then spends
  on a request `/authorize` refuses, stranding the user with no way forward.
  The endpoints had not diverged, but nothing prevented it: adding a policy
  bit meant editing five places and any four of them was a silent partial fix.
- The SQL adapter preserves integer fidelity when reading claim maps back out
  of the database. `decodeObjectArray` used `json.Decoder`+`UseNumber` for the
  `authorization_details` column, but `decodeMap` — which reads user claims,
  grant claims and refresh-token extras — decoded with the default settings,
  widening every JSON number to `float64`. Anything past the float64
  integer-exact range came back rounded: an upstream account id or order
  number carried as a custom claim reached the ID token and `/userinfo` as a
  different value than the one stored. The rounding was deterministic, so
  every read agreed with every other read and nothing downstream could notice.
  The DynamoDB adapter already decoded its whole document this way.
- The SQL adapter recognises a unique-constraint violation on a MySQL or
  PostgreSQL server that does not speak English. The classifier matched only
  the server's message text (`duplicate entry`, `duplicate key value`), which
  both engines translate under `lc_messages`, so on a localized server a
  duplicate insert surfaced as a generic storage error instead of
  `store.ErrAlreadyExists` — a replayed JTI or a colliding client registration
  reported the wrong reason and the wrong audit signal. The check now leads
  with the identity each driver renders itself in Go and cannot translate:
  go-sql-driver's `Error <number>` prefix and pgx's `(SQLSTATE ...)` suffix.
  The English phrases remain as a fall-back.
- The reference SQL schema indexes every column its retention sweeps and
  cascades filter on: `expires_at` on authorization codes, PAR records,
  interactions, sessions, access tokens and consumed JTIs, and `client_id` on
  grants. The grants table carried a composite index leading with `subject`,
  which cannot serve the client-scoped cascade a client deletion runs. Without
  these the sweep scans, and on MySQL an unindexed `DELETE` locks the rows it
  examines rather than the rows it removes, so the reclamation job contends
  with live traffic in proportion to the backlog it exists to clear. Existing
  databases do not gain the indexes automatically: re-running the SQLite or
  PostgreSQL schema adds them, while MySQL declares indexes inside
  `CREATE TABLE` and needs an explicit `ALTER TABLE`.
- Deleting a dynamically registered client on the DynamoDB backend leaves
  nothing live bound to it. The adapter implemented `store.RevokeByClient` on
  refresh tokens only, and the endpoint runs the cascade by probing each
  client-keyed substore for that extension — so the grant rows and the JWT
  access-token registry rows were skipped without a word. The grants table is
  the one table with no TTL, so those rows outlived the client indefinitely and
  kept a deleted application listed in every "applications you have authorized"
  view built on `store.GrantStore.ListBySubject`. Grants and both access-token
  registries now implement the extension. `CreateTables` adds the secondary
  index the new access-token cascade queries to a table that predates it, so an
  existing deployment converges by re-running it rather than by provisioning the
  index by hand. The shared contract suite now fails a backend that implements
  the extension on some of its client-keyed substores and not others, instead of
  skipping the substores it cannot reach.
- The DynamoDB adapter returns an expired Initial Access Token from
  `GetByHash` instead of reporting it absent. Its lookup went through the
  adapter's expiry-filtering read, so a lapsed IAT was indistinguishable from
  one that never existed — the registration endpoint told the client
  "invalid" rather than "expired" and emitted the wrong audit event, on that
  backend only. The library owns this expiry gate; the store contract now says
  so, and the shared contract suite checks it.
- `store.PushedAuthRequestStore.Consume` returns a nil record alongside
  `ErrAlreadyConsumed` on every backend. DynamoDB returned the record, so a
  replayed `request_uri` handed back the entire pushed authorization request
  on one backend and nothing on the others. A failed consume should not yield
  a usable request; the contract now requires the nil and the shared suite
  checks it. `AuthorizationCodeStore.Consume` still returns its record on
  replay, deliberately — RFC 9700 requires identifying the grant to revoke.
- Every `response_mode=form_post.jwt` fallback is delivered as a self-posting
  form rather than a 302. The signing-failure, encryption-failure and
  `unsupported_response_mode` paths all redirected, which contradicts the
  response mode the RP asked for and puts the parameters in a URL.
  `query.jwt`, `fragment.jwt` and bare `jwt` still redirect, as they should.
- The SPA shell serves `Referrer-Policy: same-origin` and `Pragma: no-cache`.
  Its own documentation said it mirrored the HTML driver's hardening and it
  omitted both; the shell URL carries the interaction id, which is exactly the
  value a `Referer` must not leak. The policy is `same-origin` rather than
  `no-referrer` because the shell's own fetches would otherwise present
  `Origin: null` and be refused by the CSRF gate.
- A JAR failure at `/authorize` renders through `interaction.Driver.RenderError`
  when the caller prefers HTML, instead of always returning raw JSON. Under a
  FAPI deployment every request is a JAR request, so this was the one error
  class a browser user met as an unstyled JSON body. Status codes and error
  codes are unchanged, and a non-browser caller receives the same bytes as
  before.
- `/jwks` honours a weak entity-tag in `If-None-Match`, as RFC 9110 §8.8.3.2
  requires for that header. Weak validators were treated as non-matching, so a
  client or intermediary that returned the OP's own ETag in weakened form was
  answered with the full key set instead of a 304. The response ETag is still a
  strong validator; only the comparison changed.
- `/jwks` no longer re-serialises and re-hashes the key set on every request.
  The rendering is memoised and re-derived when the published document changes,
  which for the encryption half happens on the wall clock rather than on a
  rotation event: entries past their `NotAfter` drop out of the document, and a
  cache that missed that would keep advertising a recipient key the OP has
  stopped decrypting for.
- A captcha-enabled deployment is usable. The token the challenge collects was
  never read from the submission and the prompt advertised no field to carry
  it, so crossing the failure threshold locked the user into a challenge loop
  with no exit. The challenge now also interposes on the failure that crosses
  the threshold rather than only on a fresh dispatcher entry, which previously
  made it reachable only by reloading the interaction.
- A silent re-authorization stamps the current session's `auth_time`, `acr` and
  `amr` on the grant. The request was validated against the session while the
  id_token reported whatever an older ceremony had recorded, producing login
  loops under `max_age` and overstating assurance under `acr_values`.
- An RP whose `jwks_uri` publishes a key type go-jose does not support (X25519,
  Ed448) is no longer locked out entirely. The set is parsed key by key and
  unusable members are skipped, per RFC 7517 §5. Applies to `private_key_jwt`,
  JAR, dynamic client registration and `self_signed_tls_client_auth`.
- A cancelled request can no longer poison the JWKS cache. `context.Canceled`
  and `context.DeadlineExceeded` are no longer cached as fetch failures, and
  the fetch runs on a context detached from the caller's, so an unauthenticated
  client could previously keep an RP's JAR and `private_key_jwt` authentication
  failing by disconnecting mid-fetch.
- `/end_session` carries `client_id` through its confirmation form. Logout
  failed with a 400 for every RP using the `client_id` +
  `post_logout_redirect_uri` form of the request — the most common one.
- Grant management accepts `private_key_jwt`. Its GET and DELETE operations
  read the assertion from the query string, which is the only channel a
  bodyless request has; `client_secret` in a query string is refused outright.
  The endpoint previously returned 401 for every request under the FAPI 2.0
  profiles that mandate `private_key_jwt`.
- A request object stays valid for the window the FAPI 2.0 profiles grant it.
  The profile sets a 60-minute lifetime while the request-object verifier capped
  `iat` age at a fixed 10 minutes and checked that first, so an object that was
  conformant by the profile's own arithmetic was refused with
  `invalid_request_object` part-way through its declared lifetime.
- `/authorize` and `/par` refuse a `dpop_jkt` commitment when DPoP is not
  enabled, instead of answering with a code or a `request_uri` whose only
  possible outcome at `/token` is `invalid_grant` (RFC 9449 §10.1). The check
  runs after request-object merging, so a value carried inside a signed JAR is
  covered too.
- The DynamoDB store adapter honours its own transaction contract on the
  revocation paths. `RevokeChain`, `RevokeByGrant`, `RevokeByJTI`, `RevokeByID`,
  `RevokeByClient` and the retry-response read reached the table directly even
  through a transaction handle, so a rollback could not take them back and a
  read could not see what the same transaction had just written.
- The Redis store adapter's plaintext-link warning reaches an operator in the
  bundled sample and demo binaries. Both passed a no-op sink to
  `oidcredis.WithDevModeAllowPlaintext`, so the one signal the adapter makes a
  required argument was discarded by the two files an embedder is most likely to
  copy. `cmd/op-demo` additionally now admits a plaintext `redis://` DSN only for
  a loopback engine and refuses to start otherwise, with the DSN redacted in the
  message.
- `op.WithOpenIDScopeOptional` reaches the token endpoint, so a pure OAuth 2.0
  deployment receives refresh tokens from the authorization-code, device-code
  and CIBA grants instead of only from custom grants.
- A `composite.Store` can be combined with dynamic client registration. Both
  capability checks now consult the store's accessor before falling back to a
  bare type assertion, so the documented hot/cold layout and RFC 7591/7592 are
  no longer mutually exclusive.
- The DynamoDB adapter's refresh rotation writes the successor token and its
  retry-cache entry as one transaction. A partial write made the client's
  legitimate retry look like a replay and revoked the whole chain.
- Concurrent revocation cascades against one grant converge on the widest
  window on DynamoDB. Both tombstone horizons widen under guarded updates
  instead of being replaced, so a cascade can no longer narrow another's.
- Concurrent authorizations against one grant no longer lose each other's
  amendments on DynamoDB. Grants carry a version and a losing write reports
  `store.ErrConflict` rather than dropping the other's `authorization_details`,
  `ACR` or `AuthTime`.
- `X-Forwarded-Proto` and `X-Forwarded-Host` are read as the header chains they
  are. A two-proxy deployment produced a scheme of `"https, https"`, which
  corrupted every issuer-relative URL and the DPoP `htu` comparison.
- The CORS preflight advertises `X-CSRF-Token`, the header the interaction
  handler actually reads. The documented cross-origin SPA pattern was silently
  blocked by the browser. `Access-Control-Allow-Origin` also echoes the
  canonical origin the allowlist matched rather than the raw request header.
- `op.WithCIBAMaxExpiresIn` bounds the lifetime applied when the client omits
  `requested_expiry`; a larger explicitly configured default is rejected at
  construction.
- A custom grant handler that sets only `CustomGrantResponse.Subject` and
  returns a `BoundAccessToken` no longer fails with `server_error`. The
  documented fallback chain was not the one the code took, so the field the
  godoc told handlers to use was the one path that did not work.
- A custom grant handler that omits the access-token TTL gets the provider's
  default rather than `expires_in: 0`. The response was a 200 carrying a token
  the client discarded on arrival, which fails without a symptom to search for.
- A device or CIBA client polling exactly as instructed is no longer driven to
  `access_denied`. On `slow_down` the OP raised its own interval by doubling it
  while RFC 8628 §3.5 and CIBA Core §11 tell the client to add five seconds, so
  the two diverged within a few rounds and the abuse counter fired on a client
  that had done nothing wrong. The OP now adds the same five seconds. It also
  allows a one-second undershoot before counting a violation, because the OP
  measures the gap between arrivals while the client measures the gap between
  sends — jitter alone put roughly half of an on-time client's polls marginally
  early. The absolute floor that catches a tight polling loop is unchanged.
- `verification_uri_complete` is assembled as a URL rather than by string
  concatenation. A `verification_uri` carrying a query produced
  `…?tenant=acme?user_code=…`, so a device that only renders a QR code showed a
  link the user code never reached, with nothing reporting an error.
- RFC 8693 token exchange accepts an OP-issued `id_token` as the
  `subject_token`. Every path through it previously failed: the code read the
  scope from a `scope` claim, which this OP's id_tokens do not carry, so the
  derived scope was always empty and no request could satisfy the subset check.
  The scope now comes from the durable grant the id_token resolves to, which
  also means the exchange stops working the moment consent is withdrawn and can
  never yield more than a refresh of that grant would. An id_token issued to a
  client enrolled for pairwise subjects still cannot be exchanged — its `sub` is
  the projected value while the grant holds the OP-internal one — and is refused
  rather than exchanged on rights the provider cannot establish.
- The refresh grace window no longer returns 500 on a deployment without
  retry-response encryption keys. Those keys are only mandatory when the
  authorization-code grant is enabled, so a CIBA-only, device-code-only or
  custom-grant-only OP failed on every grace retry. A missing cache now answers
  the same `invalid_grant` a retry past the window gets — indistinguishable on
  the wire, and with no chain revocation, since the successor is live and the
  client did nothing wrong.
- Discovery no longer advertises encryption support the OP cannot provide.
  `id_token_encryption_*`, `userinfo_encryption_*`, `authorization_encryption_*`
  and `introspection_encryption_*` were published whether or not an encryption
  keyset was configured, so an RP could register encrypted-response metadata
  against an OP with no key to satisfy it.
- `op.WithSupportedEncryptionAlgs` is enforced rather than merely advertised. The
  allowlist now gates inbound decryption, outbound encryption and the algorithms
  dynamic client registration will accept, so narrowing it actually narrows what
  the OP will do.
- `op.WithJWKSHTTPTransport` reaches the encryption-key fetcher. A deployment
  that supplied a pinned or proxied transport had it applied to signing-key
  fetches only, and encryption-key fetches quietly used the default transport.
- Deleting a client now stops the JWT access tokens already issued to it.
  `/userinfo`, `/introspect` and token exchange require the client named by the
  token's `client_id` claim still to be registered. The deletion cascade could
  not reach these tokens: a grant tombstone is keyed on `grant_id` and a
  deletion produces no list of grants to write tombstones for, and a
  `client_credentials` token carries no grant at all, so it stayed usable until
  `exp` — including at `/userinfo`, which needs no client authentication and so
  kept releasing the user's claims to a deleted client's bearer. Deployments on
  `store.RevocationStrategyNone` are unaffected, as that strategy declares that
  no per-token state is consulted. Embedders that mint access tokens outside the
  client registry are also unaffected: an absent `client_id` claim, or a
  deployment with no client registry wired, skips the check rather than failing
  closed.
- `api/experimental.txt` now records exemptions declared on a package doc.
  `op/interaction` and `op/storeadapter/dynamodb` have each carried an
  "Experimental:" marker on the package comment since before `v1.0.0`, but the
  generator only read declarations, so neither appeared in the file — and the
  file's contract is that anything absent from it is stable. Embedders reading
  the manifest rather than the package documentation were told the `Driver`
  seam was covered by the SemVer promise. Both packages are listed now, as a
  `*` row meaning the marker covers everything the package declares.
- Three "Stable since" godoc markers named the wrong release.
  `recoverykit.Kit` and `recoverykit.Clock` were added after `v1.0.0` and
  claimed to have been stable since it; `op.WithBackchannelAllowPrivateNetwork`
  shipped in `v1.0.0` and had been changed to claim a later one. The marker is
  what an embedder reads to decide whether a symbol can be depended on at a
  given release, so naming the wrong one answers that question wrongly in both
  directions — it invites a dependency that cannot be satisfied, and it hides
  one that can.
- `api/stability.txt` records every "Stable since" marker together with its
  version, and the build now rejects two things it previously accepted: a
  version that differs from the one recorded for that symbol in an earlier
  release, and a newly marked symbol claiming a release the report already
  enumerates in full. The report is also derived from struct fields, which the
  generator did not read before; several documented fields carry markers.

- Submissions are validated against the outstanding prompt's declared fields
  before any authenticator or interaction sees them. `FieldSpec`'s `Required`,
  `MinLen`, `MaxLen` and `Pattern` were documented as orchestrator-enforced in
  six places and enforced nowhere, so a custom authenticator — written against
  that promise — received whatever fitted inside the driver's 32 KiB body cap.
  The check runs from the field list persisted with the issued prompt rather
  than from anything the client sends, at one point ahead of all four dispatch
  routes.

- An issuer that carries a path serves its discovery document at
  `<issuer>/.well-known/openid-configuration` as well as at
  `/.well-known/openid-configuration/<issuer-path>`. Only the second form was
  mounted, so a relying-party library or conformance suite that appends the
  well-known suffix to the issuer — which is what OpenID Connect Discovery 1.0
  §4 specifies — received a 404 from every multi-tenant path-issuer
  deployment, with no way around it through the public option surface. Both
  forms serve one cached document. Bare-host issuers are unchanged.

- `oidc_token_issued_total` labels each issuance with the grant that actually
  produced it. A refresh token minted through the device-code or CIBA grant was
  counted as `grant_type="authorization_code"`, which the metric's own Help text
  and the bridge's comment both asserted was impossible. The label is now
  derived from the chain origin the OP persists, through a closed projection —
  a value of any other shape, including anything a request could supply, maps to
  `unknown` rather than falling back to a grant name.

- The counter inventory in the Prometheus example lists every metric the library
  registers. Two were missing — `oidc_custom_grant_events_total` and
  `oidc_logout_failures_total` — and that inventory is the only place an
  operator can discover them, so nobody could alert on custom-grant outcomes or
  on logout persistence failures. The example's list, the public boundary test
  and the registered set are now held equal by a test rather than by hand.

- A cross-factor lock that has expired stops being re-applied. After the
  24-hour failure window rolled over, the transition wrote back a lock stamp
  that had lapsed hours or days earlier, and the factors read that field with a
  zero test rather than a time test — so a user whose lock had long expired was
  told the account was locked on the next mistyped second-factor code, and
  stayed told until they entered a correct one. A lock still running is
  unaffected: it is preserved across a rollover and never shortened.

- A sender-constrained refresh retried inside the rotation grace window retires
  the opaque access tokens already issued under the grant before minting the
  re-bound one. The first rotation did this; the grace re-mint did not, so two
  live opaque access tokens could exist under one grant — against the stated
  property that a stolen token's window collapses to clock skew. A failed
  cascade now ends the request rather than answering 200 with both credentials
  live.

- The refresh-chain revocation cascade starts from the deepest node it could
  resolve whenever an ancestor lookup fails, not only when the record was
  reclaimed. A store timeout on any hop discarded the whole walk, and the
  cascade is armed once at replay detection and never retried — so a momentary
  outage dropped the revocation permanently.

- An authorization code minted without an interaction retries a lost
  optimistic-lock conflict on the grant record from a fresh read. Only the
  interactive completion path did, so on a backend that versions grants, two
  tabs opening the same first-party application raced and one received
  `server_error`. One code is persisted per request and a `request_uri` is still
  redeemed at most once.

- A grant-management DELETE revokes the grant its `grant_id` names, and nothing
  else. It enumerated every grant the same subject held with the same client and
  revoked and deleted all of them — including grants created deliberately with
  `grant_management_action=create`, whose whole purpose is to be managed
  independently — while answering 204 as though it had removed one. A repeat
  authorization that widens scope now amends the grant the consent screen shows
  instead of minting a second record, so the superseded row and its live refresh
  chain no longer accumulate out of the user's reach.

- `/end_session` enforces the same Origin allowlist as the interaction ceremony
  — the issuer origin plus whatever `op.WithCORSOrigins` names — and its CORS
  layer is narrowed to match. The confirmation page returns HTML carrying a
  double-submit token, so admitting a client's `redirect_uri` origin to read it
  cross-origin hands out the one secret that scheme protects; a sibling
  subdomain is cross-origin and same-site, which `SameSite` does not stop. The
  two gates now reach the same verdict for the same origin, where the CORS layer
  previously admitted origins the CSRF gate then refused with 400.

- A session cookie rebound to a sibling account carries a `Max-Age` no longer
  than the session's remaining server-side lifetime, and is cleared rather than
  rebound when that lifetime has elapsed. The rebind stamped the profile default
  — up to 14 days — regardless of when the session itself expires.

- An authorization request that only reads the session no longer writes the
  account selection back on every pass. It re-sealed the cookie from the payload
  it read at entry, so a tab that switched accounts in between was silently
  reverted and the next `prompt=none` request minted for the subject the user
  had left. The cookie is re-sealed once its browser lifetime has aged enough to
  be worth extending; the server-side idle touch is unchanged.

- Every store adapter fails a call made through a committed or rolled-back
  `store.Tx` with an error satisfying `errors.Is(err, store.ErrTxRequired)`,
  lookups included. The DynamoDB adapter answered such a lookup from the live
  table with a nil error, so a caller holding a leaked handle believed it was
  still inside its transaction, and its index-backed grant enumerations
  (`FindBySubjectClient`, `ListBySubject`, `HasAny`, `ListClientIDsBySubject`,
  `ListSubjectsByClient`) reported an empty result with a nil error —
  indistinguishable, to a consent-management screen, from a subject who has
  authorised nothing. Its bulk revocations resolve their targets the same way,
  through an index that cannot see staged writes, so `RevokeChain`,
  `RevokeByGrant` and `RevokeByClient` answered a leaked handle with a completed
  revocation whenever the index matched nothing. The SQL adapter surfaced
  `database/sql.ErrTxDone` verbatim, which a caller could not tell from a
  transport fault and would therefore retry forever. Adapters are held to this
  by the shared contract suite. Error strings on that path now name the backend;
  the sentinel callers match on is unchanged.

- `/interaction/{uid}` and the pre-redirect `/authorize` error page carry
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and
  `Referrer-Policy: same-origin` whatever Driver is configured. Only the bundled
  HTML driver set them, so a custom Driver or the SPA path served the consent
  ceremony — one click from a grant, holding the CSRF token and the continuation
  reference — with no framing or referrer protection, and so did the endpoint's
  own 404 / 403 / 409 / 500 responses, which no Driver ever sees. `Driver.Render`
  now states that implementations must not weaken them; Content-Security-Policy
  stays the Driver's obligation, since only it knows its asset origins.

- The built-in HTML interaction surface renders a required hidden field as a
  labelled text input. That driver ships no script, so nothing on the page could
  populate such a field, while the orchestrator rejects a submission that omits
  a required one — wiring `op.WithCaptchaVerifier` behind it therefore locked
  out every user who reached the challenge, with the chain aborting once the
  attempts ran out. A start-up warning now covers the case the library cannot
  decide: a captcha whose token only a browser widget can mint, and a passkey
  ceremony, neither of which a user can type.

- Wrapping a Driver with `op.WithConsentUI` or `op.WithChooserUI` no longer
  turns pre-redirect authorization errors into a raw JSON envelope. The
  library's own overlay did not carry `ErrorRenderer` through, so adding one
  branding template silently cost an OP the HTML or SPA error page its Driver
  already rendered.

- The in-memory PAR substore keeps a pushed request redeemable through a slow
  interactive login. Its sweep reclaimed records on expiry, but the store
  contract requires `Consume` to enforce single use only — expiry is judged at
  presentation — so a login that took longer than the `request_uri` lifetime
  turned into `access_denied` once enough unrelated pushes had accumulated to
  trigger a sweep. A load-dependent, intermittent failure. Reclamation now runs
  on a retention window past expiry, through one predicate every reclamation
  path shares.

- The SQL adapter reports `ErrNotFound` from `UpdateClient` only when no row
  carries the client ID. It had read that verdict off the affected-row count, so
  on MySQL and MariaDB — which report zero rows changed when an update writes
  the values already stored — a client re-submitting its current metadata, the
  normal behaviour of a configuration reconcile loop, got `ErrNotFound` and a
  `401 invalid_token` from `PUT /register/{client_id}`. PostgreSQL and SQLite
  returned 200 for the same request.

- The shipped example SPA renders the consent screen. It read the scope list
  under member names the JSON driver does not emit, so the dialogue appeared
  empty, and submitting it approved nothing while the server read the empty
  approval as "no ceremony ran". The account chooser had no renderer at all and
  fell through to the generic field loop, which drew a bare Continue button
  because the chooser's only input is hidden. The server half is covered by the
  consent fix under **Security**.

- The dependency licence gate fails on a dependency it cannot positively
  classify. It matched a list of forbidden families against the whole CSV row,
  which never reached the licence column, left unclassifiable dependencies
  passing, and could not distinguish a pattern that matches nothing from one
  that matches nothing *yet*. Classification is now an allowlist compared
  against the licence column alone, and the published index carries no
  unclassified row.

- A region-qualified locale bundle can be selected. `op.LocaleBundleFromMap`
  registered the tag exactly as written while the resolver folded every
  inbound signal — `ui_locales`, the `__Host-oidc_locale` cookie,
  `Accept-Language`, a `PreferredLocaleStore` answer — to lowercase, so a
  bundle registered as `pt-BR` or `zh-Hant` matched nothing from any route
  and was unreachable however the request spelled it. `Provider.SetLocaleCookie`
  compounded it: passing the tag in its registration casing returned no error
  and wrote the cookie, and the next request discarded that cookie and served
  the default. Registration, the default-locale option, the cookie, the
  matcher and the `ui_locales_supported` advertisement now share one
  canonicalisation, and matching follows the RFC 4647 lookup rule, so
  `zh-Hant-TW` reaches a `zh-Hant` bundle and `pt-BR` reaches a `pt` one.

- A partial locale bundle no longer renders blank UI when it is also the
  configured default. Message lookup ran two tiers — the selected locale, then
  the default — which left the default itself with nothing above it, so every
  key an incomplete default translation omitted resolved to the empty string.
  Lookup now walks the selected tag's own fallback chain, the default's, and
  finally the seed English catalogue.

- An interaction or logout ceremony survives a cookie-key rotation. The CSRF
  double-submit token and the login-flow state reference were signed with a key
  derived from the newest configured cookie key alone, while the cookies
  themselves decrypt across the whole overlap window — so the moment a new key
  was deployed, every ceremony already in a browser failed its next submission
  with a CSRF error, and the user's only route forward was to restart the
  authorization request. Both signers now issue with the current key and verify
  against the full ring, and verification walks the whole ring rather than
  stopping at the key that matched, so the work does not report which one it
  was. A token whose issued-at lies in the future is rejected rather than
  passed through by a check that only bounded age in one direction, and the
  state-reference payload is validated on issue as well as on verify.

- A grant-management `DELETE` that has already removed the grant answers 204
  rather than 404. The handler treated `ErrNotFound` from the final delete as a
  failure, so a client retrying after a timeout — the case a bearer-token API
  with no idempotency key is expected to hit — was told the grant it had just
  removed did not exist. The requested grant is also processed last, so a
  failure on a sibling record leaves the authenticated anchor queryable instead
  of stranding the client with a `grant_id` it can neither read nor retire.

- `introspection_signed_response_alg: "none"` is read as "no signing
  requirement" rather than as a demand for a signed response the OP then had to
  satisfy with an algorithm named `none`. The value is also projected onto the
  public `op.ClientMetadata` view now, which had dropped it — a registration a
  `RegistrationOption.ValidateMetadata` hook was asked to approve did not carry
  the member that decides whether that client's introspection responses arrive
  as JSON or as a JWS, so the one hook that could refuse the combination could
  not see it.

### Changed

- `op.New` rejects a configuration that sets `op.WithRiskAssessor` alongside a
  `LoginFlow.Risk` assessor. The LoginFlow surface consults one assessor per
  chain, and the option-supplied one was never reached, so a deployment that
  named both silently ran only the flow's — losing every `Deny` the other would
  have returned. Setting either alone is unchanged: the option now feeds the
  flow's assessor when `LoginFlow.Risk` is absent.

- **BREAKING (BYO MFA stores).** `store.TOTPRecord` and
  `store.EmailOTPRecord` now carry an opaque, equality-only store-issued
  `Version` token. Backends use a fresh token for every Put and successful
  transition that leaves a record stored, including recreation after deletion,
  so a stale read-modify-write snapshot cannot become valid again across OP
  processes. Callers must retain it unchanged
  from `Get` and re-read after `Put`; they must not infer ordering from it.
  The `json:"-"` tag keeps the token out of the opaque record document, so a
  JSON-backed store must persist it in separate backend state. Update unkeyed
  struct literals to keyed literals before upgrading. Existing bundled SQL
  installations must add both `row_version` columns — and, on the same pass,
  the `oidc_registration_access_tokens.allowed_scopes` column this release also
  reads — from `op/storeadapter/sql/schema/MIGRATIONS.md` before starting the
  new binary.
  Quiesce and upgrade SQL and DynamoDB MFA writers together: an old SQL writer
  does not advance the token, while an old DynamoDB `PutItem` writer removes its
  attribute.
- **BREAKING (configuration).** `op.New` refuses a configuration that enables
  the `authorization_code` grant while registering neither
  `op.WithAuthenticators` nor `op.WithLoginFlow`. There is no way to establish a
  session other than the interaction chain, and the chain runner is only built
  when one of those two is present, so such a provider could never serve an
  authorization request: it constructed successfully and then answered the first
  real `/authorize` with a `server_error`, which reads as an OP fault to the
  relying party and gives the operator nothing to act on. A deployment that
  genuinely runs only non-interactive grants is unaffected and still needs no
  authenticator — remove `authorization_code` from `op.WithGrants` to say so.
- **BREAKING (CIBA embedders).** `op.HintResolver.Resolve` receives the
  OP-verified `sub` claim on the `op.HintIDTokenHint` branch, where it
  previously received the raw `id_token_hint` JWT. `op.HintLoginHint` and
  `op.HintLoginHintToken` are unchanged and still deliver the raw parameter. A
  resolver that parsed the id_token itself should drop that code and look the
  value up as a subject; one that parsed it and did *not* verify it was relying
  on behaviour that is now closed (see **Security**). Requests from a client
  registered with `subject_type=pairwise` are refused with `invalid_request`
  before a resolver is reached, because a per-sector pseudonym (OIDC Core 1.0
  §8.1) has no reverse index the OP could resolve it through; such clients use
  `login_hint` or `login_hint_token`.
- **BREAKING (FAPI seeding).** `profile.AllowedClientAuthMethods` no longer
  returns `tls_client_auth` / `self_signed_tls_client_auth` for the FAPI
  profiles. The library does not implement RFC 8705 §2 mutual-TLS client
  authentication — discovery never advertised it and registration always
  refused it — so a client seeded from the returned list failed `op.New` with a
  configuration error. The list is now directly usable as a seed source, and
  FAPI 2.0 remains satisfiable through `private_key_jwt`. `feature.MTLS` is
  unchanged and still delivers RFC 8705 §3 certificate-bound tokens, which is
  orthogonal to how a client proves its identity; its godoc now says so.
- `/introspect` returns `iss` for opaque access tokens and refresh tokens, not
  only for JWT-formatted access tokens. A resource server that validated the
  issuer of an introspection response — what RFC 7662 §2.2 lists `iss` for —
  broke when a deployment switched `op.WithAccessTokenFormat`, with no change on
  either side. `jti` remains JWT-only on purpose: the only identifier an opaque
  record holds is the credential the client presented, so projecting it would
  echo a live bearer token into a body resource servers routinely log.
- **BREAKING (BYO stores).** `store.PasskeyStore.Put` MUST now leave the stored
  record untouched and return `store.ErrAlreadyExists` when the credential ID
  is held by a different subject, and the comparison and write MUST be one
  atomic operation. Re-writing a record under its own subject is unchanged. The
  bundled inmem, SQL and DynamoDB adapters implement this; a third-party store
  that does not will fail the contract suite's new `PutRefusesCrossSubjectCredential`
  case. The library performs its own ownership check before the write, so the
  takeover is closed even against a store that has not been updated — the
  contract requirement closes the remaining race.
- **BREAKING (DynamoDB schema).** `user_code` uniqueness moved from the
  `by_user_code` GSI to a transactional reservation item, and the index is gone
  from `TableDefinitions`. Existing tables keep an unused index, which can be
  dropped by hand. Device codes issued before the upgrade carry no reservation
  and stop resolving by `user_code`; they expire within minutes. An index
  fallback was deliberately not added, because it would let a new request claim
  a `user_code` a live pre-upgrade record still holds — the defect being fixed.
  Usernames written through `PutUserWithPassword` are reserved the same way;
  directories bulk-imported by the embedder still resolve through the index and
  own their own uniqueness.
- A machine-to-machine OP no longer advertises endpoints it does not mount.
  `authorization_endpoint`, `end_session_endpoint` and
  `backchannel_logout_supported` are omitted, and `response_types_supported` is
  an empty array, when no configured grant uses the authorization endpoint. It
  stays present because RFC 8414 §2 makes it unconditionally required. An RP
  that followed the old document received a bodiless 404; one that registered a
  `backchannel_logout_uri` never received a logout token.
- `op.MaxAccessTokenTTL` and `op.DefaultRefreshTokenTTL` are constants rather
  than variables.
- Dynamic client registration accepts the standard OpenID Connect Dynamic
  Client Registration 1.0 §2 metadata set. Any member the OP did not model was
  rejected outright, including `userinfo_signed_response_alg` — which the OP
  advertises support for in its own discovery document — so a general-purpose
  RP library that fills in the specification's fields could not onboard at all.
  Unmodelled members are now ignored per RFC 7591 §2. Members naming a
  capability the OP will not actually apply are still refused rather than
  accepted and dropped, so a client is never told it has a protection it does
  not have: `dpop_bound_access_tokens: true` and
  `require_pushed_authorization_requests: true` are refused because the OP has
  no per-client enforcement for either.
- A `PUT` to the client-configuration endpoint keeps configuration the
  registration metadata cannot express. The record was rebuilt from the
  submitted document, so an RFC 8707 `Resources` allow-list or an
  `IntrospectionSignedResponseAlg` set out of band was silently discarded the
  first time the RP updated anything.
- `feature.RAR` and `feature.GrantManagement` are rejected at `op.New` when the
  option that configures them is absent, matching how `feature.DynamicRegistration`
  already behaved. Enabling either alone previously did nothing at all, with no
  way for the embedder to discover why.
- The duplicate-declaration check for `feature.DynamicRegistration` no longer
  depends on the order the options were passed in.
- `op.WithCustomGrant` rejects a handler named after a grant the OP implements
  itself, including the CIBA and token-exchange URNs it previously accepted.
  Registering the CIBA URN was already inert — the token endpoint routes that
  grant natively, so the handler was never reached — and registering the
  token-exchange URN silently replaced the built-in implementation. Both now
  fail at `op.New` with `ErrCustomGrantBuiltinCollision`.
- `op.CustomGrantRequest.Subject` and `.AuthTime` are documented as always
  empty. The token endpoint authenticates a client rather than an end user and
  does not interpret an extension grant's parameters, so it has nothing from
  which to resolve a subject; identity resolution belongs to the handler, which
  reports its result back through the response. The fields previously read as
  though the OP would sometimes populate them.
- Every Prometheus metric the OP exports carries a constant `issuer` label. No
  metric is renamed or removed, so existing queries keep resolving; they gain a
  dimension. This is what lets one registry serve several providers — previously
  the second `op.WithPrometheus` against a shared registry failed on duplicate
  collector names. Two providers declaring the *same* issuer still collide,
  which is the intended reading: one issuer is one OP.
- `op.WithPrometheus` registration is all-or-nothing. A failure part-way through
  unregisters what it already registered instead of leaving the registry holding
  a partial metric set.
- `/end_session` no longer waits for back-channel logout delivery. The fan-out is
  detached from the request and runs under an overall 30-second budget, so a slow
  or unresponsive RP cannot hold the user's logout response — previously 256
  targets at a 5-second timeout, 8 at a time, could block it for minutes.
  Deliveries abandoned when the budget expires are recorded per target in the
  audit trail rather than dropped silently. The per-RP timeout is unchanged.
- `op.WithAuditLogger`'s contract is stated rather than implied: the handler runs
  synchronously on the request goroutine, must not block, and must be safe for
  concurrent use. Behaviour is unchanged; the documentation previously suggested
  remote sinks without saying what that costs.
- Dependency updates: `prometheus/client_golang` v1.23.2 → v1.24.1,
  `golang.org/x/crypto` v0.54 → v0.55, `go-webauthn/x` v0.2.6 → v0.2.8. In the
  storage adapters, `modernc.org/sqlite` v1.53 → v1.56, `redis/go-redis/v9`
  v9.21 → v9.22, and `aws/aws-sdk-go-v2/service/dynamodb` v1.62 → v1.63. The
  reference application and the examples move to `coreos/go-oidc/v3` v3.11 →
  v3.20 and `golang.org/x/oauth2` v0.30 → v0.36.

- `client_credentials` must be enabled with `op.WithGrants` to be served. The
  endpoint previously accepted it whether or not it was configured, so a
  deployment relying on that now receives `unsupported_grant_type` until the
  grant is named. Clients must also carry the grant in their own registration.

- An omitted `scope` member on `PUT /register/{client_id}` clears the client's
  scopes, the way RFC 7592 §2.2 treats every other omitted member. A client that
  wants to keep its scopes names them in the update; one that cleared them
  restores them with a later update. `POST /register` defaults are unchanged.

- The refresh-token replay audit event names its correlation field
  `refresh_chain_fingerprint`. Under the previous name the value never reached
  a sink unmasked, so the practical change is that the field becomes readable.

- After a refresh-token replay whose chain root cannot be resolved, or whose
  chain revocation fails, the OP revokes every refresh token issued under the
  grant. A client holding several concurrent refresh chains under one grant may
  see sibling chains retired together on that path; over-revoking is the
  fail-secure direction, and the alternative is leaving a live successor of a
  chain the OP has already concluded is compromised.

- **BREAKING (device-code / CIBA deployments).** The `gid` private claim on
  access tokens issued through the device-code and CIBA grants is now a fresh
  random identifier allocated at redemption, not the raw `device_code` /
  `auth_req_id`. Anything correlating a token's `gid` back to a
  device-authorization or bc-authorize row stops matching, and grant-tombstone
  revocation for those flows must key on the new identifier. Refresh rows issued
  before the upgrade keep their stored value and keep rotating, so live chains
  are unaffected. `gid` is unchanged for `authorization_code`,
  `client_credentials` and custom grants.

- A device-code or CIBA record approved with no subject is refused with
  `400 invalid_grant` on every client shape. The record is not consumed, so an
  embedder that repairs the approval can retry the poll.

- A login or consent UI hosted on a client's `redirect_uri` origin must name
  that origin in `op.WithCORSOrigins` to drive the interaction ceremony
  cross-origin. Being a registered redirect_uri is no longer sufficient for the
  ceremony routes; the ceremony's CSRF gate has always required the same for
  state-changing requests, so such a deployment could not previously complete a
  submission either.

- `/end_session` answers 503 with the static error page when the session store
  cannot answer, where it previously answered 200 or redirected. Deployments
  that treated a logout response as unconditionally successful will see failures
  surface during a session-store outage; deployments that alerted on
  failed-login noise during backend outages will see that noise stop.

- `Store.GC` on the SQL adapter also clears the cached retry response on rows it
  retains for chain resolution. No row is removed by that step, so `GCStats` and
  `Total()` are unchanged. Storage adapters are held to the retention bound by
  the shared contract suite, so a third-party backend that kept the response
  longer will start failing `RefreshTokenStore/RetryResponseDiesWithPredecessor`.

- A configuration whose endpoint override occupies the issuer-relative
  well-known path is rejected at construction with a configuration error naming
  the contested path, instead of silently shadowing the discovery document.

- **Dashboards and alert rules on `oidc_token_issued_total` need updating.**
  Device-code and CIBA redemptions leave the `grant_type="authorization_code"`
  series and appear under `device_code` and `ciba`; an issuance whose origin
  cannot be resolved appears under `unknown`. The existing series drops by that
  volume and the new ones start unwatched. The metric's Help text changed to
  match. The `token.issued` audit record gained a `refresh_origin` field.

- `op/testkit.ApproveAllScopes` is deprecated. Its value is the empty
  approved-scopes payload, which the OP now records as an approval of nothing
  rather than an approval of everything — an embedder test using it approves no
  scope and receives a code without `openid`. `testkit.ApprovedScopesFrom`
  builds the payload that approves what the consent screen actually presented,
  read out of the prompt envelope, and fails the test if the envelope carries
  no scopes.

- A client that relied on one grant-management DELETE clearing a subject's whole
  relationship must now delete each `grant_id` it holds. The
  `grant_management.revoked` audit event no longer carries a `revoked_grant_ids`
  extra; `grant_id` names the single revoked grant.

- An embedder driving `/end_session` cross-origin from a client's
  `redirect_uri` origin must name that origin in `op.WithCORSOrigins`. Being a
  registered redirect_uri is no longer sufficient there, matching the
  interaction ceremony.

- **Dynamic registrations naming a signing algorithm the OP will not use are
  refused.** A `*_signed_response_alg` member may now only name a response shape
  its surface actually puts on the wire for that client; anything else is
  `invalid_client_metadata`. Concretely, registrations that previously returned
  201 and now return 400: `authorization_signed_response_alg` other than
  `ES256` (it was parsed and dropped while every JARM response was ES256-signed);
  `userinfo_signed_response_alg` on a client that registered no UserInfo
  response encryption (the signed shape is requested per call with
  `Accept: application/jwt`, never selected at registration); and
  `userinfo_signed_response_alg: "none"` on a client that did register it (those
  responses are signed before they are encrypted). Accepting a value the OP then
  ignores leaves the relying party's JOSE stack expecting a JWS and receiving
  JSON, which fails every login with nothing to diagnose.

- The in-memory PAR substore returns `ErrAlreadyExists` when a `Save` collides
  with a record still inside its retention window, instead of silently replacing
  it.

- `FieldSpec.Required` means present **and** non-empty, `FieldSpec.Pattern` is
  matched against the whole value rather than any substring of it, and
  `FieldSpec.MaxLen: 0` resolves to a per-`FieldKind` default ceiling instead of
  being unbounded. A pattern that does not compile rejects submissions for that
  field rather than passing them through unchecked. A submission may carry at
  most four entries beyond the declared fields — room for `csrf_token` and
  template-specific hidden markers — and at most 32 KiB of keys and values.
  A field whose empty value is a meaningful answer must not be marked
  `Required`; use `MinLen` for "must send something". The built-in consent
  prompt's `approved_scopes` is no longer advertised as required for exactly
  that reason: approving nothing is an answer.

- `op/devicecodekit.Deps` carries a mutex and is no longer copyable; `go vet`'s
  copylocks check rejects passing it by value. Hold it behind a pointer, which is
  what every helper in the package already takes. The mutex is there for the
  user-code attempt budget the package gained; see **Added**.

- Locale tags are reported in canonical BCP 47 form — lowercase,
  hyphen-separated — wherever the OP names one back to the embedder or the
  wire: `LocaleBundle.Locale`, `Resolver.Available`, `Resolver.Default`,
  `Resolver.Resolve`, the value `Provider.SetLocaleCookie` writes, and
  `ui_locales_supported`. Embedders that compare a resolved locale against a
  literal, or read the cookie themselves, should compare case-insensitively or
  spell their constants in canonical form; a bundle registered as `pt-BR` now
  reports as `pt-br`. Tags are still accepted in any casing and with either
  separator on the way in.

- `WithDiscoveryMetadata` rejects a `UILocalesSupported` entry that no
  registered bundle serves, rather than advertising it. `ui_locales_supported`
  tells relying parties which values `ui_locales` accepts, and an entry the
  resolver cannot match sent every RP that honoured the advertisement to the
  default locale instead. Narrowing the advertised list to a subset of the
  registered locales still works; naming a locale that was never registered is
  now a construction-time configuration error.

- Every error `op.New` can return is now a `*op.Error`, so `op.IsServerError`
  and `op.IsClientError` partition the construction failures between them.
  Several locale-related options and one builder returned a plain error, for
  which both predicates answered false — code branching on them fell through
  every arm and treated a misconfiguration as a success or an unclassified
  crash, depending on which way the caller had written the fallback.

- **BREAKING (RP-initiated logout).** `/end_session` terminates every browser
  account in the active chooser group. A request that wants the previous
  behaviour — end the active session and leave the group's siblings signed in —
  sends the new `logout_scope=current` parameter, which also rebinds the
  session cookie to a surviving sibling when the group still has one. Any other
  value, including an empty or repeated one, is a 400. "Log out" on a browser
  holding several accounts previously left the others live while clearing the
  cookie that named them, which reads as a completed sign-out and is not one.
  The confirmation form binds the scope across its GET → POST round-trip, so a
  forged or stale form cannot widen or narrow what the POST destroys. Group-wide
  logout snapshots the group before deleting it and drives the cascades from
  that snapshot, so access-token, opaque-token and refresh-chain revocation and
  back-channel logout run once per session rather than once per resolved
  subject.

- **BREAKING (dashboards).** `oidc_login_attempts_total` renames its
  `authenticator` label to `factor`, and counts MFA attempts alongside login
  attempts. Queries selecting on `authenticator` stop matching. The rename
  follows what the series now holds: with `mfa.success` / `mfa.failed` reaching
  the same counter, the label names the factor that resolved rather than the
  authenticator that ran, and the two are not the same thing on a chain where
  one authenticator serves several factors.

- **BREAKING (introspection clients).** A resource server that authenticated at
  `/introspect` as a public client, or as one registered with
  `token_endpoint_auth_method=none`, receives `401 invalid_client` and must
  re-register as confidential. See **Security** for why. Deployments introspecting
  from a confidential client are unaffected.

- **BREAKING (BYO CIBA stores).** `store.CIBARequestStore.Approve` MUST return
  `store.ErrConflict` and leave the record untouched when the record already
  carries a subject that differs from the one supplied. Populating an empty
  subject exactly once is unchanged, which is what keeps a deferred-subject
  record approvable. A store that silently overwrote the subject let an
  authentication device move an in-flight request onto a different account.

- Discovery advertises `none` in `token_endpoint_auth_methods_supported`, which
  the token endpoint has always accepted, and adds it to
  `registration_endpoint_auth_methods_supported` when open dynamic registration
  is enabled. The mirrored introspection and revocation lists stay confidential-
  only, so the document no longer implies a public caller is accepted at a
  surface that refuses one.

- `mtls_endpoint_aliases` is validated at construction against the endpoints
  and features actually mounted, and an alias naming an unknown key or an
  unmounted endpoint is a configuration error rather than a published document
  that sends a client to a path returning 404. Declaring any alias without
  `feature.MTLS` is likewise refused.

### Added

- `op.CaptchaWidgetDescriber`, which a `op.CaptchaVerifier` may also implement
  to describe the widget its provider needs bootstrapped. The
  `CaptchaPromptData.Provider` and `.SiteKey` fields a prompt carries were
  never filled by either emission point, so an SPA had nothing to instantiate
  the widget from and the shipped example's guard was a dead branch.
- `op.RiskOutcome.NewDevice`, the verdict `op.RuleNewDevice` reads. The rule is
  the way "step up when the browser is new" is written, and its predicate was
  structurally always false: nothing set the field it tests, so the rule
  matched nothing and the step-up never fired — with no error and no warning.
  A risk assessor now supplies the verdict on its once-per-chain consult, and
  the rule's godoc states that it stays false when no assessor is wired.
- `op.ContinueInput.RemoteIP`, so an embedder driving the interaction loop can
  supply the address for the surfaces that take one.
- An example that configures no interaction driver at all, so login, consent
  and the `prompt=select_account` chooser are all served by the surface
  `op.New` falls back to. Every other example replaces that driver before it
  reaches a chooser, which is how a default surface that could not render one
  stayed shipped: "works with zero configuration" was the one claim nothing
  exercised.

- `devicecodekit.Deps.AuditLogger *slog.Logger` routes the device-code
  verification and revocation audit events to an embedder-supplied slog handler,
  redact-wrapped the same way the provider's own audit stream is. The four
  events had no sink an embedder could configure: the existing `Deps.Audit`
  field is typed with an interface whose method takes a package-internal event
  type, so no code outside this module can implement it, and the events were
  discarded everywhere except the library's own tests.

- The authenticator chain now raises `op.AuditLoginSuccess`,
  `op.AuditLoginFailed`, `op.AuditMFASuccess` and `op.AuditMFAFailed`, one per
  factor as it resolves — the `login.*` pair for the factor that first
  identifies the user, the `mfa.*` pair for every factor after it. The four
  names were catalogued and exported from the first release but nothing ever
  emitted them, which also left `oidc_login_attempts_total` permanently at
  zero for deployments using `op.WithPrometheus`: a dashboard watching for
  brute force showed a flat line whether or not one was under way. Both the
  legacy authenticator chain and the login-flow path reach the same emission
  point, so the count is one per resolved factor on either.

  The event carries the subject as `ActorID` on the failure path as well as
  the success path. The separate `op.LoginAttemptObserver` feed deliberately
  withholds it there — an observer runs inside the attempt and can steer the
  response, so populating it would make the hook an enumeration oracle — but
  the audit stream reaches the deployment's own sink and nothing on the wire.

- `devicecodekit.ApproveUserCode` and `devicecodekit.DenyUserCode` now raise
  `op.AuditDeviceCodeVerificationApproved` /
  `op.AuditDeviceCodeVerificationDenied` once the substore has accepted the
  transition. Only the brute-force lockout emitted before, so the audit stream
  recorded every device authorization the OP refused and none that a user
  granted — the log could not answer who authorised a device. The substore's
  compare-and-swap bounds the emission to one per record, so a resubmitted
  verification page does not double-count.

- `oidcsql.Store.GC` now sweeps the refresh-token table, reported as
  `GCStats.RefreshTokens`. It was the one table the adapter wrote a row to on
  every rotation and never reclaimed. Retention is decided per grant rather
  than per row: a record is deleted only once no refresh token issued under the
  same grant is still live, because a chain's oldest record is the first to
  expire and the OP walks the chain from there when it cascades a replay
  revocation. That is coarser than the chain — one grant can carry several —
  which over-retains and never under-retains. A client that keeps refreshing
  holds its whole rotation history; the history is reclaimed when it stops. The
  condition is a per-grant anti-join rather than a range scan, so it is the
  more expensive of the five sweeps. The bundled DDL gains an
  `expires_at` index on the refresh table; a deployment running the v1.0.0
  schema should add it before scheduling the sweep.

- `op.AuditLockoutStalled`, raised when the cross-factor brute-force counter
  abandons a failed attempt because its compare-and-swap lost every retry. The
  attempt is rejected but not counted, so the subject's failure budget stops
  advancing and the lockout threshold recedes for as long as the contention
  lasts. Only the one caller whose attempt was dropped saw the error, and it
  reads to that caller as an ordinary rejection; nothing downstream could tell
  that the gate had stopped counting. Sustained emissions for one actor are the
  signal — an isolated one is contention under load. The counter is wired to
  the OP's audit chain by `op.WithAuthnLockoutStore`; an authenticator built
  through `op.NewEmailOTPAuthenticator` with its own `LockoutStore` predates
  the provider and stays silent.

- `op.WithHighEntropyClientSecrets`, which verifies `client_secret` with a keyed
  hash instead of Argon2id, together with `op.NewClientSecret`,
  `op.HashHighEntropyClientSecret` and `op.ConfidentialClient.SecretHash` for
  provisioning under it. Argon2id's cost buys resistance to offline guessing of
  a stolen hash, which decides the outcome for a secret a person chose and buys
  nothing for one drawn from 256 bits of randomness — yet the OP paid it on
  every request, including for the secrets it mints itself. A
  `client_credentials` exchange measures 67–73 µs under this option against
  89 ms without it. The declaration is enforced rather than trusted: `op.New`
  refuses a static client still stored under Argon2id, and the provisioning
  helpers refuse a secret short enough to have been typed. It is opt-in and
  OP-wide because the two costs cannot coexist in one deployment — rejections
  are padded to the cost of a verification so an unregistered `client_id`
  cannot be told apart from a wrong secret, and a store holding both formats
  would make the slower clients distinguishable. Re-provision every client
  before enabling it; a record already stored cannot be converted, since the OP
  holds no plaintext to re-hash.
- `op.Provider.SetLocaleCookie` and `op.Provider.ClearLocaleCookie`, which write
  and delete the `__Host-oidc_locale` cookie the locale resolver reads at the
  third step of its priority chain. The chain has always consulted that cookie,
  and `interaction.Prompt.LocalesAvailable` exists so a Driver can build a
  language picker from it, but nothing in the library could write the cookie —
  so a user's pick had no way to survive the prompt it was made on, and the
  chain step was reachable only by an embedder hand-rolling a `__Host-` cookie
  against an undocumented value format. The OP still does not write the cookie
  on its own: a picker is interaction UI, which `interaction.Driver` delegates
  in full, so the OP never observes the choice. The embedder receives the pick
  on an endpoint of its own and persists it here. The stored value is the
  registered tag the input matches — `ja-JP` on an OP registering only `ja`
  stores `ja` — and a locale matching no registered bundle is refused with the
  new `op.ErrLocaleNotRegistered` rather than written, because the resolver
  would otherwise skip the cookie on every later read and leave a picker that
  reports success and never changes the language. Only an explicit choice
  belongs in the cookie: writing back whatever the chain resolved would let one
  RP's `ui_locales` parameter become the user's sticky default at every other
  RP.
- `ConsentUI.ContentSecurityPolicy` and `ChooserUI.ContentSecurityPolicy`, which
  declare the policy sent with a page rendered from an embedder-supplied
  template, plus `interaction.NormalizeCSP` and `interaction.ErrCSPNotPermitted`
  behind them. Both screens previously inherited the policy the built-in driver
  uses, which forbids every subresource — right for markup that loads none, and
  wrong for the templates, whose reason to exist is branding. A stylesheet, logo
  or webfont was dropped by the browser with no server-side signal: the OP
  served 200 and the page rendered unstyled. Leaving the field unset keeps the
  previous policy exactly. Three directives stay with the OP: `frame-ancestors`
  and `base-uri` are appended when absent and accepted only as `'none'`, and
  `form-action` may not be declared at all, because any value blocks the
  cross-origin redirect that completes a successful consent. `'none'` alongside
  another source is refused rather than passed through — browsers ignore it in
  that position, so accepting it would turn "forbid framing" into "allow it".
- `op.WithMTLSRootCAs`, which installs the trust anchors the OP validates a
  client certificate against before using it for RFC 8705 §3 token binding.
  `internal/mtls` supported chain validation but nothing could reach it, so the
  check and its error were unreachable. It matters most behind a reverse proxy,
  where the OP cannot see the validation the proxy performed. A nil pool is
  refused at construction: an empty `x509.CertPool` is how "trust nothing" is
  spelled, and accepting nil would silently mean "trust whatever the transport
  supplied".
- `op.MTLSProxy`, the public name for the value `op.WithMTLSProxy` records and
  `op.MTLSProxyConfig` reads back. The accessor previously returned a type from
  an internal package, so no caller outside the module could declare a variable
  of it or construct one — the symbol's only intended use was unreachable.
- `profile.MaxRequestObjectAge`, the per-profile bound on how old a signed
  request object's `iat` may be.
- `op.EmailOTPConfig.LockoutStore`, which puts a directly constructed
  `op.NewEmailOTPAuthenticator` on the same cross-factor brute-force counter
  `op.WithAuthnLockoutStore` attaches to the built-in `op.StepEmailOTP`. Without
  it such an authenticator is budgeted only by the per-challenge failure count
  on its own record, so an attacker who has burned their TOTP allowance can
  pivot to email OTP for a fresh one. `op.WithAuthnLockoutStore` now says so in
  its own documentation, since the gap is silent rather than an error.
- `recoverykit.Kit` and `recoverykit.Clock`, so recovery-code generation and
  replacement can be driven against an injected clock instead of the system
  one. The package-level `recoverykit.Generate` and `recoverykit.Replace` are
  unchanged and remain the zero-configuration entry points.
- The store contract suite covers the insert-if-absent form of
  `store.EmailOTPStore.CompareAndSwap`, including two first sends racing on the
  same empty key. That call is how the first send for a subject reserves its
  record, and a backend implementing it as an unconditional upsert passes every
  other case in the suite while letting a concurrent send reset the send-rate
  and brute-force windows the reservation exists to hold. The interface
  documentation now states the condition instead of leaving it implied by the
  bundled adapters.
- `op.ProtectedResource.IntrospectionClients`, which names the client_ids that
  authenticate at `/introspect` on that resource server's behalf. A named client
  may introspect an access token issued to any client provided the token's
  audience is that resource — RFC 7662's canonical deployment, and previously
  impossible: a resource server that followed the OP's own protected-resource
  metadata to the introspection endpoint authenticated successfully and received
  `{"active": false}` for every token it would ever see. The delegation is
  scoped to the audience, so registering a gateway for one API never becomes
  blanket visibility over every client's tokens, and it does not cover refresh
  tokens. Naming no client keeps the previous same-client-only posture exactly.
- The store contract suite exercises the transactional path of the substores
  that carry a revocation cascade: refresh-token consume and rotation, chain and
  grant revocation, the retry-response store, and both access-token stores. The
  transactional group previously covered only authorization codes, grants and
  pushed authorization requests, so a backend could ship a broken transactional
  implementation of the machinery RFC 9700 §2.2.2 replay detection runs on and
  still pass the suite clean.
- `make verify-examples-api`, `make verify-examples-browser` and
  `make verify-examples-harness` run the example verification harnesses, which
  boot each example as a real process. They existed but nothing invoked them,
  which is how three examples shipped in a state where `/authorize` returned
  `server_error` from the first step of their documented walkthrough. `make
  verify` states that it compiles examples without booting them; CI runs the
  runtime gate as a separate job.
- The store contract suite gains a concurrency group asserting that consume,
  rotation and increment operations have exactly one winner under parallel
  callers, and that a revocation window converges on the widest horizon.
- `op.Provider.Shutdown(ctx)`, which waits for detached back-channel logout
  fan-outs to finish. Because delivery no longer runs on the request, a SIGTERM
  during a rolling deploy would otherwise end the process with signed Logout
  Tokens still queued and the RPs never told the session ended. It is a drain,
  not a close: the provider keeps serving afterwards, so stop accepting requests
  first and drain second. Safe to call unconditionally — a provider that never
  mounts `/end_session` returns nil — and safe to call repeatedly.
- `op.WithBackchannelFanOutBudget`, which sets the overall deadline for one
  back-channel logout fan-out. The default is 30 seconds.
- `op.WithBackchannelAllowPrivateNetwork`, which permits back-channel logout
  delivery to private-network destinations. Needed for a deployment whose RPs
  genuinely sit on an internal network; see the Security note above for the
  default.
- `op.PrimaryPasskey.RequireUserVerification`, which makes every WebAuthn
  ceremony demand user verification rather than accepting presence alone.
- `oidcsql.Store.GC(ctx, cutoff)` with `oidcsql.GCStats`, reclaiming expired rows
  from the authorization-code, pushed-request, interaction and session tables.
  The SQL adapter previously had no retention path for them, so a deployment
  accumulated one row per authorization request forever. It is a single
  aggregate call on the store's existing pool with no goroutine of its own —
  scheduling is the embedder's, because only they know their maintenance window.
- The in-memory adapter reclaims expired authorization codes, sessions,
  interactions and lockout counters. Without it an unauthenticated `/authorize`
  loop grew the process until it ran out of memory.

- `store.GrantSubjectLister` with `ListSubjectsByClient` and
  `store.GrantSubjectPage`, the keyset-paginated counterpart to the existing
  `ListClientIDsBySubject`, plus `RegistrationOption.OnClientDeletedSnapshot`.
  Deleting a dynamically registered client can now send that client its own
  signed Logout Token: the registration endpoint snapshots the client record
  and a bounded page of its granted subjects *before* the delete, then drives
  the fan-out from the snapshot, which is the only order that works — after the
  delete there is no client left to resolve a `backchannel_logout_uri` from.
  The built-in path engages when the configured grant store exposes both
  bounded grant indexes; a store exposing neither keeps the existing
  `OnClientDeleted` hook and acquires no new start-up requirement. The optional
  interface is bounded on purpose: an implementation must cost `limit+1` rows,
  not a materialised enumeration of every grant the client holds. The bundled
  inmem, SQL and DynamoDB adapters implement it.

- `store.RegistrationAccessToken.AllowedScopes`, the immutable scope ceiling a
  registration access token inherits from the initial access token that minted
  it. Empty means unrestricted, which is what every token issued before this
  release carries. Without it the ceiling an IAT declared applied at `POST
  /register` and then evaporated: the client's own `PUT` could name any
  registered scope, so a constrained onboarding token bought a constraint that
  lasted one request.

- `op.AuditGrantManagementRevokeFailed` (`grant_management.revoke_failed`) and
  `op.AuditRefreshPriorAccessTokenRevokeFailed`
  (`refresh.prior_access_token_revoke_failed`), raised when a revocation that
  ran behind an already-written success response did not complete. Both carry
  the stage that failed and whether the failure is retryable. These are the
  side effects a 200 or a 204 cannot report, so without an event they were
  invisible: the client saw a successful rotation or a successful grant
  deletion while a prior access token stayed live.

- `devicecodekit.VerifyUserCodeByAttemptKey`, which charges a caller-supplied
  opaque ceremony key before it normalizes or looks up the submitted
  `user_code`, together with the `devicecodekit.AttemptLimiter` interface,
  `devicecodekit.ErrAttemptLocked`, `devicecodekit.Deps.AttemptLimiter` and a
  bundled `devicecodekit.InMemoryAttemptLimiter`
  (`NewAttemptLimiter` / `NewAttemptLimiterWithOptions` /
  `AttemptLimiterOptions`). A verification page previously had to budget
  manual entry against the short user code itself, which makes the brute-force
  subject the very value being guessed — a wrong guess spends someone else's
  budget, and a correct one has already succeeded. Charging the ceremony key
  instead bounds the entry attempts of one browser session. A key that has
  spent its budget is refused before any lookup, and `Reset` stays an explicit
  ceremony-owner operation. The bundled limiter is bounded by a fixed key
  ceiling, a ceremony TTL and lazy eviction, so the fallback cannot grow with
  attacker-supplied key material; a multi-process deployment supplies its own
  backed by a shared store.

### Deprecated

- `devicecodekit.Deps.Audit` — its interface type takes a package-internal
  event type, so it cannot be implemented outside this module. Use
  `devicecodekit.Deps.AuditLogger`. The field is still honoured and still takes
  precedence when both are set.

The three below are deprecated on documentation grounds. Nothing listed there
is removed, and none of it changes behaviour: each symbol turned out to do less
than its documentation claimed, and the godoc now says what it actually does.

- `op.AuditDenyReasonKey` — no code path emits it. A denied login is recorded
  under a plain `reason` attribute; match that instead. See the Security note
  above for what this means for anything you put in `op.Deny.Reason`.
- `op.SPAUI.ConsentMount` and `op.SPAUI.LogoutMount` — no handler reads either.
  The consent ceremony is served through the `LoginMount` routes and
  discriminated by the state envelope's prompt type; the logout confirmation is
  the OP's built-in page. Both values are still validated, but reserve no route
  and change no routing.
- `op.Endpoints.Session` — nothing is mounted under this prefix and the
  discovery document does not advertise it. Setting it only changes which paths
  `op.New` reports as colliding. Session state is served under `Interaction`,
  or under `SPAUI.LoginMount` when an SPA owns rendering.

### Removed

Each symbol below could not be set by any caller: no code path in the library
filled it, and the public surface offered no way for an embedder to fill it
either. Nothing that was reachable stops working.

- **BREAKING:** `op.FederatedSubject`, `subject.FederatedSubject` and
  `subject.GeneratorInput.Federated`. A `SubjectGenerator` never saw a
  populated `Federated` value, because the library has no typed federation
  surface to produce one from. The capability itself is unaffected and needs no
  new API: an embedder that authenticates against an upstream returns the
  external identity as the subject (`interaction.Result{Subject:
  "provider:external-id"}`), and it arrives as `GeneratorInput.InternalUserID`.
  Making the identifier say which upstream a user came from is the embedder's
  to do; the generator's guarantee is that identifiers which do differ never
  project onto one `sub` within a sector.
- **BREAKING:** `op.CaptchaInput.Action`. No caller set it, so a
  `CaptchaVerifier` reading it always saw the empty string. Removing it is also
  what makes the two captcha surfaces agree: the `StepCaptcha` path left
  `RemoteIP` empty as well, so the same verifier was handed a different field
  set depending on which surface invoked it. Both now fill `Token` and
  `RemoteIP` identically.
- **BREAKING:** `subject.ErrInputBothSet`, which reported that both
  `InternalUserID` and `Federated` were set. With one field left there is no
  such state; an empty input still returns `subject.ErrInputEmpty`.

The godoc on `SubjectGenerator` described the wrong call contract and has been
corrected: `Generate` is called once per request that releases a `sub` — token
issuance, `/userinfo`, introspection, end-session and back-channel logout —
not once per `(user, client)` pair. A grant records the OP-internal subject and
the value is projected again on each of those surfaces, so a generator whose
work is priced per call pays it per release. Determinism is therefore
load-bearing rather than an optimisation.

## [v1.0.0] — 2026-07-27

The first release under strict Semantic Versioning. From here the public `op`
surface changes only on a major version, with one stated exception: symbols
carrying an experimental stability marker, which are listed in the API surface
manifest and gated mechanically so the exemption cannot grow silently.

The release itself is a hardening and durability pass across the token
endpoint, the storage layer, and construction-time validation. The
authorization-code, refresh, CIBA, and device-code flows stage their fallible
work behind transactions and single-use compare-and-swaps, so an approved
ceremony survives a signing or persistence fault; back-channel logout fans out
through keyset-paginated grant lookups; and `op.New` rejects a far wider class
of misconfiguration up front. No new protocol surface.

Two things do widen: the security posture becomes something a deployment
declares rather than inherits by omission, and the storage layer gains a third
adapter plus durable homes for every authentication factor.

Several store-interface and construction changes are breaking for custom store
implementations — see `Changed` for the migration notes. They are the last such
changes that can land outside a major version.

Signing is ES256 only, permanently for the 1.x line, and the reasoning is
documented rather than left as a gap. Deployments needing RS256 or PS256 should
not adopt this release.

### Added

- `profile.Baseline`, the OAuth 2.1 / RFC 9700 posture, so a deployment can
  state it instead of inheriting the permissive OIDC Core 1.0 shape by leaving
  the profile unset. Its only mandate beyond the library default is PKCE on
  every authorization-code request, including confidential clients — the case
  the OIDC Core shape admits without a `code_challenge`. Declaring a profile was
  already possible; what was missing was a name for the posture most deployments
  actually want, which meant the common case was expressed as an absence and
  read as one.
- `profile.RequiredGrants`, which fails `op.New` when a declared profile names a
  grant the OP was not wired to serve, with the error naming the option that
  activates it. Features a profile demands are switched on for the embedder;
  grants are not, because activating one pulls in collaborators only the
  embedder can supply — FAPI-CIBA needs the CIBA grant and everything behind it.
  Silently serving a profile minus its central grant is the failure this
  replaces.
- A `startup.profile` audit event emitted once per successful `op.New`, carrying
  the declared profiles, features, and grants alongside the policy they resolved
  to: PKCE / PAR / nonce mandates, sender constraint, token TTLs and formats,
  signing algorithm, and the DPoP-nonce requirement. The resolved posture is
  what an operator needs to read, and until now it existed only as the sum of
  the option set.
- `op/storeadapter/dynamodb`, a third storage adapter covering every `op/store`
  substore, published as its own module so the AWS SDK stays out of the main
  module's `go.sum` until an embedder opts in. Each substore gets one table with
  its key, index, and TTL attributes projected alongside the record as a JSON
  document, so a record-shape change needs no table migration. Expiry is
  enforced on read against the injected clock rather than trusting the TTL
  attribute — DynamoDB reclaims expired items asynchronously, so an expired code
  would otherwise stay redeemable for as long as the sweep lags. `store.Transactional`
  is backed by a write buffer that collapses repeated writes per item and commits
  as one `TransactWriteItems`, with each buffered action carrying the condition
  its read justified and reads consulting the buffer first; every security
  decision reads through a strongly consistent `GetItem`. `CreateTables`
  provisions for development while `TableDefinitions` exposes the same key
  schemas to infrastructure tooling. The adapter's `Store` is listed in
  `api/experimental.txt`: its construction and option surface may change in a
  minor release.
- The SQL adapter implements every authentication-factor substore —
  `store.TOTPStore`, `PasskeyStore`, `RecoveryStore`, `EmailOTPStore`, and
  `AuthnLockoutStore`, reached through `TOTPs()`, `Passkeys()`,
  `RecoveryCodes()`, `EmailOTPs()`, and `AuthnLockouts()`. They stay off
  `store.Store`, so a deployment enabling no second factor need not provision
  their tables, and the accessor names mirror the in-memory reference. The
  `totp_secrets`, `passkeys`, `recovery_codes`, `email_otps`, and
  `authn_lockouts` DDL ships for SQLite, MySQL, and PostgreSQL, renameable
  through the same `WithNaming` keys as the rest. PostgreSQL declares the
  boolean-shaped columns as `SMALLINT` because pgx refuses an integer bind
  parameter for OID 16 and one bind shape has to work across all three dialects.
- `examples/00-security-profile`, which boots two OPs from an otherwise
  identical option set — one with no profile, one declaring `profile.Baseline` —
  and sends the same confidential-client authorization request without
  `code_challenge` to each. The OIDC Core shape admits it; the baseline refuses
  it with `error=invalid_request`. Both route through one audit logger, so the
  `startup.profile` records show the resolved posture before the first request.
- `examples/18-dynamodb-store`, the DynamoDB adapter driving a browser
  authorization-code flow with every durable and volatile substore on it. It
  reads `DYNAMODB_ENDPOINT` to choose its wiring — placeholder static
  credentials against an emulator, the ambient AWS configuration otherwise — and
  ships a compose stack that keeps the emulator off the host network. It is its
  own sub-module so the AWS SDK stays out of the main module's `go.sum`.
- `op.WithUserStore`, which points claim reads at an embedder-owned user store
  while leaving every other substore of the `WithStore` backend untouched.
  Projecting an application's existing users table onto OIDC is the ordinary
  way to adopt the library, and until now it required hand-writing a wrapper
  type that shadows `Users()` on the backend store. That wrapper has a trap in
  it: built out of the `store.Store` interface rather than the concrete
  backend, it compiles and silently drops every optional capability the backend
  implements, so features that depend on those capabilities disable themselves.
  The option resolves between two values instead of wrapping anything, so
  nothing can be lost. `examples/24-byo-userstore` now uses it and no longer
  carries a wrapper type at all.
- A construction-time warning when the login flow authenticates against
  different user records than the ones claims are read from. The two wirings
  are separate by design — a `Step` owns its store so a deployment can
  authenticate against something that is not the claim source — but when they
  diverge by accident nothing fails: the login succeeds, a subject is resolved,
  and the ID Token is then assembled from a row in another table. The bundled
  adapters return one value for both `Users()` and `UserPasswords()`, so an
  ordinary single-store setup stays silent.
- `op/recoverykit`, the enrolment half of recovery codes. `StepRecoveryCode`
  could spend a code but nothing public could mint one: the code alphabet, the
  batch size, and the argon2id parameters are fixed by the verifier and live
  behind `internal/`, so an embedder had no way to build a `RecoveryBatch` the
  login flow would accept. `Generate` returns the batch for a caller that wants
  to persist it inside its own transaction; `Replace` writes it and only then
  hands back the plaintext, so a storage failure cannot leave a user holding
  codes that will never verify. The plaintext is returned separately from the
  persisted batch and is display-once.
- `op/passkeykit`, the enrolment half of passkeys. `op.PrimaryPasskey` could
  assert an existing credential but nothing public could create one — the
  registration ceremony, the WebAuthn session, and the credential projection
  all lived behind `internal/`, so a login flow could demand a factor no
  embedder could enrol a user in. `Registrar.Begin` returns the creation
  options and the ceremony session as separate values so a handler cannot leak
  the session to the browser along with the challenge; `Finish` returns the
  record for a caller that owns the transaction, and `Register` persists it and
  only then reports success. `New` takes the very `op.PrimaryPasskey` value the
  login flow installs, so the Relying Party identity a credential is registered
  under and the one it is later checked against cannot drift.
- `examples/29-passkey`, the passkey lifecycle end to end: enrolment on a page
  the example owns, then a login whose second factor appears only once a device
  is registered. It binds `localhost` rather than the `127.0.0.1` every other
  example uses, because a WebAuthn Relying Party ID must be a domain and
  browsers reject an IP literal for it.
- `examples/28-email-otp-recovery`, the two factors that need no hardware and
  no authenticator app: a mailed one-time code with a printed recovery sheet
  behind it. It also shows the `Decider` seam being used for the fallback,
  because the flow has no notion of the *user* asking for a different factor —
  policy decides, and "the user keeps failing the mailed code" is the signal.
- `examples/17-spa-composite-store`, the SPA interaction seam running against
  MySQL durable + Redis volatile storage. Both halves already had examples and
  they are genuinely independent, but the combination is what gets deployed and
  neither example showed it. Ships a `compose.yaml` like `07` and `09`.
- `Provider.LocaleResolver().Message(...)` exposes read-only lookup of the
  merged message catalogue for custom server-rendered pages and out-of-band
  UI. Missing keys fall back to the configured default locale; the returned
  string is plain text, so non-HTML callers retain control of output encoding.
- `op.AuditEventCatalog`, a copy-safe public inventory of every stable audit
  event and its optional Prometheus projection. The same typed registry now
  drives in-tree emitters and the metrics bridge. Logout persistence failures,
  back-channel resolution/overflow, DCR cascade failures, device poll
  observation faults, and custom-grant outcomes are included in the catalog
  and counters.
- `store.StaticClientReconciler`; `WithStaticClients` now applies the entire
  configured set as one atomic, idempotent batch (insert missing, no-op on
  equivalent records, `ErrConflict` on divergent or non-static rows). The
  reconciliation runs only after every other fallible build step, so a failed
  `op.New` never leaves partial client records behind. Implemented in the SQL
  and in-memory adapters.
- `store.DeviceCodeStore.Revoke` and the public `devicecodekit.Revoke` helper.
  `Revoke` atomically transitions pending and approved device-code records to
  denied so a later `/token` poll cannot issue credentials, while the helper
  cascade-revokes every credential surface sharing the device grant lineage
  per the configured `RevocationStrategy` and emits an `AuditDeviceCodeRevoked`
  event. Implemented in the in-memory and SQL adapters.
- `store.RefreshRetryResponseStore` persists an already-sealed refresh response
  against its consumed predecessor so the OP can re-emit the exact response on
  the RFC 9700 grace path instead of branching the token chain; the SQL adapter
  stores it in a new `retry_response` column written atomically with the
  successor.
- `RevokeByClient` cascade on the access-token and opaque-access-token
  substores (with the matching SQL queries), so a client-scoped revocation
  reaches every issued token.
- Redis `store.SessionStore` — session state backed by the Redis adapter and
  bound to the Redis TTL (compose it with a durable backend for grants and
  credentials).
- A strict OFCS release verifier, separate from the historical regression
  diff. It rejects persistent non-PASS results, empty results, module-catalog
  drift, and stale or expired exceptions; the only accepted exceptions are
  exact entries in a clean, checked-in owner/reason/expiry manifest.
- `api/experimental.txt`, the machine-generated inventory of every symbol
  carrying an `Experimental:` marker. The marked set is the SemVer exemption
  list and everything else is stable by default, so the report is regenerated
  and diffed by `make verify`: a change to the exempt surface now arrives as a
  reviewable diff next to the code that caused it. A marker without a
  rationale, or a symbol claiming both `Experimental:` and `Stable since`, is
  rejected rather than resolved silently toward exempt.
- `sample/`, a reference application covering the arc the single-concept
  examples skip: registration owned by the application, Argon2id password
  storage, login and consent through a `interaction.Driver` the application
  implements itself, TOTP enrolment from account settings, and a relying party
  completing the round-trip — on MySQL plus Redis joined by
  `op/storeadapter/composite`, under one `docker compose up`. Its consent page
  is a worked example of granular per-scope consent, which the bundled HTML
  driver declines to offer. It is a demonstration, not a deployment: the schema
  is one embedder's model rather than a recommendation, and the application is
  not meant to be hosted.
- `cmd/op-demo` accepts `-store=composite` with MySQL and Redis DSNs, so an
  OFCS baseline can be captured against the storage shape a deployment runs
  rather than against memory. It became its own Go module in the process, which
  keeps both drivers out of every library consumer's dependency graph.

### Changed

- `WithAllowLocalhostLoopback` now also admits the textual `localhost` host in
  the issuer, not only in redirect URIs. Two rules that are each correct left a
  local WebAuthn deployment nowhere to stand: a Relying Party ID must be a
  domain and browsers reject an IP literal for it, while the issuer rule
  restricted plain http to loopback IP literals — so no local http issuer had a
  usable RP ID to pair with. The default posture is unchanged and still refuses
  `localhost`. As a consequence the issuer is validated during `op.New`'s
  validation pass rather than inside `WithIssuer`, so the carve-out is seen
  whichever order the options are given in; a malformed issuer still fails
  `op.New` with the same error.

- **BREAKING — `op.New` now rejects a configuration where the `refresh_token`
  grant is enabled and cookie keys are set but `Store.RefreshTokens()` does not
  implement `store.RefreshRetryResponseStore`.** The rotation path seals a
  durable retry response whenever it holds encryption keys, and those keys are
  the cookie keys the `authorization_code` grant already makes mandatory, so a
  bring-your-own refresh store without the extension compiled, passed `op.New`,
  served authorization requests, and then failed every rotation at request
  time. *Migration:* implement `RefreshRetryResponseStore`; the bundled
  adapters already do, so only external backends are affected — and those were
  already failing rotation. The store package now states the capability
  placement rule normatively and publishes the requirement matrix it implies,
  covering both the extensions `op.New` demands and the ones that degrade
  silently.
- ES256 is the only supported token-signing algorithm, and that is now a stated
  permanent policy for the 1.x line rather than an unfilled gap. The discovery
  document, the conformance exclusion manifest, and the documentation all say
  so; RS256 and PS256 are not planned.
- **BREAKING — authorization-code stores must now implement
  `store.Transactional`, and their interaction substore must implement
  `store.InteractionStoreCAS` (`CompareAndSwap` and `DeleteIfUnchanged`).**
  Authorization completion persists an immutable retry intent, commits
  Grant / PAR / authorization-code mutations together, establishes the Session
  idempotently, and deletes the interaction last; silent and first-party
  auto-consent mints use the same transaction boundary. *Migration:* BYO stores
  that enable `grant.AuthorizationCode` must add a real `BeginTx`
  implementation and atomic expected-`RawState` interaction transitions; the
  SQL, in-memory, and `examples/26-byo-store-from-scratch` implementations are
  references. Transaction-bound Grant reads must lock rows, use serializable
  isolation, or surface an equivalent optimistic conflict before Save so
  concurrent scope/RAR merges cannot lose updates.
- **BREAKING — `store.GrantStore` now requires
  `ListClientIDsBySubject(ctx, subject, cursor, limit)`.** Back-channel logout
  uses this distinct, keyset-paginated view to bound both grant query results
  and client-registry lookups before target resolution, pulling one bounded
  page per notice and emitting an overflow event with the next cursor instead
  of scanning every grant row; it advertises
  `backchannel_logout_session_supported: false` since grant-based fan-out
  retains no RP-specific session lineage. `ListClientIDsBySubject` lives on a
  new optional `store.GrantClientLister` extension, so machine-to-machine
  backends that never mount the browser `authorize` / `end_session` endpoints
  need not implement it; `op.New` rejects an interactive configuration whose
  `GrantStore` lacks it. *Migration:* implement a stable ascending client-ID
  query returning at most `limit` IDs plus `NextCursor` when another page
  exists — do not delegate to `ListBySubject` and slice its full result. The
  in-memory, SQL, and `examples/26-byo-store-from-scratch` adapters show the
  required semantics.
- **BREAKING — trusted-proxy mTLS certificate headers now accept exactly one
  field containing one raw or percent-encoded `CERTIFICATE` PEM block.**
  Duplicate fields, PEM chains, and trailing non-whitespace data are rejected
  as `ErrCertMalformed` instead of silently selecting the first certificate.
  The forwarded certificate is no longer compared with the handshake leaf: on
  dual-mTLS / mesh hops the handshake leaf identifies the proxy transport, so a
  mismatch is the normal topology, not an attack. *Migration:* configure the
  TLS terminator to strip the inbound header and forward only the verified
  OAuth client leaf.
- **BREAKING — account-lockout state moves to a versioned
  `AuthnLockoutStore.CompareAndSwap` contract keyed on an opaque
  backend-managed `Version`,** replacing the earlier `StampLock` extension.
  Failure increment, window rollover, lock stamping, and success reset apply as
  one transition recomputed from the latest record until it commits, so
  parallel failures across factors cannot lose updates and a concurrently
  committed failure is never erased by a stale reset. *Migration:* BYO lockout
  stores must implement `CompareAndSwap`; the in-memory reference and the
  reusable adapter contract show the semantics.
- **BREAKING — passkey stores must now implement
  `store.PasskeyStore.UpdateAssertion` (`PasskeyAssertionUpdate`),** which
  commits sign-count, clone-flag, and last-used fields as one atomic write
  instead of a whole-record `Put` that could rewind security state. *Migration:*
  BYO passkey stores add `UpdateAssertion`; the in-memory reference implements
  it.
- **BREAKING** — an `EncryptionKey`'s `NotAfter` is now a hard retirement
  deadline: on or after it the OP refuses to decrypt for that `kid` and drops
  the public half from the published JWKS, so RPs are never directed to a
  recipient the OP can no longer decrypt for.
- The zero-configuration `interaction.HTMLDriver` now consumes the same locale
  resolver as `/authorize`: `WithLocale` additions and overlays are reflected
  in password-page titles, labels, and submit buttons; untranslated keys retain
  the built-in English fallback, and all translated output is HTML-escaped at
  emission.
- **BREAKING** — the token-endpoint transaction view (`Tx`) gains
  `AccessTokens`, `OpaqueAccessTokens`, and `GrantRevocations`, and the TOTP
  and email-OTP substores gain `CompareAndSwap` (with an in-memory
  implementation); BYO stores backing these surfaces must implement the new
  members.
- The lax OIDC Core 1.0 §11 reading of `offline_access` (an `openid`-only grant
  may refresh) is the default and is now applied consistently to the
  authorization-code issuance path as well as the refresh exchange;
  `offline_access` is required only under `op.WithStrictOfflineAccess`.
- Endpoints now mount under the issuer URL path: an issuer like
  `https://idp.example.com/tenant` serves the token endpoint at
  `/tenant/oidc/token` and matching paths for every protocol handler, with the
  `.well-known` suffix placed before the issuer path per OpenID Connect
  Discovery 1.0 so advertised and mounted URLs agree. `Endpoints` overrides are
  validated as clean absolute paths at construction (query strings, fragments,
  duplicate slashes, percent-encoding, and wildcard syntax are rejected).
- Back-channel logout deliveries dispatch through a bounded worker pool
  (`DefaultMaxConcurrentDeliveries`) with the deduplicated audience capped at
  `DefaultMaxTargets`; the HTTP deliverer adopts only an embedder client's
  `Transport`, keeping redirect, timeout, and dial-time SSRF policy mandatory.
- `examples/27-durable-mfa-store` reads `storage.TOTPs()` from the SQL adapter
  instead of carrying a hand-written substore with its own DDL and migration
  step, and wires the cross-factor lockout counter to the same database through
  `op.WithAuthnLockoutStore(storage.AuthnLockouts())`, so the guess budget is
  one budget across restarts and replicas. The example existed to fill an
  adapter gap that no longer exists; what it demonstrates now is durable factor
  persistence, with examples 28 and 29 covering the sibling factors. Its test
  narrows to the one claim it still adds — that factors survive a restart —
  since replay rejection, compare-and-swap, and error spellings are pinned by
  the adapter's own contract run.

- **BREAKING — `op.Require` names a step kind instead of carrying a step.**
  The field changes from `Step Step` to `Kind StepKind`. `Require` never
  introduced a step: the orchestrator resolved it by kind against the steps the
  flow declared and read nothing else off the value, so a `Decider` that
  returned a fully-configured `Require{Step: op.StepRecoveryCode{Store: st}}`
  had its store silently ignored, and a kind the flow had not declared failed
  the login at request time. The godoc promised the opposite ("a Decider can
  drive arbitrary step-up chains"), which is how the shipped
  `examples/28-email-otp-recovery` walked into it. Selection-only is the
  intended semantics — it is what keeps the factors a login can demand readable
  off the `LoginFlow` — so the type now says so. *Migration:* replace
  `op.Require{Step: s}` with `op.Require{Kind: s.Kind()}`, and declare the step
  on the flow if it is not there already; a step only the `Decider` schedules
  is declared as a `Rule` whose predicate never fires.

### Removed

- **BREAKING — `profile.IGovHigh`.** The constant named a profile whose
  constraint table was never written: `op.New` rejected it unconditionally, and
  every profile predicate answered it with the permissive arm. An exported
  identifier that cannot be constructed with is not a reservation, it is a
  promise the library was not keeping, and after this release it could not be
  withdrawn without a major version. *Migration:* none — no configuration that
  named it could ever boot. It was the last enumerator, so the values of the
  remaining constants are unchanged.

### Security

- Passkey `AAGUIDAllowlist` is enforced against an authenticated AAGUID.
  Previously `PrimaryPasskey` requested no attestation at all, so the AAGUID the
  allowlist compared was a plain field of the registration response rather than
  something the hardware proved — a software authenticator could register by
  naming an approved model. Configuring an allowlist now switches the ceremony
  to `direct` conveyance, and a registration whose attestation does not identify
  the model (self-attested or unattested) is refused instead of being matched
  against the list. **BREAKING** at the `passkey.Config` level: pairing
  `AAGUIDAllowlist` with any conveyance other than `direct` is now a
  construction error. Embedders using `op.PrimaryPasskey` need no change beyond
  expecting a user-agent attestation prompt during registration; leave
  `AAGUIDAllowlist` empty to keep the previous prompt-free ceremony.
- mTLS proxy header: a payload carrying more than one PEM block is rejected by
  counting block markers before decoding, rather than by checking what the PEM
  decoder reports as remaining input. The decoder skips a block whose base64
  body does not decode and returns the following block with an empty remainder,
  so a chain whose leading certificate was unparseable resolved to the trailing
  one — and a decoding step could produce that state on its own, because form
  decoding rewrites `+`, a base64 alphabet character, to a space and the PEM
  decoder strips spaces out of the body. Whoever composed the header could
  therefore choose which leaf the OP bound. Percent-decoding is now attempted
  before form-decoding so an unescaped payload is not rewritten at all.
- JAR: every URL-indexed JWKS cache is bounded with LRU-style eviction and
  expired-entry pruning, and a document carrying more keys than the parse cap is
  rejected, so hostile client registrations cannot grow process memory without
  bound.
- The remote client-resolver caches (client encryption JWKS and the
  sector-identifier resolver) share one size-bounded TTL/LRU primitive with
  per-key singleflight and negative caching, giving URLs controlled by clients a
  bounded entry count and a negative TTL.
- DPoP: the replay-protection record is namespaced by proof thumbprint
  (`dpop:<jkt>:<jti>`) so two distinct proof keys reusing one `jti` no longer
  collide, while a replay by the same key still surfaces as a replayed proof.
  The thumbprint is computed before the record is marked, preserving the
  malformed-proof-never-advances property.
- Authenticators: TOTP and email-OTP verification uses a `CompareAndSwap` retry
  loop so concurrent wrong-code attempts each advance the brute-force counter
  instead of a stale writer clobbering the winning state; email-OTP resend
  reserves its challenge before invoking the mailer so a racing resend cannot
  reuse a stale rate-limit snapshot.
- Sender-constraint (DPoP / mTLS) checks and revocation checks now run ahead of
  the single-use `Consume` on the refresh exchange and are fail-closed before a
  fresh access token is minted.
- Token exchange enforces the OIDC Core required claim set (`iss`, `sub`, `aud`,
  `exp`, `iat`) with time bounds when a `subject_token` is an ID token — so the
  mandatory source-token TTL cap always has a live `exp` — and decodes `aud` in
  both RFC 7519 shapes, rejecting missing, empty, or malformed values as an
  invalid token.
- Redact MySQL and Redis connection credentials from the storage examples'
  startup diagnostics. The Redis adapter now also returns a generic parse error
  for malformed DSNs, so an invalid percent-encoded credential cannot be copied
  into an error message; `oidcredis.RedactedDSN` provides the same structural,
  fail-closed representation for embedder logs.
- Harden `op.LoadPublicJWKS` into a public-member allowlist normalizer:
  symmetric `oct` and unsupported key types are rejected, while RSA, EC, and
  OKP inputs retain only their key-type public parameters and standard public
  JWK metadata. Private and unknown extension members can no longer survive by
  falling outside a private-parameter denylist.

### Fixed

- Passkey registration could never succeed. The WebAuthn session ferried
  between the two halves of the ceremony dropped the list of credential
  algorithms announced at the start, and the verifier checks the new
  credential's algorithm against that list — an empty list matches nothing, so
  every registration was rejected as an invalid attestation. The list is now
  re-derived when the session is decoded. The gap survived because no test ran
  a registration to completion; the ceremony is now exercised end to end
  against a real ES256 authenticator, including the login that follows it.
- `examples/26-byo-store-from-scratch` did not implement
  `store.RefreshRetryResponseStore`, so the example that exists to teach the
  store contract could not boot against the version of the contract this
  release ships. The store contract suite gained a case for the extension,
  which is what found it: the interface is required whenever the refresh grant
  runs with cookie keys, yet nothing in the suite exercised it, so any backend
  could implement it wrongly — or not at all — and still come up green. The
  case pins the association a retry depends on, that the sealed response is
  reachable by the predecessor the client presents.
- The reference application's container built on a Go release older than the
  module requires, and its build context reached the repository root, where a
  `go.work` naming a member set without `sample/` stops the build outright. The
  base image tracks the toolchain and a `.dockerignore` keeps workspace files
  out of the context — the failure only appeared on a release commit, which is
  where the workspace file is generated.
- `examples/28-email-otp-recovery` required a recovery step the flow had not
  declared, so the fallback it exists to demonstrate ended in HTTP 500 with
  nothing logged. The example now declares the step and its `Decider` ends the
  login itself once the recovery code is accepted; without that last part the
  failure count that opened the fallback keeps re-selecting a completed step
  and the flow asks for the unreachable mailed code again. The browser harness
  gained cases for both paths, which is what surfaced this.
- Documentation and comments across the tree cited internal design notes,
  audit-finding identifiers, and work-phase labels that do not ship with the
  repository, and named other OpenID Connect implementations by project. Each
  now states the constraint or the divergence itself. Stability markers claimed
  the API had been stable since a `v0.x` release — a promise that did not exist
  before this one — or carried an unfilled `v0.x` placeholder; all of them now
  read `v1.0`. `SECURITY.md` states the supported-version window for a 1.x
  line.
- Conformance harness: an authorization response in `form_post` mode with no
  prompt to walk — the second leg of `prompt=none`, `id_token_hint`, and
  `max_age` — left the driver looking for an interaction page that was never
  going to arrive, so four modules stalled without a verdict while the same
  modules passed in redirect mode. The strict release gate now refuses to treat
  a module that reached no verdict as a skip, and reports the two that remain
  genuinely undrivable in a section of their own with the evidence for each.
- Conformance binary: wrapping the store for the FAPI-CIBA profile hid every
  optional capability the concrete store exposes, because the wrapper embedded
  the `store.Store` interface rather than re-declaring them. Dynamic
  registration refused to boot under that profile; static-client reconciliation
  and transaction staging turned themselves off with no error at all.
- Refresh exchange (RFC 9700 grace path): post-preflight mutations are staged
  behind a transaction and the buffered response is forwarded only after commit,
  so a signing, JWE, cache, or write failure rolls `Consume` back instead of
  stranding the predecessor token. With a retry-response cache configured, a
  bearer grace retry re-emits the exact sealed response from the original
  rotation. A sender-constrained (DPoP / mTLS) grace retry re-mints the access
  token bound to the key the retry presents — a confidential client may rotate
  its DPoP key across refreshes (RFC 9449 §5), and replaying the originally
  bound token would hand back one the client can no longer use, failing every
  resource call with a `cnf` thumbprint mismatch — while re-emitting the
  original successor refresh token, so the chain is never rotated twice.
- CIBA and device-code polls assemble the fallible token bundle (signing plus
  opaque/refresh persistence) before the single-use `Consume` CAS; a poll that
  loses the CAS discards its pre-persisted credentials, so an approved ceremony
  is no longer lost to a signing or persistence fault while single-use is
  preserved.
- Preflight RFC 9396 `authorization_details` against the live Grant before the
  refresh `Exchange` consumes the predecessor token (the token snapshot stays
  the fallback for missing or sparse grants). The preflight stays outside the
  write transaction to avoid a stale SQLite WAL snapshot; after `Consume`, the
  transaction re-reads the Grant and rolls back when its details changed, so a
  concurrent grant-management update neither mints stale authorization nor
  strands the predecessor token.
- Project the originating `GrantID` from opaque access-token records into the
  synthetic `/userinfo` claims so pairwise subject configurations recover the
  OP-internal subject; a legacy opaque record without a `GrantID` is rejected
  under pairwise projection instead of serving a wrong subject.
- Client registration rejects a `redirect_uris` or `post_logout_redirect_uris`
  entry carrying a bare trailing `#`. RFC 6749 §3.1.2 forbids a fragment
  component and an empty one is still a fragment; testing the parsed fragment
  admitted it, leaving a registered value a user agent truncates before the OP
  ever sees it, so the stored URI could never equal the one presented at
  `/authorize`. Registrations using that shape now fail with
  `invalid_redirect_uri` instead of succeeding into an unusable state.
- Dynamic client registration: map an explicit JSON `null` in optional metadata
  to the same empty value as an omitted property (RFC 7592 deletion) so
  `jwks: null` never reaches the JWK parser as a malformed set, reject
  `backchannel_logout_session_required` since the grant model retains no
  client-specific session lineage, and emit typed audit events when a
  delete-cascade revocation probe fails instead of dropping the fault.
- Passkey assertion state (sign-count, clone-flag, last-used) commits as one
  atomic write stamped from the exact record the signature was verified
  against, so concurrent assertions keep counters monotonic instead of a
  whole-record `Put` rewinding security state.
- Reject typed-nil login-flow, authentication, interaction, clock, and JWE
  private-key dependencies during `op.New` validation, distinguishing an absent
  nil interface (documented default) from an explicitly supplied typed nil, and
  validate configured endpoint paths for route collisions — configuration
  errors now surface before metrics registration, route construction, store
  writes, or an `http.ServeMux` panic.
- Bound in-memory refresh-token revocation by client or grant to the matching
  token set via client-ID and grant-ID secondary indexes under the refresh
  store's existing lock and transaction boundary, avoiding full token-map scans
  during DCR deletion and grant revocation without changing retained-record or
  replay semantics.
- The end-session handler records session-destroy, token-revoke, and
  back-channel resolution failures as distinct audit events while keeping the
  browser response non-blocking; `RevokeJWTAccessTokensByGrant` now returns
  store errors and the grant-management revoke path treats them fail-closed.
- Origin canonicalisation re-brackets a literal IPv6 host. `url.URL.Hostname`
  strips the brackets, so an issuer or configured origin using an IPv6 literal
  canonicalised to `http://::1:8080` — a form no browser sends — and never
  matched the incoming `Origin` header, rejecting every state-changing
  same-origin request and the CORS allowlist derived from the same value.
- Redis adapter: `WithKeyPrefix` and `WithMaxValueBytes` now surface an option
  error at construction instead of being silently dropped.
- The examples' relying-party kit encoded EC JWK coordinates in the minimal form
  `big.Int.Bytes` returns instead of left-padding to the 32 octets RFC 7518
  §6.2.1.2 requires. A coordinate starting with a zero byte — roughly one
  ephemeral key in 256 — produced a 31-octet value, and a conforming parser
  rejects the resulting JWK as malformed, so a FAPI 2.0 example failed at a rate
  low enough to read as a flake. Fixed-width encoding now applies to the DPoP
  proof header, its thumbprint, and the published JWK set alike, so all three
  agree.
- Corrected the public `grant.RefreshToken` and `ScopeNameOfflineAccess`
  documentation to match the historical issuance default: `openid` plus the
  client's `refresh_token` grant is sufficient, while requiring `offline_access`
  is an explicit `op.WithStrictOfflineAccess` opt-in. Runtime behaviour is
  unchanged.

## [v0.9.5] — 2026-07-13

A security-hardening release: no new protocol surface, but a broad sweep of
abuse-resistance and correctness fixes across PKCE enforcement,
`private_key_jwt` key selection, DPoP token binding, the authenticator chain,
PAR consume semantics, and session-cookie handling, plus a round of dependency
updates. One new option (`WithPARLifetime`) is added and one behaviour change is
breaking (PKCE is now mandatory for public and native clients).

### Added

- `op.WithPARLifetime` — override the lifetime of a `request_uri` issued by the
  PAR endpoint (RFC 9126 §2.2; default 60 seconds). Zero selects the default; a
  negative value is rejected at construction. The lifetime bounds only the
  presentation window at `/authorize` — the `request_uri` stays single-use at
  code emission, so an interactive login that outlives the lifetime still
  completes.
- A runnable durable SQL-backed `store.TOTPStore` example
  (`examples/27-durable-mfa-store`) as a copy-and-adapt template for the
  embedder-owned authentication-factor persistence gap, covered by contract and
  durability tests. Authentication-factor stores (TOTP, passkey, recovery codes,
  email OTP, lockout) are the embedder's responsibility; only the in-memory
  reference ships an implementation.

### Changed

- **BREAKING — PKCE (`code_challenge`) is now mandatory for public and native
  clients at `/authorize`, independent of the active profile.** A public or
  native client that omits `code_challenge` receives `invalid_request` at the
  authorization endpoint and no authorization code is issued; the OP never issues
  a non-PKCE code to these clients. *Migration:* register public and native
  clients with PKCE (S256). The token-endpoint PKCE downgrade guard remains as
  defense in depth.
- The `private_key_jwt` assertion verification key is selected by JWS `kid`
  (RFC 7515 §4.1.4), and trial verifications are capped whether or not a `kid` is
  present. `kid` uniqueness is unenforced, so a client serving many keys —
  including same-`kid`, same-`alg` duplicates — can no longer force one signature
  verify per key, bounding a DoS-amplification vector.
- Dependency updates: `go-webauthn/webauthn` v0.13.4 → v0.17.4,
  `golang-jwt/jwt/v5` v5.2.3 → v5.3.1, `golang.org/x/crypto` v0.53 → v0.54, and
  the SQL drivers (`go-sql-driver/mysql` v1.10.0, `jackc/pgx/v5` v5.10.0,
  `modernc.org/sqlite` v1.53). The unmaintained `mitchellh/mapstructure`
  dependency is replaced by the maintained `go-viper/mapstructure/v2` fork.

### Fixed

- Re-show the email-OTP verify prompt on a wrong code — preserving the delivered
  code — instead of restarting at the send screen, while still yielding to a
  pending captcha challenge.
- Honour the RFC 8252 loopback any-port allowance for `post_logout_redirect_uri`
  on native and public clients, matching `redirect_uri`.
- Surface a retryable, audit-visible error on TOTP and recovery
  compare-and-swap loss instead of silently re-prompting.
- Align the transactional in-memory PAR `Consume` — and the
  byo-store-from-scratch reference store — with the `PushedAuthRequestStore`
  contract: `Consume` enforces single-use only, and expiry is gated at
  presentation by `Find`, so an interactive login that outlives the `request_uri`
  lifetime still redeems exactly once. Pinned with a new transactional contract
  case so the implementations cannot drift.
- Equalise the `private_key_jwt` no-keys rejection timing with the
  wrong-signature path, and memoize the per-request client-store lookup during
  assertion verification (collapsing 2–4 `GetClient` calls into one).

### Security

- Reject DPoP-bound access tokens presented under the `Bearer` scheme at
  `/userinfo`; RFC 9449 §7.1 requires the `DPoP` scheme for sender-constrained
  tokens.
- Clear a tampered or undecodable session cookie at the authorization endpoint
  instead of carrying it forward.
- Reject private and symmetric keys during JWKS parsing; the prior type assertion
  was a no-op that let non-public key material through.
- Revoke the persisted opaque access-token row on every post-mint `server_error`
  path (id_token mint/encrypt failure, refresh-issuance failure, and the
  grant-tombstone mint refusal) via a shared helper, so no orphaned still-valid
  token lingers until TTL or GC.
- Raise the pinned Go toolchain to `go1.26.5` across the root module, the
  storage-adapter sub-modules, and CI to pick up the `crypto/tls` fix for
  GO-2026-5856 (Encrypted Client Hello privacy leak); the previously pinned
  `go1.26.4` is affected.

## [v0.9.4] — 2026-07-02

A security-hardening release: no new protocol surface, but a broad sweep of
correctness and abuse-resistance fixes across token exchange, mTLS binding,
the authenticator chain, refresh-token rotation, and the storage adapters.
Two device-grant options are added and the device-code lifetime is decoupled
from the access-token TTL (see Changed).

### Added

- `op.WithDeviceCodeExpiry` and `op.WithDeviceCodePollInterval` — the
  device-code lifetime and poll interval are now independent, configurable
  options defaulting to the device-grant defaults, instead of being derived
  from the access-token TTL.

### Changed

- **BREAKING — the device-code lifetime is decoupled from the access-token
  TTL.** The device flow previously derived its code lifetime and poll interval
  from the access-token TTL, so a short access-token lifetime made the device
  flow unusable. They now default to the device-grant defaults and are set
  independently via `WithDeviceCodeExpiry` / `WithDeviceCodePollInterval`.
  *Migration:* deployments that relied on a custom access-token TTL to size the
  device-code window must set the new options explicitly.
- **BREAKING — a non-zero refresh grace period is rejected under a FAPI 2.0
  profile at construction.** `op.New` now fails fast instead of silently
  allowing a refresh-token replay window that the FAPI 2.0 contract forbids.
  *Migration:* remove the refresh grace-period option from FAPI-profiled
  providers.
- The CIBA `binding_message` is validated (trim, length bound, control-character
  rejection) and persisted raw instead of HTML-escaped, so the authentication
  device shows the value the consumption device sent; the transaction-confirmation
  interlock is no longer broken for messages containing `& < > " '`.
- Strict-CORS responses now expose `DPoP-Nonce`, `WWW-Authenticate`, and
  `x-fapi-interaction-id` so a browser SPA can complete the DPoP nonce-retry loop.
- The unused `SubjectProjector` field on the authorize endpoint is removed;
  subject projection stays wired at the token, userinfo, and introspection
  endpoints.
- The Go toolchain is pinned to `go1.26.4` across the root module, the
  storeadapter sub-modules, and the examples, and the `golang.org/x/*`
  dependencies (`crypto`, `sync`, `sys`, `mod`, `net`, `text`, `tools`,
  `telemetry`) are bumped to their current patched releases.

### Fixed

- **Refresh replay-revocation race.** A rotation save can no longer outrun a
  concurrent chain revocation: the SQL adapter re-checks the parent under a row
  lock inside the rotation transaction, and the in-memory adapter performs the
  parent-still-alive check inside the same critical section as the insert. A
  replayed stolen refresh token's rotated descendant is now reliably revoked.
- Expired refresh tokens read as not-found on the SQL adapter, matching the
  in-memory adapter, so an expired-token replay no longer produces a false
  `replay_detected` audit and chain-revoke cascade.
- **mTLS token-binding collapse.** With a client-certificate forwarding header
  configured and a trusted proxy peer, the forwarded header certificate is
  authoritative for the `cnf` binding and a handshake/header thumbprint mismatch
  is rejected (`ErrCertSourceConflict`, 400 `invalid_request`) rather than
  silently binding the proxy's own certificate. `writeMTLSError` now maps
  `ErrCertUntrusted` to 401 `invalid_client` instead of falling through to 500.
- **`MinAAL` step-up enforcement** on the legacy authenticator chain:
  `RiskOutcome.MinAAL` is threaded from the risk assessor through the pre-factor
  consult into candidate selection, excluding authenticators below the required
  assurance level.
- The account-chooser (`select_account`) re-entry path seeds `acr` / `amr` /
  auth time from the selected session, so a chooser-only grant no longer
  downgrades to empty `acr` / nil `amr` in the id_token.
- The sector-identifier resolver evicts a stale entry on a content-hash change
  (a legitimately updated sector document recovers without an OP restart) and
  rejects a document with trailing bytes after the JSON array; pairwise
  sector-host derivation uses the URL hostname (port independent).
- The Redis chooser-group index key is given a TTL so abandoned sets no longer
  accumulate and evict live session keys under a volatile `maxmemory` policy.
- SQL table-name overrides are validated to be pairwise-distinct and
  non-colliding at construction, and the schema rewrite uses a single-pass
  exact-name substitution.
- `ConfidentialClient.TokenEndpointAuthSigningAlg` is now persisted by `seed()`;
  `WithMTLSProxy` config is stored on the provider config instead of a
  package-global map (no leak on hot-reload); the custom-grant clock access is
  nil-safe; and the kid-present JWE decrypt path gains the same alg/key-shape
  pre-check as its siblings.
- **RP key rotation for `private_key_jwt` clients that register a `jwks_uri`.**
  When a client-assertion is signed with a key whose `kid` is absent from the
  OP's cached copy of the client's `jwks_uri` keyset — the signal that the RP
  rotated its keys — the OP now performs a single cache-bypassing refetch and
  retries verification, instead of rejecting the assertion until the cache TTL
  lapses. The refetch is throttled per URL so an assertion replayed with random
  unknown `kid`s cannot amplify into unbounded outbound fetches.

### Security

- **Token-exchange down-scope invariant (RFC 8693).** The policy decision is
  re-verified after it is applied: the granted scope must remain a subset of the
  requested (subject-token-bounded) scope and the granted audience a subset of
  the requested audience. A broadening decision is rejected with `invalid_scope`
  / `invalid_target` plus an audit event, closing a privilege-escalation path
  where a policy bug could mint tokens for scopes or audiences the
  `subject_token` never carried. Subject-token audiences are normalised to the
  RFC 8707 canonical form before comparison.
- **2FA brute-force visibility.** TOTP, email-OTP, and recovery wrong-code
  branches route through the shared retry path, so a failure increments the
  counter and fires the observer, letting the captcha gate engage; the email-OTP
  delivery-failure branch is padded to stay constant-time.
- Audit events record a non-reversible fingerprint of the authorization code and
  refresh token instead of the raw secret.

## [v0.9.3] — 2026-06-14

### Highlights

- RFC 9396 Rich Authorization Requests, OAuth 2.0 Grant Management, and
  RFC 9728 protected-resource metadata land together: `authorization_details`
  is validated, persisted on the grant, and echoed on JWT access tokens and
  introspection; grants can be queried and revoked; and each registered
  resource advertises its protecting authorization servers.
- The SQL adapter now implements the device-code and CIBA substores, so
  `WithDeviceCodeGrant` / `WithCIBA` run on mysql / postgres / sqlite —
  previously these grants only worked on the inmem reference store.
- Refresh-token rotation now preserves the original authentication context
  (`auth_time`, `acr`, `amr`, `authorization_details`, and more), so
  refresh-derived id_tokens and JWT access tokens reproduce it faithfully.
- Client-supplied verification keys (`client_assertion` and JAR request
  objects) are now held to the OP key-shape floor — a breaking tightening
  for clients still signing with sub-floor keys (see Changed).

### Added

- **RFC 9396 Rich Authorization Requests.** `authorization_details` is
  accepted and validated against the `op.WithAuthorizationDetailTypes`
  registry at `/authorize`, `/par`, and `/token`, persisted on the grant,
  and echoed on JWT access tokens (RFC 9068 §2.2.3) and introspection
  (RFC 9396 §5, §10). Gated by the `RAR` feature flag; oversize requests are
  rejected as `invalid_request`, other malformed shapes as
  `invalid_authorization_details`.
- **OAuth 2.0 Grant Management** via `op.WithGrantManagement`: the
  `grant_management_action` / `grant_id` authorization parameters, the query
  and revoke endpoint, PAR push-time validation, and discovery advertisement.
- **RFC 9728 protected-resource metadata** via `op.WithProtectedResources`,
  served at the OP root well-known location per registered resource with the
  issuer stamped into `authorization_servers`.
- `op.StepUpChallenge` — builds the value of an RFC 9470 §3
  `WWW-Authenticate: Bearer` challenge (`error="insufficient_user_authentication"`
  plus `realm` / `acr_values` / `max_age`) for an embedder's resource server
  to return. The OP itself never emits the header; it honours the advertised
  `acr_values` / `max_age` when the client re-authorizes.
- `op/storeadapter/sql` device-code and CIBA substores, with new
  `oidc_device_codes` / `oidc_ciba_requests` tables across the three dialects,
  table-name overrides, and contract-harness coverage.
- `AuthnLockoutStamper` optional store extension (`StampLock`) — stamps
  `LockedUntil` atomically without a whole-row `Put`, closing the cross-factor
  lockout lost-update race. Stores that omit it fall back to `Get`+`Put`; the
  inmem reference implements it.
- `RefreshChainResolver` optional store extension — resolves hashed
  refresh-token pointers for the internal replay-cascade chain walk while the
  public `Find` / `Consume` lookups stay hash-only and constant-time.
- `jose.AssertJWEAlgKeyShape` and `jose.ParseJWKSet`, holding outbound JWE to
  the OP RSA floor and EC curve allow-list before encryption.
- `examples/25-byo-table-names` (remap every SQL adapter table to
  embedder-owned names) and `examples/26-byo-store-from-scratch` (implement
  the `Store` interface end to end without the bundled SQL adapter), both
  wired into the apiverify / browserverify harnesses.

### Changed

- **BREAKING — client verification keys held to the OP key-shape floor.**
  `client_assertion` keys (`internal/clientauth`) and JAR request-object keys
  (`internal/jar`) are now gated through `jose.AssertAlgKeyShape`
  (RFC 7518 §3.3 / RFC 8725 §3.2): RSA must be ≥ 2048 bits and the EC curve
  must match the declared `alg`. A sub-floor or curve-mismatched key is
  rejected as `ErrSigInvalid` rather than passed to go-jose under a laxer
  check. *Migration:* clients signing `client_assertion` or request objects
  with sub-2048-bit RSA or a mismatched EC curve must rotate to compliant keys.
- **BREAKING — `RefreshTokenStore.Consume` is now an atomic compare-and-set.**
  It must return the consumed record on `ErrAlreadyConsumed` so a replay
  cascade can revoke the whole chain (RFC 6749 §10.4); a
  `refresh.replay_detected` audit event is emitted before the best-effort
  revoke. *Migration:* custom `RefreshTokenStore` implementations must make
  `Consume` a CAS that yields the prior record on replay.
- **BREAKING — `store.RefreshToken` carries the authentication context.**
  New fields (`auth_time`, `acr`, `amr`, `authorization_details`,
  `subject_public`, `origin`, `access_token_extra`) and `RefreshTokenOrigin`
  thread through the inmem / sql / composite adapters with new
  `oidc_refresh_tokens` columns. *Migration:* SQL-backed stores must apply the
  new column migrations; custom stores must persist the new fields. Rows
  written before the `origin` field stay refreshable (empty origin).
- **BREAKING — static client seeds are validated against the active profile's
  allowed `token_endpoint_auth_method` set at construction.** Under a FAPI
  profile (`FAPI2Baseline` / `FAPI2MessageSigning` / `FAPICIBA`), whose
  conformant methods are `private_key_jwt` / `tls_client_auth` /
  `self_signed_tls_client_auth`, `op.New` now rejects a `WithStaticClients`
  seed that uses `none` or `client_secret_*` instead of accepting it. *Migration:*
  a FAPI deployment must seed only `private_key_jwt` / mTLS clients; move any
  public or `client_secret_*` clients out of the FAPI-profiled provider.
- **BREAKING — refresh-token `id` / `parent_id` are hashed at rest.** Public
  `RefreshTokenStore.Find` / `Consume` are now hash-only constant-time lookups;
  the internal chain walk resolves stored handles through the new optional
  `RefreshChainResolver`, and SQL schema validation rejects legacy (unhashed)
  refresh table shapes. *Migration:* SQL-backed stores must adopt the hashed
  refresh schema; custom stores must persist hashed ids and implement
  `RefreshChainResolver` for replay-cascade revocation.
- **BREAKING — one-time auth factors are single-use via atomic compare-and-set.**
  `emailotp` Consume, `totp` Accept, and `recovery` Consume now return
  `ErrAlreadyConsumed` on replay so a code cannot be accepted twice under
  concurrency. *Migration:* custom factor stores must make these CAS operations
  (the inmem reference shows the shape).
- **BREAKING — terminal factor failures now render HTTP 400, not 500.** Expired
  or consumed one-time codes, lockout, required reset, and too-many-resends are
  wrapped in the new `authn.ErrFactorAbort` sentinel, which the authorize
  endpoint maps to `400`. *Migration:* embedders keying off the prior `500` for
  these cases must handle `400`.
- `op.New` now rejects a nil `SessionStore` at construction when the grant set
  mounts the browser authorize endpoint, using the same predicate the runtime
  enforces (`validateStoreCapabilities`).
- Pre-issuance client authentication is consolidated into `endpointsupport`,
  matching the HTTP Basic scheme case-insensitively per RFC 7617.

### Fixed

- SQL table-name overrides now rename the metadata table in `rewriteSchema`.
  The rename pair was present in `applyOverrides` and `knownNamingKeys` but
  missing from the schema rewrite, so the query builder targeted the renamed
  table while `Migrate` created `op_metadata` under its default name — booting
  an override-configured store broken at the first query.
- Save-time garbage collection for the SQL and inmem device-code / CIBA
  substores, with zero-expiry preservation guards.
- Grant `ListBySubject` no longer collapses distinct rows that share a
  `(subject, client_id)` pair.

### Security

- One-time auth factors (email-OTP, TOTP, recovery codes) can no longer be
  accepted twice under concurrency: single-use is enforced by an atomic store
  compare-and-set returning `ErrAlreadyConsumed` on replay (race tests added).
- Closed a cross-factor account-lockout lost-update race via the atomic
  `StampLock` path, so concurrent failed factors cannot overwrite each other's
  `LockedUntil`.
- Refresh-token `id` / `parent_id` are hashed at rest and looked up in constant
  time, hardening against store-disclosure and timing side channels.
- Hardened the account-chooser add-account path with PAR-aware URL stamping and
  a forgery-resistant marker check.
- Bump `github.com/go-jose/go-jose/v4` to v4.1.4, fixing a JWE-decryption
  panic (GO-2026-4945) reachable wherever the OP decrypts JWE input.

## [v0.9.2] — 2026-05-24

### Highlights

- Refresh-token issuance for custom grants and RFC 8693 token-exchange
  is now wired into the OP's own refresh-token lineage. A handler sets
  `CustomGrantResponse.IssueRefreshToken` (or a `TokenExchangePolicy`
  returns `IssueRefreshToken`); the OP — not the handler — mints and
  persists the token through its `RefreshTokenStore`, sharing the access
  token's grant identity so the credential rides the standard rotation,
  single-use replay-cascade (RFC 9700 §2.2.2), and DPoP / mTLS
  `cnf`-binding machinery.
- Device-authorization revocation now cascades inside the library:
  `devicecodekit.Revoke` revokes every access token issued from the
  revoked `device_code` (its ID is the `GrantID` stamped on each token)
  via `AccessTokenRegistry.RevokeByGrant` when the new
  `devicecodekit.Deps.AccessTokens` registry is wired.
- A broad security-hardening sweep across DPoP, JAR / JARM, JOSE, mTLS,
  refresh rotation, client authentication, i18n input, metrics
  cardinality, and the authorize / userinfo / introspection / end-session
  endpoints (see Fixed).
- Default-driver browser login is unblocked: the interaction HTML pages
  no longer emit the two headers (`Referrer-Policy: no-referrer`,
  CSP `form-action 'self'`) that made a real browser's credential POST
  and post-consent redirect fail.

### Added

- `op.CustomGrantResponse.IssueRefreshToken bool` asks the OP to mint
  and persist a refresh token bound to the issued access token's grant
  identity. The OP owns the credential (RFC 6749 §6); issuance is gated
  on the client being registered for the `refresh_token` grant, and a
  request for refresh on an ineligible grant is honoured (200) with the
  refresh token dropped and a `custom_grant.refresh_dropped` audit event.
- `op.devicecodekit.Deps.AccessTokens` (optional
  `store.AccessTokenRegistry`) enables the `Revoke` cascade described in
  Highlights. The `device_code.revoked` audit event carries the
  `revoked_access_tokens` count when the registry is wired; a nil
  registry skips the cascade for JWT-stateless or out-of-band
  deployments.
- `op.WithDeviceCode(...)` records now lock after repeated poll abuse:
  a device-code that is polled past the slow-down ladder is denied,
  closing a polling-DoS vector.
- `op.WithDiscoveryMetadata(...)` validates that embedder-supplied
  endpoint URLs are well-formed absolute https URLs at `op.New` time
  rather than emitting a malformed discovery document at runtime.
- The example tree gains two automated verification harnesses under
  `examples/internal/` (build-tagged, separate sub-modules):
  `browserverify` (headless-Chrome end-to-end login across the
  default-HTML-driver and SPA examples) and `apiverify` (stdlib-only
  HTTP / boot smoke and grant-level checks for the API-only examples).

### Changed

- **Breaking**: `op.CustomGrantResponse.RefreshToken string` (a reserved
  field that was always rejected) is removed in favour of
  `IssueRefreshToken bool`. The string field let a handler supply a
  refresh-token *value*, which contradicts the RFC 6749 §6 model in
  which the authorization server issues the credential; the flag lets
  the handler signal intent while the OP retains ownership of the value
  and its lineage. No existing call site loses behaviour because the
  string field never produced a usable refresh token.
- `op.New` now enforces per-client scope and projects pairwise subjects
  at token mint (not only at the authorize step), so a client cannot
  widen its scope or observe a non-pairwise `sub` through the token
  endpoint.
- First-party auto-consent is additionally gated on the `Sec-Fetch-Site`
  request header and an `offline_access`-aware check, narrowing the
  silent-consent path to genuine first-party top-level navigations.
- The JARM form-post response now scopes its CSP `form-action` to the
  request's redirect-target origin instead of a broad value.
- The JWKS document's default `Cache-Control` max-age is shortened to one
  hour so key rotation propagates faster.
- `op-demo` defaults its listen address to loopback, and advertises the
  CIBA and refresh-token grants in its FAPI-CIBA profile.

### Fixed

- **DPoP**: the `jti` replay window is widened to twice the `iat`
  acceptance window (closing a gap where a proof replayed near the window
  edge could slip through), the `htu` comparison normalises a trailing
  dot, and the `jti` store expiry is anchored to `iat`.
- **JAR**: the request-object `jti` replay-cache expiry is floored and
  its scope is made type-safe. A request object that declares a `typ`
  header must name the `oauth-authz-req+jwt` media type (matched
  case-insensitively per RFC 2045 §5.1); a request object that omits
  `typ` is accepted, since RFC 9101 §10.8 makes the media type
  RECOMMENDED rather than REQUIRED.
- **JOSE**: kid-less JWE trial decryption is bounded by algorithm and key
  count so a crafted token cannot force unbounded trial work.
- **mTLS**: client certificates are verified against an optional
  `RootCAs` set and multi-valued RDNs are preserved in subject matching.
- **Refresh rotation**: the rotation chain is preserved on a grace-window
  fault, and a refresh token presented with a parent from a different
  client is rejected. `authorization_code` replay errors now surface the
  `GrantID`.
- **token-exchange**: a dual `cnf` (DPoP and mTLS) must AND-match, and
  the issued `id_token` audience is pinned.
- **Client authentication**: the Argon2id parameter floor follows the
  OWASP minimum, the `client_assertion` signing algorithm is pinned per
  client, and the `client_assertion` audience is scoped per endpoint —
  each endpoint accepts its own URL plus the issuer, and PAR / the
  backchannel endpoint additionally accept the token-endpoint URL (the
  canonical client_assertion audience per RFC 7523 §3 / OIDC Core §9).
- **userinfo / introspection / token**: `invalid_token` reasons are
  genericised and a pairwise `gid` is required on userinfo; opaque-token
  and JWT access-token subjects are projected through the configured
  `SubjectProjector` on egress; userinfo and end-session accept `HEAD`.
- **end-session**: the logout confirmation POST requires an `Origin` or
  `Referer` header and the logout page CSP is tightened.
- **CIBA**: a `client_notification_token` is rejected in poll-mode
  requests.
- **i18n**: `Accept-Language` entries and locale-tag length are capped,
  and the locale cookie's shape and length are validated before use.
- **Metrics**: events are forwarded before the internal counter update
  and a panicking sink is recovered; event-name labels are allow-listed
  to bound cardinality.
- **Storage adapters**: the in-memory adapter amortises PAR / JTI garbage
  collection and skips already-expired `Save`s; the Redis adapter floors
  the `jti` TTL at 60 s on `Save`.
- The interaction HTML pages relax `Referrer-Policy` to `same-origin` and
  stop pinning CSP `form-action`, fixing browser login (the prior
  `no-referrer` forced the credential POST's `Origin` to `null`, and
  `form-action 'self'` blocked the post-consent cross-origin redirect).

### Removed

- `op.CustomGrantResponse.RefreshToken` (replaced by the
  `IssueRefreshToken` flag; see Changed).

## [v0.9.1] — 2026-05-07

### Highlights

- CIBA poll mode (OpenID Connect Client-Initiated Backchannel
  Authentication Core 1.0): `/oidc/bc-authorize` endpoint, the
  `urn:openid:params:grant-type:ciba` token grant, and a new
  `op.CIBARequestStore` substore. Push and ping delivery modes are
  deferred to v2+.
- RFC 8693 token-exchange grant_type via `op.RegisterTokenExchange`
  with audience normalisation (RFC 8707 §2), act-claim chain assembly,
  and DPoP / mTLS cnf rebinding on the issued token.
- RFC 8628 device-authorization grant via `op.WithDeviceCode(...)`,
  plus the new `op/devicecodekit` sub-package for embedder-side
  user_code verification with a per-record brute-force lockout.
- OIDC Core §8 pairwise subject derivation
  (`op.WithPairwiseSubject(salt)` / `op.WithSubjectGenerator(...)`)
  with hardened `sector_identifier_uri` resolution and
  mid-life-strategy switching rejected at `op.New`.
- RFC 7516 JWE encryption for inbound JAR / PAR request objects and
  outbound `id_token`, JWT-shape `userinfo`, JARM authorization
  responses, and RFC 9701 introspection responses, advertised via the
  five matching `*_encryption_alg_values_supported` discovery fields.
- Stable custom-grant dispatcher: `op.WithCustomGrant(...)` graduates
  out of its experimental marker, with a documented cnf-binding
  contract and a `BoundAccessToken` helper for DPoP / mTLS-bound
  handler responses.
- `profile.FAPICIBA` graduates from placeholder to enforced
  (JAR + DPoP-or-MTLS, 10-minute access-token cap, FAPI 2.0
  client-authentication set, mandatory access-token revocation).
- New first-party auto-consent path
  (`op.WithFirstPartyClients` + the `consent.granted.first_party`
  audit event), a profile-level `RequiredAnyOf` auto-default that
  lets `WithProfile(FAPI2Baseline)` activate DPoP with no further
  wiring, automatic CORS allowlisting of static-client redirect URI
  origins, locale-resolver fallback for
  `ui_locales_supported`, and a
  `WithAllowInsecureBackchannelLogoutForDev` dev opt-in for
  loopback http back-channel logout.
- Breaking option renames (`op.WithInteraction` →
  `op.WithInteractionDriver`) and removal of the
  single-key wrappers (`op.WithCookieKey`, `op.WithMFAEncryptionKey`)
  and the no-op `op.WithPasskeyAttestation` stub.

### Added

- `op.WithCustomGrant(...)` graduates from the
  experimental marker introduced in v0.9.0 to a stable surface:
  `CustomGrantHandler` interface (`Name` / `ParamPolicy` / `Handle`)
  + `BoundAccessToken` helper that mints a cnf-bound `at+jwt` access
  token signed with the OP's keyset. The handler-owned cnf binding
  contract is documented on the public type — the dispatcher writes
  `resp.AccessToken` verbatim and the handler is responsible for
  embedding `cnf` when the request carries DPoP / mTLS proof.
  Openid-scoped custom grants emit an id_token signed from
  `ExtraClaims` after reserved-claim filtering.
- `op.WithDeviceCode(...)` (RFC 8628) wires the OP for
  device-authorization grant: `/device_authorization` endpoint,
  token-endpoint dispatcher honoring `authorization_pending` /
  `slow_down` / `access_denied` / `expired_token`, and discovery
  advertise of `device_authorization_endpoint` +
  `urn:ietf:params:oauth:grant-type:device_code` in
  `grant_types_supported`. The `DeviceCodeStore` substore ships in
  the in-memory adapter; `op/storeadapter/{sql,redis}` follow in
  v0.9.2.
- `op/devicecodekit` (new public sub-package) ships two embedder
  helpers around the RFC 8628 verification page that the OP itself
  never invokes (the verification UI lives in the embedder per
  `op/interaction`):
  - `devicecodekit.VerifyUserCode(ctx, deps, deviceCodeID,
    submittedUserCode)` runs the per-record brute-force gate: it
    canonicalises the submitted code, constant-time-compares it
    against the stored `UserCode`, increments the strike counter on
    mismatch, and transitions the record to Denied with reason
    `"user_code_lockout"` after `devicecodekit.MaxUserCodeStrikes`
    submissions (5). `op.AuditDeviceCodeUserCodeBruteForce` fires on
    every strike; `op.AuditDeviceCodeVerificationDenied` fires on the
    lockout transition. Submissions to a non-Pending record return
    `ErrAlreadyDecided` without further side effects.
  - `devicecodekit.Revoke(ctx, deps, deviceCodeID, reason)` wraps
    `store.DeviceCodeStore.Deny` with the new
    `op.AuditDeviceCodeRevoked` audit event. The wire-shape change is
    a no-op (the existing `Deny` already transitions Pending →
    Denied, and the next `/token` poll already returns
    `access_denied`); the audit signal is the new piece. Embedders
    who hold the user-trust posture "when a device authorization is
    revoked, every access token issued from that device_code is
    revoked alongside the row" subscribe to
    `AuditDeviceCodeRevoked`, read the `device_code_id` extra, and
    call `store.AccessTokenRegistry.RevokeByGrant(deviceCodeID)`
    (the device_code's ID is stamped verbatim onto the GrantID
    column of every issued access token at `Consume` time, so the
    existing per-grant cascade is sufficient). v0.9.1 ships the
    audit signal only; the library-side cascade walk (an
    `IssuedAccessTokens(deviceCodeID) []string` substore extension
    + an OP-side `RevokeByGrant` driver) is a v0.9.2 design task
    tracked alongside the SQL / Redis substore wiring deferred from
    v0.9.0.
- `op.WithPairwiseSubject(salt)` and `op.WithSubjectGenerator(...)`
  add OIDC Core §8 pairwise subject derivation
  and an extensible generator seam. `internal/sector` resolves
  `sector_identifier_uri` with HTTPS-only enforcement, RFC 1918 /
  loopback / link-local rejection, redirect-target re-validation,
  body-size + timeout caps, and a 24 h success cache. Mid-life
  switching of the subject strategy is rejected at `op.New` to
  prevent silently re-keying issued grants. Discovery now publishes
  `["public", "pairwise"]` in `subject_types_supported` whenever
  `WithPairwiseSubject` is active, and the subject projector
  dispatches per-client on `Client.SubjectType` so public-typed
  clients keep their UUIDv7 sub when the OP is mixed-mode.
- `mtls_endpoint_aliases` is now published under the MTLS feature so
  embedders running mTLS behind a reverse proxy can advertise the
  alias set defined in RFC 8705 §5.
- `acr_values_supported` is now publishable via
  `op.WithACRValuesSupported(values ...string)` so deployments that
  honor explicit ACR values (FAPI, eIDAS, NIST 800-63) advertise
  them in discovery without overriding the full document.
- `op.WithDiscoveryMetadata(map[string]any)` lets embedders extend
  the discovery document with non-OIDC keys (federation, custom
  registration metadata) at op.New time.
- DCR mount accepts `post_logout_redirect_uris` in inbound RFC 7591
  client metadata; the values flow into the seeded
  `Client.PostLogoutRedirectURIs` and are echoed back by the
  registration response and management endpoint.
- `audit.client_authn.failure` event fires from `/token` and `/par`
  whenever client authentication rejects (wrong secret, expired
  assertion, alg mismatch, missing `private_key_jwt`). Mirrors the
  existing introspection / revocation auth-failure events.
- `audit.introspection.error` event fires when an inbound token
  introspection request fails client authentication, completing the
  cross-endpoint authn-failure audit surface.
- `op.PtrBool(v bool) *bool` is a small generic helper for the
  pointer-to-bool opt-in pattern the public API uses for
  unambiguously-tri-state fields (e.g. `TokenExchangeDecision.IssueRefreshToken`
  defaults to nil = no refresh token, must be `op.PtrBool(true)` to
  opt in).
- `op.AuditTokenExchangeSubjectTokenRegistryError` event fires when
  the in-tree RFC 8693 handler observed a non-NotFound fault from
  `store.AccessTokenRegistry` while looking up subject_token /
  actor_token. The wire response stays `invalid_grant`; this event
  splits transient registry outages from real revocations so SOC
  tooling can react separately.
- CIBA poll mode. The OP now exposes the
  Client-Initiated Backchannel Authentication endpoint
  (`/oidc/bc-authorize`) and accepts
  `urn:openid:params:grant-type:ciba` at the token endpoint.
  Push and ping delivery modes are deferred to v2+; only poll
  mode ships in v0.9.1. Public surface:
  - `op.WithCIBA(...)` registers the CIBA substore and the
    `HintResolver` seam (login_hint / login_hint_token / id_token_hint
    → internal subject). The option is required to enable CIBA; the
    endpoint and grant_type stay off by default. Authentication-device
    response (approve / deny) is delivered out-of-band by the
    embedder calling `store.CIBARequestStore.Approve` /
    `Deny` directly from the authentication device's callback handler;
    the OP never pushes to the authentication device itself
    (`examples/32-ciba-pos/` shows the substore-direct shape).
  - `op.CIBARequestStore` is a new substore in the public store
    interface; the in-memory adapter ships, SQL / Redis adapters
    follow in v0.9.2.
  - Discovery now publishes
    `backchannel_authentication_endpoint`,
    `backchannel_token_delivery_modes_supported=["poll"]`,
    `backchannel_user_code_parameter_supported=false`, and
    `backchannel_authentication_request_signing_alg_values_supported`.
  - `profile.FAPICIBA` graduates from placeholder to enforced:
    `RequiredFeatures=[JAR]`, `RequiredAnyOf=[[DPoP, MTLS]]`,
    `MaxAccessTokenTTL=10min`, the FAPI 2.0 client-authentication
    set (`private_key_jwt` / `tls_client_auth` /
    `self_signed_tls_client_auth`), and
    `RequiresAccessTokenRevocation=true`. JAR enforcement on the
    /bc-authorize side requires `iss` / `aud` / `exp` / `nbf` and
    caps the request-object lifetime at 60 seconds.
  - `examples/32-ciba-pos/` ships a paired OP+RP demo (POS terminal
    initiates `/bc-authorize`, the staff phone approves,
    end-to-end in roughly one second).
- New paired OP+RP example demos covering the new grants and
  subject mode:
  - `examples/30-custom-grant/` — embedder defines
    `urn:example:libraz:service-token-exchange`, the OP routes it via
    `op.WithCustomGrant`, and the handler returns a `BoundAccessToken`
    so the dispatcher mints a JWT access token bound to the
    request's DPoP / mTLS confirmation.
  - `examples/31-device-code-cli/` — terminal CLI drives the
    RFC 8628 device-authorization grant against the OP, prints the
    boxed user_code panel + `verification_uri_complete` shortcut,
    and polls `/token` honoring `slow_down` and
    `authorization_pending`.
  - `examples/33-token-exchange-delegation/` — frontend →
    service-a → service-b cross-client impersonation triggers the
    OP-side `act` claim chain; service-b's RS-side
    verifier walks `act.sub` and accepts only delegated tokens.
  - `examples/34-pairwise-saas/` — `WithPairwiseSubject`
    salt with two tenants in distinct sectors observes `A != B`
    (different sector → different sub) and `A1 == A2` (same
    sector + same user → identical sub), satisfying both the
    privacy and determinism properties of OIDC Core §8.1.
- JWE encryption. The OP now decrypts JWE-shaped
  request objects (JAR / PAR) and wraps outbound `id_token`,
  `userinfo` (JWT-shape), JARM authorization responses, and
  RFC 9701 JWT introspection responses in a JWE addressed to the
  client's `use=enc` JWK whenever client metadata registers
  `*_encrypted_response_alg` / `_enc`. Public surface:
  - `op.WithEncryptionKeyset(keys ...op.EncryptionKey)` registers the
    OP's `use=enc` keyset; keys are published on the JWKS document
    alongside the existing `use=sig` material (RFC 7517 §4.2).
  - `op.WithSupportedEncryptionAlgs(algs []string, encs []string)`
    narrows the OP-advertised algorithm set below the v0.9.1 default
    allowlist (`RSA-OAEP-256` / `ECDH-ES{,+A128KW,+A256KW}` ×
    `A{128,256}GCM`). `RSA-OAEP-384` / `RSA-OAEP-512` are deferred
    (go-jose v4.1.x exposes no constants for them). `RSA1_5` is
    intentionally not shipped
    (CVE-2017-11424 padding oracle); `dir` and symmetric-only `A*KW`
    are reserved for v2+.
  - Discovery now publishes `id_token_encryption_alg_values_supported`
    / `_enc_values_supported`, the userinfo / request_object /
    authorization (JARM) / introspection counterparts, and gates each
    on the corresponding feature flag (JAR / JARM / Introspect).
  - `userinfo_signing_alg_values_supported` is now published
    unconditionally (`ES256`); the JWT-shape userinfo path is
    always available via `Accept: application/jwt`.
  - `examples/35-encrypted-id-token` ships a paired OP+RP demo of
    RSA-OAEP-256 / A256GCM id_token encryption (client metadata +
    JWKS distribution + RP-side decrypt).
- RFC 8693 token-exchange grant_type via `op.RegisterTokenExchange`.
  The provider verifies subject_token / actor_token, normalises the
  requested audience (RFC 8707 §2), enforces scope and audience
  subset rules, caps the issued TTL by the minimum of (handler
  request, subject_token remaining, global ceiling), builds the
  act-claim chain on the OP side (mandatory whenever the actor
  differs from the subject), and rebinds the issued token's cnf to
  the request's verified DPoP / mTLS credential. The
  `TokenExchangePolicy` seam is required at op.New; deployments
  without it cannot exchange.
- `op.WithInteractionDriver` replaces `op.WithInteraction` (driver
  registration). The new name disambiguates the single-driver option
  from `op.WithInteractions` (Step list).
- `op.Error` now exposes `newConfigurationError` factory pattern; the
  doc on `op.Error` directs new option-side error sites at the
  factory for consistency.
- `op/example_test.go` ships three `ExampleNew_*` runnable examples
  (minimal / FAPI 2.0 / JSON interaction driver) so godoc on
  pkg.go.dev renders working snippets.
- `internal/log.DiscardHandler` is the single shared `slog.Handler`
  used as the no-op default; `op.discardHandler`,
  `internal/redact.discardHandler`, and
  `internal/authn/orchestrator.discardHandler` now delegate.
- `internal/clone.Int64Ptr` consolidates the `cloneInt64Ptr` helper
  previously duplicated between `op/op.go` and
  `internal/registrationendpoint/metadata.go`.
- `internal/endpointsupport` extracts the client-authentication +
  bearer-extraction + audit-emission + error-response helpers shared
  by /introspect, /revoke, /register, /userinfo (~180 lines of
  duplication eliminated).
- `op/storeadapter/patterns` exposes `IsExpiredStrict`,
  `IsExpiredInclusive`, `MapSQLNotFound`, `MapRedisNotFound`,
  `DedupBatch`, `Paginate` so adapters share TTL / NotFound /
  pagination semantics.
- `op/store/contract` adds `AssertConcurrentRotate`,
  `AssertExpiredSessionReturnsNotFound`,
  `AssertSessionNotFoundOnMissing`, `AssertSessionBatchListMatches`
  so every adapter exercises the same `SessionStore` contract.
- `internal/authn/risk` and `internal/authn/audit` sub-packages carry
  the orchestrator's risk-evaluation and observation surfaces; the
  orchestrator delegates to them through narrow adapters.
- `internal/testutil/httptest` exposes `PostForm`,
  `PostFormWithAccept`, `GetWithBearer`, `DecodeJSON` so endpoint
  fixture setup stays consistent across test packages.
- `examples/internal/opkit` ships `DefaultLoginFlow`, `WithTOTP`,
  `WithMFARules` so example boilerplate around `op.New` shrinks.
  Examples 01 / 20 / 21 use the helpers.
- `op.WithPreferredLocaleStore` registers an embedder hook the locale
  resolver consults at the head of the priority chain (before
  ui_locales / cookie / Accept-Language / default).
- `op.Provider.LocaleResolver()` exposes the configured resolver so
  embedders can render emails, server-rendered admin pages, or other
  out-of-band surfaces in the same locale the OP picks for /authorize
  prompts.
- `interaction.Prompt` now carries `Locale` (OP-resolved tag),
  `UILocalesHint` (RP's raw `ui_locales` list), and
  `LocalesAvailable` (registered locales). The orchestrator stamps
  these fields before `Driver.Render`; SPAs read them on
  /oidc/interaction/{uid} to set `<html lang>` and build language
  pickers without re-running the chain or re-fetching discovery.
- `op.WithAllowInsecureBackchannelLogoutForDev(true)` is a new
  dev / CI-only opt-in that admits plain-http URLs whose host is a
  loopback identity (`127.0.0.1`, `[::1]`, `localhost`) for the
  `backchannel_logout_uri` client-metadata field. The default posture
  continues to enforce the OIDC Back-Channel Logout 1.0 §2.2
  https-only rule for every other host. `op.New` emits a loud
  audit-stream warning when the flag is set so the opt-in cannot
  silently survive a promotion to production. Both the static-client
  validator and the DCR registration path honour the carve-out.
- First-party clients registered via `op.WithFirstPartyClients(...)`
  now skip the consent prompt automatically when an active session
  exists and the request did not carry `prompt=consent`. The OP mints
  the authorization code silently, upserts the consent grant on the
  user's behalf, and emits the new
  `op.AuditConsentGrantedFirstParty` audit event
  (`"consent.granted.first_party"`) so SOC tooling can correlate
  every auto-grant with the matching code mint. Dynamic-client
  registrations are excluded; the gate also respects
  `prompt=consent` as a per-request override that forces the
  prompt regardless of the first-party list.
- Discovery's `ui_locales_supported` now falls back to every locale
  the runtime resolver knows (seed bundles + `WithLocale(...)`) when
  `DiscoveryMetadata.UILocalesSupported` is empty. Embedders who ship
  internal-only locales still hide them via `WithDiscoveryMetadata`.

### Changed

- **Breaking**: `store.DeviceCodeStore.RecordPoll` now takes
  `nextInterval time.Duration` and persists it atomically alongside
  `LastPolledAt`. The token endpoint passes the doubled value on a
  slow_down decision so the substore row reflects the elevated bar
  the next poll's gate compares against (RFC 8628 §3.5: "If the
  interval is more than 5 seconds, the client MUST honor the new
  value"). Out-of-tree adapters MUST update to honor the slow_down
  ladder; otherwise a malicious device can keep polling at the
  original cadence indefinitely. The reference inmem adapter is
  updated; SQL / Redis adapters land in v0.9.2 and pick up the
  new contract there.
- DCR (RFC 7591) JWE alg/enc validation across all five
  encrypted-response client metadata families (id_token / userinfo /
  request_object / authorization / introspection) now routes through
  `internal/jose.ParseJWEAlg` / `ParseJWEEnc` instead of a hard-coded
  local list. Future allowlist edits to the JOSE wrapper propagate
  automatically; out-of-tree DCR drivers that bypass the validator
  now share the same source of truth.
- DCR registration also rejects half-pair alg/enc submissions
  (e.g. `id_token_encrypted_response_alg=RSA-OAEP-256` without
  `_enc`) with `invalid_client_metadata` instead of admitting at
  registration and failing the first encrypted response at runtime.
  Both-empty still admits (the client opts out of encryption for
  that response type).
- CIBA `/bc-authorize` hardening:
  - Under `profile.FAPICIBA` a `requested_expiry > 600s` is now a
    hard `invalid_request` (FAPI-CIBA-ID1 §5 / FAPI 2.0 §3.1.9
    ten-minute cap). Vanilla CIBA keeps the existing silent-clamp
    posture.
  - The endpoint now validates each requested `acr_values` entry
    against the OP's published `acr_values_supported` list whenever
    the list is non-empty (`op.WithACRValuesSupported(...)`). An
    empty advertised list keeps the legacy permissive posture.
  - The endpoint now rejects a non-empty `user_code` parameter when
    discovery advertises `backchannel_user_code_parameter_supported=false`
    (the v0.9.1 default). Closes the silent admit-then-stamp gap.
- Custom-grant dispatcher (`op.WithCustomGrant(...)`) now rejects a
  non-empty `CustomGrantResponse.RefreshToken` with `server_error`.
  Lineage-tracked persistence + rotation for handler-issued refresh
  tokens needs design work that doesn't fit v0.9.1; until then the
  field SHOULD be left empty. The in-tree token-exchange handler is
  exempt — its grant_type URN is checked before the gate fires.
- Pairwise mid-life subject-strategy gate now also probes a new
  `__op_init` sentinel in the metadata substore so a re-used store
  whose subject-mode marker was wiped (manual cleanup, truncate)
  still rejects a non-public switch on the next `op.New` call. The
  sentinel is written on every successful construction so
  truly-fresh installs are unaffected.
- **Breaking**: `op.WithInteraction` was renamed to
  `op.WithInteractionDriver` so the single-driver option no longer
  collides with `op.WithInteractions` (Step list).
- **Breaking**: `op.WithCookieKey` (single-key wrapper) was removed;
  pass keys to `op.WithCookieKeys(keys ...[]byte)` directly.
- **Breaking**: `op.WithMFAEncryptionKey` (single-key wrapper) was
  removed; pass keys to `op.WithMFAEncryptionKeys(keys ...[]byte)`
  directly. The TOTP step error message references the new name.
- `op.WithMTLSProxy` graduates from "Experimental — partial wiring"
  to wired-end-to-end. `op.New` now threads the recorded
  `mtls.ProxyConfig` into the verifier so the reverse-proxy header
  path works for every request.
- JAR `AllowMissingJTI` stays at `true` for every profile, FAPI
  profiles included. RFC 9101 §6.1 marks
  `jti` OPTIONAL on the wire and FAPI 2.0 Security Profile / FAPI 2.0
  Message Signing do not promote it to MUST; the §10.8 replay-defence
  floor is preserved through the JTIs store, which the verifier still
  consumes for every `jti` it does see. An embedder that needs the
  strict reading can still construct the verifier directly with
  `AllowMissingJTI=false`.
- `internal/cookie/build.go` validate now rejects
  `SameSite=None` + `Secure=false` combinations at construction
  time. The default profiles already set Secure=true; the guard
  protects custom profiles.
- `internal/proxy/proxy.go` `walkForwardedFor` normalises bracketed
  / port-suffixed IPv6 tokens via `SplitHostPort`, matching the
  RemoteAddr path so the trust gate behaves identically across
  X-Forwarded-For shapes.
- `op/store.SessionStore` godoc + `internal/sessions.Manager.Rotate`
  comment now spell out the non-atomic Save→Delete contract;
  every adapter exercises the same `AssertConcurrentRotate`
  contract assertion.
- `internal/authn/orchestrator.go` shrank from 1,210 to ~492 lines;
  authentication-flow, risk-evaluation, and audit-emission
  responsibilities moved into
  `internal/authn/{phases.go, risk_*, audit_*}` and the new
  `internal/authn/{risk,audit}` sub-packages.
- `op/options.go` (3,268 → 2,374 lines) and `op/op.go` (2,073 → 992
  lines) split into themed companion files
  (`options_validate.go`, `options_defaults.go`,
  `op_builders.go`, `op_router.go`).
- `internal/tokenendpoint/authcode.go` shrank to 769 lines after
  factoring out `authcode_enforce.go` and `binding.go`.
- `internal/userinfo/handler.go` shrank to 713 lines after factoring
  out the opaque-format service path into `serve_opaque.go`.
- `internal/registrationendpoint/metadata.go` (759 → 185 lines) split
  into `metadata_validate.go` and `metadata_schemes.go`.
- `internal/authorize/request.go` (703 → 157 lines) split into
  `parsing.go`, `validation.go`, `normalization.go`.
- `op/storeadapter/inmem/inmem.go` (1,310 → 1,097 lines): client and
  authorization-code substores plus the hash / constant-time-match
  helpers moved into dedicated files.
- `op/options_test.go` (2,193 → 456 lines) split into theme files
  (keyset / features / authn / clients / discovery).
- The authorize handler now consults the configured locale resolver on
  every interaction tick. The chain reads `__Host-oidc_locale` cookie
  / Accept-Language / authorize ui_locales for layers 2–4; the cookie
  write endpoint (`POST /oidc/session/locale`) remains unimplemented
  and is scheduled for a follow-up plan.
- Example 04-i18n-locale now runs an in-process self-verify probe
  before the listener starts so `go run -tags example` prints a
  PASS / FAIL summary for each row of the locale-resolver chain.
- Example 10-react-login's SPA stamps the OP-resolved locale onto
  `document.documentElement.lang` on every prompt render.
- Example 15-custom-interaction now ships a thin locale-aware Driver
  wrapper that copies `Prompt.Locale` into the `Content-Language`
  response header, demonstrating the embedder pattern.
- Examples 04 / 05 / 06 now carry the standard `PRODUCTION CAVEATS`
  block (signing-key persistence, store durability, secret-source
  guidance) so the example tree's safety posture is uniform.
- `op.WithDPoPNonceSource` and `internal/authn/totp.Verifier.Verify`
  godoc spell out the multi-replica deployment expectation
  (distributed nonce / TOTP store required when running > 1 OP
  process).
- `profile.RequiredAnyOf` now documents and pins an order contract:
  the first element of each disjunctive set is the canonical default
  the option layer auto-enables when no member of the set is already
  configured. For the FAPI 2.0 family this means
  `WithProfile(FAPI2Baseline)` alone now activates DPoP without
  further wiring; an embedder who picks mTLS via
  `WithFeature(feature.MTLS)` keeps DPoP suppressed regardless of
  whether mTLS is layered before or after `WithProfile`. The
  defaulting pass runs after every option has been applied so the
  ordering between `WithProfile` and `WithFeature` is observably
  irrelevant.
- The CORS origin allowlist now admits the canonical origin of every
  static-client `redirect_uri` automatically, so a SPA that POSTs to
  `/token` from its callback page no longer needs to repeat the
  origin in `WithCORSOrigins`. Non-web schemes (custom-scheme
  native-app callbacks) are skipped silently. Dynamic-client
  registrations continue to flow through `WithCORSOrigins` only.

### Fixed

- Refresh-token rotation now preserves the original authorization-time
  `nonce` across every chained id_token issuance. OIDC Core §12 makes
  the nonce echo mandatory on refresh-issued id_tokens; the prior path
  dropped the value during the rotation copy.
- `client_secret_basic` credentials sent on `/token` and `/par` are now
  form-url-decoded per RFC 6749 §2.3.1 / Appendix B before constant-time
  comparison. Clients whose `client_id` or `client_secret` contained
  reserved characters (`:`, `+`, percent-escapes) previously rejected
  with `invalid_client` despite presenting the correct credential.
- `op/testkit.ensureTrust` now triggers `http.DefaultTransport`'s
  internal `nextProtoOnce` before mutating `TLSClientConfig`. The
  prior path raced with `httptest.Server.Close` (which calls
  `http.DefaultTransport.CloseIdleConnections`, internally invoking
  `http2configureTransports` to write `TLSClientConfig.NextProtos`)
  whenever both ran in parallel test goroutines.
- `op/storeadapter/sql/grant_revocation_test` now opens the SQLite
  test DB through a `file:` URL under `t.TempDir` instead of
  `:memory:`. Per-connection in-memory DBs were creating disjoint
  state across the parallel subtests' connection pool, so revocation
  rows written by one connection were not visible from another.

### Removed

- `op.WithInteraction` (renamed to `op.WithInteractionDriver`).
- `op.WithCookieKey` (single-key wrapper; use `op.WithCookieKeys`).
- `op.WithMFAEncryptionKey` (single-key wrapper; use
  `op.WithMFAEncryptionKeys`).
- `op.WithPasskeyAttestation` (was a no-op stub awaiting wiring;
  removed so the v1.0 surface does not freeze a non-functional
  option).

## [v0.9.0] — initial public release

[Unreleased]: https://github.com/libraz/go-oidc-provider/compare/v1.6.0...HEAD
[v1.6.0]: https://github.com/libraz/go-oidc-provider/compare/v1.5.0...v1.6.0
[v1.5.0]: https://github.com/libraz/go-oidc-provider/compare/v1.4.0...v1.5.0
[v1.4.0]: https://github.com/libraz/go-oidc-provider/compare/v1.3.0...v1.4.0
[v1.3.0]: https://github.com/libraz/go-oidc-provider/compare/v1.2.0...v1.3.0
[v1.2.0]: https://github.com/libraz/go-oidc-provider/compare/v1.1.0...v1.2.0
[v1.1.0]: https://github.com/libraz/go-oidc-provider/compare/v1.0.0...v1.1.0
[v1.0.0]: https://github.com/libraz/go-oidc-provider/compare/v0.9.5...v1.0.0
[v0.9.5]: https://github.com/libraz/go-oidc-provider/compare/v0.9.4...v0.9.5
[v0.9.4]: https://github.com/libraz/go-oidc-provider/compare/v0.9.3...v0.9.4
[v0.9.3]: https://github.com/libraz/go-oidc-provider/compare/v0.9.2...v0.9.3
[v0.9.2]: https://github.com/libraz/go-oidc-provider/compare/v0.9.1...v0.9.2
[v0.9.1]: https://github.com/libraz/go-oidc-provider/compare/v0.9.0...v0.9.1
[v0.9.0]: https://github.com/libraz/go-oidc-provider/releases/tag/v0.9.0
