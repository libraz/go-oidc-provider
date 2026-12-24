// Package oidcdynamo is the DynamoDB storage adapter for
// go-oidc-provider. It implements every substore in
// [github.com/libraz/go-oidc-provider/op/store], including
// [store.Transactional], so a deployment can run the OP — browser
// authorization-code flow included — on DynamoDB alone. The substore
// behaviour is pinned by the same op/store/contract harness the SQL and
// in-memory adapters run against.
//
// # Construction
//
// The embedder owns the AWS client, its credentials, and its region;
// the adapter only issues requests through it:
//
//	cfg, err := config.LoadDefaultConfig(ctx)
//	store, err := oidcdynamo.New(dynamodb.NewFromConfig(cfg))
//
// [Store.CreateTables] provisions the tables for development and tests.
// Production deployments are expected to drive table creation through
// their own infrastructure tooling; [Store.TableDefinitions] returns the
// same definitions so they can be translated into CloudFormation, CDK,
// or Terraform without guessing at key schemas.
//
// Against dynamodb-local, CreateTables can wait on an index it adds to an
// existing table until its context ends: the emulator (seen in 3.3.2) has ten
// job threads, each table with TTL keeps one, and with seven such tables none
// is left to build the index. Create the tables afresh there, or without TTL.
//
// op.New checks the tables its configuration uses through each
// substore's ValidateSchema and fails naming any table or index that is
// missing, not yet active, or keyed differently from
// [Store.TableDefinitions]; [Store.ValidateSchema] checks every table.
// Both call DescribeTable, which the OP's IAM policy must allow.
//
// # Item layout
//
// Each substore owns one table. An item carries its key attributes, the
// attributes any index or condition expression needs, a TTL attribute,
// and the record itself as a JSON document under a single attribute.
// Projecting only the queried attributes keeps the mapping readable and
// keeps a record-shape change from requiring a table migration. Most
// transitions use projected attributes; the MFA tables additionally bind
// the opaque document in their CAS predicates so legacy rows and
// delete/recreate ABA lifecycles cannot pass an old snapshot.
//
// The document is written without HTML escaping, so "<", ">" and "&" take
// one byte each. The TOTP, email OTP and passkey records are the exception
// and keep the escaped form: their CAS predicates compare the stored bytes
// with a fresh encoding, and a node running v1.5 encodes with the escapes.
// Either form decodes to the same record, so v1.5 and v1.6 nodes can share
// the tables.
//
// DynamoDB limits an item to 400 KB, and an item counts again in every
// index that projects it. A shared signals event waiting on a poll stream
// is projected whole, so its claims can hold about 150 KB of JSON.
//
// # Expiry
//
// The TTL attribute lets DynamoDB reclaim storage, but expiry is always
// enforced on read against the injected clock. DynamoDB deletes expired
// items asynchronously — AWS documents "typically within 48 hours" —
// so an expired authorization code is routinely still present in the
// table, and treating TTL as the enforcement point would leave it
// redeemable.
//
// Refresh-token items carry a TTL at their own expiry, which means the
// oldest record of an actively rotating chain is reclaimed while its
// descendants are still redeemable. That is safe because the OP's
// replay-revocation walk stops at the deepest record it can resolve and
// cascades from there: records go oldest-first, so every token a replay
// could still spend hangs below the boundary. The adapter deliberately
// does not extend the TTL to cover the chain — a chain a client keeps
// refreshing has no bound, so the only retention that would always
// suffice is no retention limit at all.
//
// Pushed authorization requests carry a TTL a day past the
// request_uri's own expiry, because Consume still redeems one whose
// lifetime elapsed during a login Find already admitted.
//
// # Consistency
//
// Every read that feeds a security decision is a strongly consistent
// GetItem. Index queries cannot be strongly consistent — AWS does not
// offer ConsistentRead on a Global Secondary Index — so the refresh-token
// revocation cascades do not rely on them alone. Each refresh token is
// written in one TransactWriteItems with the link a cascade follows to
// it: a rotation joins its parent's children set, and a token that
// starts a chain joins its grant's root list, an item stored in the
// refresh table under "grant-roots#<grant id>". RevokeChain and
// RevokeByGrant walk those links with strongly consistent reads, and
// RevokeByClient scans the table with ConsistentRead and follows the
// children sets from what it found. Each cascade also takes the union with
// its index query, which is how records written before the links existed are
// reached; those keep the index's gap — one committed a moment before the
// cascade's query ran can be missed permanently — until they expire. See
// "Transactions" for how the links interact with a caller-owned transaction.
//
// The other cascades — access-token and opaque-token RevokeByGrant,
// RevokeByChain and RevokeByClient, and every grant enumeration, from the
// (subject, client) lookup behind the consent decision to the paged
// audiences of back-channel logout — follow the same rule through the
// cascade_links table. Every token and grant is written with one link per
// parent attribute (grant, client, subject), and a grant also with one
// link per subject and per client ordered by the other, in the same transaction when the caller owns
// one and otherwise ahead of the item; the cascade lists the links with
// a strongly consistent Query and takes the union with the index query,
// which reaches rows written before the links existed. Links carry the
// item's TTL, and a grant's links are removed with the grant.
//
// The same table holds one item for a (subject, client) pair whose first grant
// was written in the last day. A transaction that found no grant writes it on
// the condition that it did not change, so of two first authorizations at once
// one fails with [github.com/libraz/go-oidc-provider/op/store.ErrConflict] and
// finds the grant of the other when it runs again.
//
// # Atomicity
//
// No unguarded write in the adapter is a "read, decide, put back": every
// decision a record encodes is guarded by a conditional write. A bounded
// read followed by a conditional replacement is used where the predicate
// needs the complete MFA document, and a stale reader still loses.
//
// A conditional write whose refusal means "already consumed", "taken" or
// "changed" goes out as a one-action TransactWriteItems. The SDK sends a
// write again when its response is lost, and the transaction's idempotency
// token keeps that second attempt from being refused by the first. Such a
// write costs twice the write units of a plain conditional write.
//
// The brute-force counters — device-code user_code strikes and the
// poll-violation counters of the device and CIBA flows — are projected
// beside the document and incremented with a single conditional ADD, so
// a burst of parallel guesses is recorded as a burst rather than as one
// attempt. State transitions on those records update the attributes
// they change instead of replacing the item, so a transition in flight
// cannot roll a counter back.
//
// A refresh rotation that carries a retry response (RFC 9700's delivery
// grace window) writes the successor and the cached response as one
// TransactWriteItems. A successor that survived a failed cache write
// would send the client's legitimate retry down the replay path.
//
// A grant tombstone widens under two guarded updates, one per horizon,
// so parallel revocation cascades against one grant converge on the
// latest revocation instant and the longest retention rather than on
// whichever cascade happened to write last. A narrowed window would
// restore access tokens the other cascade had just killed. An
// access-token-only tombstone widens its own cutoff attribute, so it
// never moves the whole-grant cutoff that refuses issuance.
//
// A grant record carries a version. Grants are amended rather than
// replaced — a repeat authorization adds to what the grant already
// held — so a write staged inside a transaction asserts that the
// version it amended is still stored, and a transaction that lost the
// race fails with [github.com/libraz/go-oidc-provider/op/store.ErrConflict]
// instead of dropping the other authorization's additions. Every direct
// write advances the version through the service's own increment.
//
// # Transactions
//
// DynamoDB has no interactive transaction, so a substore handle obtained
// from [Store.BeginTx] buffers its writes and Commit replays them as one
// TransactWriteItems; reads through the handle consult the buffer first,
// which is what makes a handler observe its own staged work, and the
// grant enumerations add the grants the buffer holds. Nothing a
// transaction stages reaches the table before Commit, so a Rollback —
// or a request that simply fails — leaves no trace.
//
// The buffer inherits the call's ceiling of 100 actions. Ordinary
// transactions stay far below it, but a revocation cascade stages one
// action per record it retires, so a rotation chain or a grant with more
// stored tokens than the ceiling reports [ErrTransactionTooLarge] from
// the call that overflowed the buffer, having written nothing. The same
// cascade outside a transaction has no ceiling: it issues one guarded
// update per record and converges, at the cost of no longer being
// undoable.
//
// A cascade reads its links through the transaction, so a descendant
// the same transaction has staged is part of it, and every node it stages
// asserts on commit that its children set is still the one the walk
// read: a rotation committed meanwhile fails the commit with
// [github.com/libraz/go-oidc-provider/op/store.ErrConflict] rather than
// escaping the cascade. The index half of the union sees only committed
// data. A chain root saved inside a transaction rewrites the grant's root
// list whole under a version guard, so two such transactions against one
// grant conflict; the OP starts chains outside transactions.
//
// The root list drops a root once it expires, and DynamoDB reclaims an
// expired record's item later still. RevokeByGrant then enters such a
// chain through the records the by_grant index yields and follows the
// links down from them, so the chain's recent rotations are missed only
// if every record of it still stored committed within the index's
// replication lag.
//
// # Uniqueness
//
// DynamoDB enforces uniqueness on the primary key and nowhere else: a
// secondary index cannot be a constraint, and checking one before
// writing leaves a window in which two writers both find a value free.
// Where the library needs a second unique identifier, the value is
// therefore claimed as a reservation item under its own key, written in
// the same transaction as the record it points at.
//
// Device-code records claim their user_code under "uc#<user_code>", and
// the user-facing device flow resolves through the reservation, so an
// approval always lands on exactly one record. A reservation expires
// with the record it belongs to, which is what releases a user code for
// re-issue.
//
// [Store.PutUserWithPassword] claims a username under
// "username#<username>", pointing at the subject that holds it, and
// reports [github.com/libraz/go-oidc-provider/op/store.ErrAlreadyExists]
// when another subject already has it. A directory populated by the
// embedder's own tooling carries no reservations: FindByUsername falls
// back to the username index for those entries, and their uniqueness is
// the writer's to enforce. Subjects must not begin with the reservation
// prefix; the seed helpers reject one that does.
//
// Stable since v1.5.
package oidcdynamo
