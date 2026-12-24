package oidcsql

import (
	"context"
	databasesql "database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// BeginTx implements [store.Transactional]. The returned [store.Tx]
// holds a single underlying [databasesql.Tx]; every substore handle
// the Tx returns is bound to that transaction so the call site does
// not need to wire it manually.
func (s *Store) BeginTx(ctx context.Context) (store.Tx, error) {
	dbtx, release, err := s.openTx(ctx)
	if err != nil {
		return nil, fmt.Errorf("oidcsql: begin transaction: %w", asLockConflict(err))
	}
	tx := &sqlTx{
		store:              s,
		txLifecycle:        txLifecycle{tx: dbtx, ctxErr: ctx.Err, release: release},
		authCodes:          newAuthCodeStore(s, dbtx),
		refreshes:          newRefreshStore(s, dbtx),
		grants:             newGrantStore(s, dbtx),
		pars:               newParStore(s, dbtx),
		accessTokens:       newAccessTokenStore(s, dbtx),
		opaqueAccessTokens: newOpaqueAccessTokenStore(s, dbtx),
		grantRevocations:   newGrantRevocationStore(s, dbtx),
	}
	return tx, nil
}

// openTx takes the transaction gate and opens a transaction; release hands the
// slot back once it is settled. On SQLite the transaction takes the write lock
// at once: one that reads first is refused its first write, without a wait, when
// another connection wrote in between, while here busy_timeout applies. A
// configuration without grants has no table to name, and keeps the late lock.
func (s *Store) openTx(ctx context.Context) (tx *databasesql.Tx, release func(), err error) {
	release, err = s.acquireTxGate(ctx)
	if err != nil {
		return nil, nil, err
	}
	tx, err = s.db.BeginTx(ctx, s.dialect.txOptions())
	if err != nil {
		release()
		return nil, nil, err
	}
	if s.dialect.serializesTransactions() {
		_, err = tx.ExecContext(ctx, s.queries.grantWriteLock)
		if err != nil && !strings.Contains(err.Error(), "no such table") {
			_ = tx.Rollback()
			release()
			return nil, nil, err
		}
	}
	return tx, release, nil
}

// acquireTxGate waits until this Store may open a transaction and
// returns the release the settled handle calls. On engines that take a
// real row lock the gate is absent and the release is a no-op.
//
// Waiting honours the caller's context so a request that was abandoned
// while queued fails as a cancellation rather than holding a slot the
// handler no longer wants. The context error is returned bare; the
// caller labels it, because a wait can be entered from the public
// [Store.BeginTx] or from a substore opening a transaction of its own.
func (s *Store) acquireTxGate(ctx context.Context) (func(), error) {
	if s.txGate == nil {
		return func() {}, nil
	}
	select {
	case s.txGate <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-s.txGate }) }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// internalTx is a transaction a substore opens on the caller's behalf
// because its operation is a read-amend-write that has to be atomic —
// as opposed to one the embedder asked for through [Store.BeginTx].
//
// The engine cannot tell the two apart, so neither may the gate.
// [Dialect.serializesTransactions] promises that at most one
// transaction is open at a time on an engine with no row lock to wait
// on, and a gate the public handle honours while the substores open
// transactions around it admits exactly the concurrency the gate exists
// to remove: on SQLite the second writer's read-amend-write is refused
// outright rather than made to wait, and the driver's refusal matches no
// store sentinel, so a valid login fails as a bare storage fault.
//
// The handle is a [runner], so statements inside an internal
// transaction read the same as statements outside one and carry the same
// settled-transaction translation.
type internalTx struct {
	txLifecycle
}

// txLifecycle is the settle-once state of a transaction: the driver
// transaction, the gate slot to hand back, and whether either Commit or
// Rollback already ran. It is shared by the public handle and the
// internal one so the two cannot disagree on what a settled handle does.
type txLifecycle struct {
	tx *databasesql.Tx
	// ctxErr is Err of the context the transaction was opened with.
	ctxErr func() error
	// release hands the transaction slot back to the Store. It is
	// idempotent, so the deferred-Rollback cleanup pattern cannot
	// release a slot a Commit already gave up.
	release func()
	done    bool
}

// commit finalises the transaction and returns the gate slot. A second
// settle reports [errTxClosed]; the driver error is returned undecorated.
//
// database/sql rolls back by itself when the transaction's context ends and
// then answers ErrTxDone. The context's own error is returned instead, so a
// caller that gave up is not read as a failure of the database.
func (l *txLifecycle) commit() error {
	if l.done {
		return errTxClosed
	}
	l.done = true
	defer l.release()
	err := l.tx.Commit()
	if errors.Is(err, databasesql.ErrTxDone) {
		if ctxErr := l.ctxErr(); ctxErr != nil {
			return ctxErr
		}
	}
	return err
}

// rollback discards every change. It is a no-op after either settle, so
// a deferred call is safe, and it tolerates the driver having already
// settled the transaction.
func (l *txLifecycle) rollback() error {
	if l.done {
		return nil
	}
	l.done = true
	defer l.release()
	if err := l.tx.Rollback(); err != nil && !errors.Is(err, databasesql.ErrTxDone) {
		return err
	}
	return nil
}

// migrationConnectRetries and migrationConnectInterval give a process that
// is creating the same SQLite file about five seconds to finish.
const (
	migrationConnectRetries  = 100
	migrationConnectInterval = 50 * time.Millisecond
)

// migrationSession is Migrate's dedicated connection, held together with the
// transaction gate for the whole run.
type migrationSession struct {
	conn    *databasesql.Conn
	begin   func(ctx context.Context) (*databasesql.Tx, error)
	release func()
}

// openMigrationSession takes the transaction gate, then a dedicated
// connection; transactions opened through begin run under that slot.
//
// A DSN that switches a new SQLite file to WAL fails to connect while
// another process uses the file, in part without honouring busy_timeout,
// so processes starting together retry the connection.
func (s *Store) openMigrationSession(ctx context.Context) (*migrationSession, error) {
	release, err := s.acquireTxGate(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := s.db.Conn(ctx)
	for range migrationConnectRetries {
		if !isLockConflict(err) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(migrationConnectInterval):
		}
		conn, err = s.db.Conn(ctx)
	}
	if err != nil {
		release()
		return nil, err
	}
	return &migrationSession{
		conn:    conn,
		begin:   func(ctx context.Context) (*databasesql.Tx, error) { return conn.BeginTx(ctx, nil) },
		release: func() { _ = conn.Close(); release() },
	}, nil
}

// beginInternalTx opens a transaction through [Store.openTx]. Every exit
// returns the slot: the failure to open it, and Commit and Rollback alike.
// label names the operation in the wrapped backend error, matching the
// substore-qualified labels [wrapErr] carries elsewhere.
func (s *Store) beginInternalTx(ctx context.Context, label string) (*internalTx, error) {
	dbtx, release, err := s.openTx(ctx)
	if err != nil {
		return nil, wrapErr(label, err)
	}
	return &internalTx{txLifecycle{tx: dbtx, ctxErr: ctx.Err, release: release}}, nil
}

// Commit finalises the transaction and returns the gate slot. The
// driver error is returned undecorated; the substore labels it.
func (t *internalTx) Commit() error { return t.commit() }

// Rollback discards every change. It is idempotent and safe after
// Commit, so a deferred Rollback can be used as a cleanup pattern
// without releasing a slot Commit already gave up.
func (t *internalTx) Rollback() error { return t.rollback() }

func (t *internalTx) ExecContext(ctx context.Context, query string, args ...any) (databasesql.Result, error) {
	return txRunner{tx: t.tx}.ExecContext(ctx, query, args...)
}

func (t *internalTx) QueryContext(ctx context.Context, query string, args ...any) (*databasesql.Rows, error) {
	return txRunner{tx: t.tx}.QueryContext(ctx, query, args...)
}

func (t *internalTx) QueryRowContext(ctx context.Context, query string, args ...any) scanner {
	return txRunner{tx: t.tx}.QueryRowContext(ctx, query, args...)
}

var _ runner = (*internalTx)(nil)

// sqlTx is the [store.Tx] handle returned by [Store.BeginTx]. It is
// not safe for concurrent use across goroutines; callers MUST drive
// the transaction from a single goroutine and call Commit or Rollback
// before the handle is dropped.
type sqlTx struct {
	txLifecycle
	store *Store

	authCodes          *authCodeStore
	refreshes          *refreshStore
	grants             *grantStore
	pars               *parStore
	accessTokens       *accessTokenStore
	opaqueAccessTokens *opaqueAccessTokenStore
	grantRevocations   *grantRevocationStore
}

// AuthorizationCodes returns the tx-bound [store.AuthorizationCodeStore].
func (t *sqlTx) AuthorizationCodes() store.AuthorizationCodeStore { return t.authCodes }

// Grants returns the tx-bound [store.GrantStore].
func (t *sqlTx) Grants() store.GrantStore { return t.grants }

// RefreshTokens returns the tx-bound [store.RefreshTokenStore].
func (t *sqlTx) RefreshTokens() store.RefreshTokenStore { return t.refreshes }

// PushedAuthRequests returns the tx-bound [store.PushedAuthRequestStore].
func (t *sqlTx) PushedAuthRequests() store.PushedAuthRequestStore { return t.pars }

// AccessTokens returns the tx-bound access-token registry. It
// implements [store.Tx], so the same settled-handle and
// read-your-own-writes rules apply to it as to the other substores of
// the cluster.
func (t *sqlTx) AccessTokens() store.AccessTokenRegistry { return t.accessTokens }

// OpaqueAccessTokens returns the tx-bound opaque-AT substore. It
// implements [store.Tx].
func (t *sqlTx) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return t.opaqueAccessTokens
}

// GrantRevocations returns the tx-bound grant-revocation substore. It
// implements [store.Tx].
func (t *sqlTx) GrantRevocations() store.GrantRevocationStore {
	return t.grantRevocations
}

// Commit finalises the transaction. After Commit returns the handle
// MUST NOT be used; further calls — reads, writes, and a second Commit
// alike — return [errTxClosed].
func (t *sqlTx) Commit() error {
	err := t.commit()
	if err == nil || errors.Is(err, errTxClosed) {
		return err
	}
	return wrapErr("commit transaction", asLockConflict(err))
}

// Rollback discards every change. Rollback is safe to call after
// Commit; it is a no-op in that case so a deferred Rollback can be
// used as a cleanup pattern.
func (t *sqlTx) Rollback() error {
	if err := t.rollback(); err != nil {
		return fmt.Errorf("oidcsql: rollback transaction: %w", err)
	}
	return nil
}

// lockConflictAttempts bounds how often [Store.inInternalTx]
// re-runs a transaction the engine aborted for a lock conflict.
const lockConflictAttempts = 4

// inInternalTx runs fn in a transaction of the adapter's own and commits
// it, re-running the whole transaction when the engine aborted it for a
// lock conflict ([isRerunnable]).
//
// A rotation locks the parent row and inserts beneath it while
// RevokeChain marks rows and reads their children, so InnoDB picks one
// of them as a deadlock victim. Neither caller can act on that error: the
// replay cascade would leave the chain alive and the client would see a
// failed refresh for a valid token. The aborted transaction left nothing
// behind, so the re-run starts from what the winner committed — a
// rotation then reads its parent revoked, and the walk reaches the
// successor the rotation committed. A caller-owned transaction is the
// caller's to retry. label prefixes the begin and commit errors.
func (s *Store) inInternalTx(ctx context.Context, label string, fn func(*internalTx) error) error {
	var err error
	for range lockConflictAttempts {
		if err = s.internalTxOnce(ctx, label, fn); !isRerunnable(err) {
			break
		}
	}
	return hideLockConflict(err)
}

func (s *Store) internalTxOnce(ctx context.Context, label string, fn func(*internalTx) error) error {
	tx, err := s.beginInternalTx(ctx, label+".begin")
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return wrapErr(label+".commit", err)
	}
	return nil
}

// pickRunner returns the runner the substore should use. tx wins when
// the substore was constructed with a non-nil transaction; otherwise
// the parent Store's *sql.DB is returned. This helper is the sole
// gateway through which substores reach a runner, so tx propagation —
// and with it the settled-transaction guard [txRunner] carries — is
// centralised here instead of being restated by each substore.
func pickRunner(store *Store, tx *databasesql.Tx) runner {
	if tx != nil {
		return txRunner{tx: tx}
	}
	return dbRunner{db: store.db}
}

// requireOpen reports [errTxClosed] when tx has settled. Calls that answer
// without a statement of their own, an empty key above all, go through it
// so the settled handle is refused there as everywhere else.
func requireOpen(ctx context.Context, tx *databasesql.Tx) error {
	if tx == nil {
		return nil
	}
	var one int
	return wrapErr("tx.requireOpen", txRunner{tx: tx}.QueryRowContext(ctx, "SELECT 1").Scan(&one))
}

// errTxClosed is what a substore bound to a settled transaction
// reports. [store.Tx] requires every call made through a committed or
// rolled-back handle to fail with an error satisfying errors.Is(err,
// [store.ErrTxRequired]): holding onto the handle is a programming
// error, and an embedder that cannot tell it from a transport fault
// retries it forever.
var errTxClosed = fmt.Errorf("oidcsql: transaction already closed: %w", store.ErrTxRequired)

// dbRunner adapts *sql.DB to [runner]. Outside a transaction there is
// nothing to guard; the wrapper exists so that a single-row query
// returns the same [scanner] on both paths.
type dbRunner struct{ db *databasesql.DB }

func (r dbRunner) ExecContext(ctx context.Context, query string, args ...any) (databasesql.Result, error) {
	return r.db.ExecContext(ctx, query, args...)
}

func (r dbRunner) QueryContext(ctx context.Context, query string, args ...any) (*databasesql.Rows, error) {
	return r.db.QueryContext(ctx, query, args...)
}

func (r dbRunner) QueryRowContext(ctx context.Context, query string, args ...any) scanner {
	return r.db.QueryRowContext(ctx, query, args...)
}

// txRunner adapts *sql.Tx to [runner] and translates the driver's
// settled-transaction failure into [errTxClosed], and a lock conflict into
// [store.ErrConflict].
//
// A substore handed out by a [store.Tx] keeps its *sql.Tx after the
// transaction settles. database/sql refuses every statement on it with
// [databasesql.ErrTxDone], which satisfies no store sentinel and so
// reaches an embedder as an ordinary storage fault. Translating at this
// seam rather than in each substore covers reads as well as writes, and
// covers substores added later: reaching the database at all means
// coming through [pickRunner].
type txRunner struct{ tx *databasesql.Tx }

func (r txRunner) ExecContext(ctx context.Context, query string, args ...any) (databasesql.Result, error) {
	res, err := r.tx.ExecContext(ctx, query, args...)
	return res, translateTxErr(err)
}

func (r txRunner) QueryContext(ctx context.Context, query string, args ...any) (*databasesql.Rows, error) {
	rows, err := r.tx.QueryContext(ctx, query, args...)
	return rows, translateTxErr(err)
}

// QueryRowContext hands back a row that translates on Scan, because
// that is where *sql.Row reports the failure it is holding.
func (r txRunner) QueryRowContext(ctx context.Context, query string, args ...any) scanner {
	return txRow{row: r.tx.QueryRowContext(ctx, query, args...)}
}

// txRow carries [txRunner]'s translation to the deferred error of a
// single-row query.
type txRow struct{ row *databasesql.Row }

func (r txRow) Scan(dest ...any) error { return translateTxErr(r.row.Scan(dest...)) }

// translateTxErr maps the driver's closed-transaction error onto the sentinel
// callers match on, and a transaction the engine gave up for another one onto
// [store.ErrConflict], and leaves every other error untouched.
func translateTxErr(err error) error {
	if errors.Is(err, databasesql.ErrTxDone) {
		return errTxClosed
	}
	return asLockConflict(err)
}
