package ssf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/jsontext"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/securefetch"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Push delivery shape. A claim takes at most workerStreamShare SETs of one
// stream, pushed one after another, and streams share workerConcurrency
// goroutines. No SET is begun once workerSETTime no longer fits in the lease,
// or another replica could claim it again mid-push.
const (
	workerBatchSize      = 32
	workerStreamShare    = 4
	workerConcurrency    = 8
	workerPushTimeout    = 5 * time.Second
	workerLease          = 60 * time.Second
	workerSETTime        = 2*workerStoreTimeout + workerPushTimeout // stream read, push, settling
	workerInterval       = 5 * time.Second
	workerExpiryInterval = time.Hour
)

// workerStoreTimeout bounds one store call of a round, so that a stalled store
// costs a round and not the worker. As long as a push, it lets a SET use a
// quarter of the lease.
const workerStoreTimeout = 5 * time.Second

// workerSweepTimeout bounds the hourly delete. One that is cut short goes on in
// the next rounds, for workerResumeTimeout each: as long as a tick, so a push
// waits for one tick more at most.
const (
	workerSweepTimeout  = 30 * time.Second
	workerResumeTimeout = workerInterval
)

// workerMaxErrCodeLen bounds the RFC 8935 err code copied into audit; a longer
// one is left out.
const workerMaxErrCodeLen = 64

// workerBackoff is the delay before retry n+1 after n failed pushes; one
// entry per retry. Each delay is jittered by ±workerJitterPct%.
//
//nolint:gochecknoglobals // immutable retry schedule.
var workerBackoff = [workerMaxRetries]time.Duration{time.Minute, 5 * time.Minute, 25 * time.Minute, 2 * time.Hour}

// workerMaxRetries is the retry budget after the first push.
const workerMaxRetries = 4

const workerJitterPct = 10

const (
	workerEventDelivered = string(auditevent.AuditSSFPushDelivered)
	workerEventRejected  = string(auditevent.AuditSSFPushRejected)
	workerEventRetried   = string(auditevent.AuditSSFPushRetried)
	workerEventAbandoned = string(auditevent.AuditSSFPushAbandoned)
)

// push_abandoned reasons.
const (
	workerReasonAttempts = "attempts"
	workerReasonSeal     = "seal"
	workerReasonClaims   = "claims"
)

// WorkerDeps are the construction-time dependencies of a [Worker].
type WorkerDeps struct {
	// Events and Streams are the SSF substores. Required.
	Events  store.SSFEventStore
	Streams store.SSFStreamStore

	// Sealer opens each stream's sealed authorization_header. Required.
	Sealer *Sealer

	// SigningKey returns the key active at dispatch time. Required.
	SigningKey func() (SigningKey, error)

	// AllowPrivateNetwork admits RFC 1918 / ULA / loopback push
	// endpoints. Cloud metadata addresses stay refused.
	AllowPrivateNetwork bool

	// OptIn spells the public option that sets AllowPrivateNetwork; a
	// deny-list refusal names it.
	OptIn string

	// AllowInsecureForDev admits http:// and loopback push endpoints.
	AllowInsecureForDev bool

	// Audit receives the ssf.push_* events. Nil discards.
	Audit audit.Emitter

	// Clock drives the loop's RunOnce instant and the expiry sweep. Nil
	// is the system clock.
	Clock timex.Clock

	// Logger records faults that leave a SET for its lease to expire.
	// Nil discards.
	Logger *slog.Logger
}

// Worker pushes queued SETs to receivers (RFC 8935). Each SET is signed
// with the key active when it is sent; a failed push is retried on the
// [workerBackoff] schedule and abandoned once the budget is spent. Safe
// for concurrent use; several replicas may run one each, since ClaimDue
// leases every SET to a single claimer.
type Worker struct {
	events     store.SSFEventStore
	streams    store.SSFStreamStore
	sealer     *Sealer
	signingKey func() (SigningKey, error)
	fetch      *securefetch.Client
	audit      audit.Emitter
	clock      timex.Clock
	logger     *slog.Logger
	interval   time.Duration

	storeTimeout, sweepTimeout, resumeTimeout time.Duration
	beginWithin                               time.Duration // no SET is begun later than this in a round

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	done    chan struct{}
}

// NewWorker builds a Worker. It does not start the loop; see [Worker.Start].
func NewWorker(d WorkerDeps) (*Worker, error) {
	switch {
	case d.Events == nil, d.Streams == nil:
		return nil, errors.New("ssf: WorkerDeps.Events and WorkerDeps.Streams are required")
	case d.Sealer == nil:
		return nil, errors.New("ssf: WorkerDeps.Sealer is required")
	case d.SigningKey == nil:
		return nil, errors.New("ssf: WorkerDeps.SigningKey is required")
	}
	emitter := audit.OrDiscard(d.Audit)
	return &Worker{
		events:     d.Events,
		streams:    d.Streams,
		sealer:     d.Sealer,
		signingKey: d.SigningKey,
		fetch:      workerFetchClient(d.AllowPrivateNetwork, d.OptIn, d.AllowInsecureForDev, workerPushTimeout),
		audit:      emitter,
		clock:      timex.OrSystem(d.Clock),
		logger:     panicsafe.Logger(d.Logger),
		interval:   workerInterval,

		storeTimeout:  workerStoreTimeout,
		sweepTimeout:  workerSweepTimeout,
		resumeTimeout: workerResumeTimeout,
		beginWithin:   workerLease - workerSETTime,
	}, nil
}

// workerFetchClient builds the SSRF-hardened push client: https only and
// no loopback unless the dev flag is set, no redirects, a bounded body.
func workerFetchClient(allowPrivate bool, optIn string, insecureDev bool, timeout time.Duration) *securefetch.Client {
	return securefetch.NewClient(securefetch.Policy{
		AllowPrivateNetwork:  allowPrivate,
		AllowLoopbackNetwork: insecureDev,
		OptIn:                optIn,
		AllowedSchemes:       securefetch.Schemes(insecureDev),
		MaxBodyBytes:         backchannel.MaxResponseBytes,
		Timeout:              timeout,
	})
}

// Start runs the delivery loop on a background goroutine: every interval
// it claims rounds of due SETs until the backlog is drained, and it runs
// DeleteExpired once an hour, whether or not the last one succeeded. A
// DeleteExpired that ran out of time after deleting some goes on once every
// interval, after the claims, until nothing expired is left. Calls after the
// first are no-ops. ctx bounds the loop as [Worker.Stop] does.
func (w *Worker) Start(ctx context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.started {
		return
	}
	w.started = true
	loopCtx, cancel := context.WithCancel(ctx)
	w.cancel = cancel
	w.done = make(chan struct{})
	go w.loop(loopCtx, w.done)
}

// Stop cancels the loop and any push in flight. A SET whose push was
// cut short keeps its lease and is claimed again once the lease ends.
// It does not wait; see [Worker.Drain].
func (w *Worker) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel != nil {
		w.cancel()
	}
}

// Drain blocks until the loop has exited or ctx expires, in which case
// it returns ctx's error. It returns at once when the loop never started.
func (w *Worker) Drain(ctx context.Context) error {
	w.mu.Lock()
	done := w.done
	w.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *Worker) loop(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	var lastSweep time.Time
	unfinished := false
	sweep := func(resumed bool) {
		_ = panicsafe.Do(ctx, w.logger, "ssf: delete expired SETs", func() error {
			unfinished = false
			now := w.clock.Now()
			// A failed sweep waits for the next hour as well, so that a broken store
			// is not asked on every tick.
			if resumed || lastSweep.IsZero() || now.Sub(lastSweep) >= workerExpiryInterval {
				lastSweep = now
				unfinished = w.deleteExpired(ctx, now, resumed)
			}
			return nil
		})
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		resume := unfinished
		if !resume {
			sweep(false)
		}
		_ = panicsafe.Do(ctx, w.logger, "ssf: claim round", func() error {
			w.runRounds(ctx)
			return nil
		})
		if resume {
			sweep(true)
		}
	}
}

// deleteExpired drops the SETs expired at now and reports whether it ran out of
// time after deleting some. That gets one line, not another when the sweep is
// resumed; running out of time with nothing deleted is an error.
func (w *Worker) deleteExpired(ctx context.Context, now time.Time, resumed bool) bool {
	limit := w.sweepTimeout
	if resumed {
		limit = w.resumeTimeout
	}
	sweep, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	deleted, err := w.events.DeleteExpired(sweep, now)
	switch {
	case err == nil || ctx.Err() != nil:
	case deleted > 0 && sweep.Err() != nil:
		if !resumed {
			w.logger.WarnContext(ctx, "ssf: deleting expired SETs ran out of time and goes on in the next rounds", "deleted", deleted)
		}
		return true
	default:
		w.logger.ErrorContext(ctx, "ssf: delete expired SETs", "deleted", deleted, "error", err)
	}
	return false
}

// runRounds runs claim rounds back to back while each one reports that
// more SETs may be due. Every claimed SET leaves the due set, by its lease
// or by settling, so the rounds end once the backlog is drained.
func (w *Worker) runRounds(ctx context.Context) {
	for ctx.Err() == nil {
		_, more, err := w.RunOnce(ctx, w.clock.Now())
		if err != nil {
			if ctx.Err() == nil {
				w.logger.ErrorContext(ctx, "ssf: claim due SETs", "error", err)
			}
			return
		}
		if !more {
			return
		}
	}
}

// RunOnce claims the SETs due at now, at most [workerStreamShare] per
// stream, and pushes each stream's share in order on one of
// [workerConcurrency] goroutines, so a stream has one push in flight and
// a stalled receiver holds a single slot. It returns once every stream's
// share is done and reports how many SETs it claimed, and whether more
// may be due: the claim was full, or a stream took its whole share
// without a failure. A SET it had no time to begin comes back with its lease.
func (w *Worker) RunOnce(ctx context.Context, now time.Time) (int, bool, error) {
	// The lease runs from now, so the claim counts towards it.
	begin, cancel := context.WithTimeout(ctx, w.beginWithin)
	defer cancel()
	due, err := w.claimDue(ctx, now)
	if err != nil {
		return 0, false, fmt.Errorf("ssf: claim due SETs: %w", err)
	}
	// A nil event is no claim: a full batch of them would ask for the next
	// round forever.
	due = slices.DeleteFunc(due, func(ev *store.SSFEvent) bool { return ev == nil })
	var drained atomic.Bool
	backchannel.EachBounded(workerConcurrency, perStreamShares(due), func(share []*store.SSFEvent) {
		if w.deliverShare(ctx, begin, share, now) && len(share) == workerStreamShare {
			drained.Store(true)
		}
	})
	if begin.Err() != nil && ctx.Err() == nil {
		w.logger.WarnContext(ctx, "ssf: a push round ran too long; a SET it did not begin waits for its lease to end")
	}
	return len(due), len(due) == workerBatchSize || drained.Load(), nil
}

func (w *Worker) claimDue(ctx context.Context, now time.Time) ([]*store.SSFEvent, error) {
	ctx, cancel := context.WithTimeout(ctx, w.storeTimeout)
	defer cancel()
	return w.events.ClaimDue(ctx, now, workerBatchSize, workerStreamShare, workerLease)
}

// perStreamShares splits a claimed batch into each stream's SETs, keeping
// the claim order within a stream.
func perStreamShares(due []*store.SSFEvent) [][]*store.SSFEvent {
	index := make(map[string]int)
	var out [][]*store.SSFEvent
	for _, ev := range due {
		i, ok := index[ev.StreamID]
		if !ok {
			i = len(out)
			index[ev.StreamID] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], ev)
	}
	return out
}

// deliverShare pushes one stream's SETs one at a time and stops at the
// first the receiver did not take: the rest keep their lease and come back
// once it ends, without spending the receiver's retry budget. So do those
// left when begin has ended. It reports whether every SET was settled. A
// panic of the store, the signer or the transport counts as such a failure.
func (w *Worker) deliverShare(ctx, begin context.Context, share []*store.SSFEvent, now time.Time) bool {
	settled := true
	for _, ev := range share {
		if begin.Err() != nil {
			return false
		}
		var pushed bool
		err := panicsafe.Do(ctx, w.logger, "ssf: push of a SET", func() (err error) {
			pushed, err = w.pushOne(ctx, ev, now)
			return err
		})
		if err != nil {
			return false
		}
		settled = settled && pushed
	}
	return settled
}

// errNotSettled stops a stream's share: its receiver did not take the SET, or
// the OP could not send or settle it.
var errNotSettled = errors.New("ssf: SET not settled")

// pushOne pushes ev to its stream as the stream stands now. It reports whether
// ev was settled; an error ends the stream's share.
func (w *Worker) pushOne(ctx context.Context, ev *store.SSFEvent, now time.Time) (bool, error) {
	// Read per SET, not per share: each push may take seconds, and the
	// receiver may pause, move or delete the stream meanwhile.
	stream, err := w.stream(ctx, ev.StreamID)
	if errors.Is(err, store.ErrNotFound) {
		if !w.ack(ctx, ev) {
			return false, errNotSettled
		}
		return true, nil
	}
	if err != nil {
		if ctx.Err() == nil {
			w.logger.ErrorContext(ctx, "ssf: load stream for push", "stream_id", ev.StreamID, "error", err)
		}
		return false, errNotSettled
	}
	if !pushable(stream, ev) {
		return false, nil
	}
	settled := false
	err = panicsafe.Do(ctx, w.logger, "ssf: delivery of a SET", func() error {
		settled = w.deliver(ctx, stream, ev, now)
		return nil
	})
	if err != nil {
		// Spends an attempt, so a SET that panics every time is abandoned.
		w.retry(ctx, stream, ev, now, workerOutcome{cause: err})
	}
	if !settled {
		return false, errNotSettled
	}
	return true, nil
}

func (w *Worker) stream(ctx context.Context, id string) (*store.SSFStream, error) {
	ctx, cancel := context.WithTimeout(ctx, w.storeTimeout)
	defer cancel()
	return loadStream(ctx, w.streams, id)
}

// pushable reports whether ev may still be pushed to stream as it stands
// now. An event the stream's state excludes is left alone: the stream
// Update already held, dropped or moved its row.
func pushable(stream *store.SSFStream, ev *store.SSFEvent) bool {
	if stream.Delivery.Method != store.SSFDeliveryPush {
		return false
	}
	return ev.Kind != store.SSFEventKindEvent || stream.Status == store.SSFStreamEnabled
}

// workerOutcome is one push's result.
type workerOutcome struct {
	status  int                     // HTTP status; 0 for a transport failure
	errCode string                  // RFC 8935 err of a 400 response
	stage   auditevent.FailureStage // how the push failed; empty before it was sent
	cause   error
}

// deliver pushes one claimed SET and settles it in the queue, reporting
// whether it was settled: delivered, rejected or abandoned. A fault on the
// OP side (signing key, store) leaves the SET leased, so it is retried after
// the lease without spending the receiver's budget.
func (w *Worker) deliver(ctx context.Context, stream *store.SSFStream, ev *store.SSFEvent, now time.Time) bool {
	var authz string
	if len(stream.Delivery.SealedAuthorizationHeader) > 0 {
		var err error
		authz, err = w.sealer.Unseal(stream.ID, stream.Delivery.SealedAuthorizationHeader)
		if err != nil {
			return w.abandon(ctx, stream, ev, workerReasonSeal, workerOutcome{cause: err})
		}
	}
	key, err := w.signingKey()
	if err != nil {
		w.logger.ErrorContext(ctx, "ssf: signing key for push", "stream_id", stream.ID, "jti", ev.JTI, "error", err)
		return false
	}
	set, err := Sign(ev.Claims, key)
	if errors.Is(err, ErrInvalidClaims) {
		return w.abandon(ctx, stream, ev, workerReasonClaims, workerOutcome{cause: err})
	}
	if err != nil {
		w.logger.ErrorContext(ctx, "ssf: sign SET for push", "stream_id", stream.ID, "jti", ev.JTI, "error", err)
		return false
	}
	out := w.post(ctx, stream.Delivery.EndpointURL, authz, set)
	if out.status == 0 && ctx.Err() != nil {
		// Cut short by Stop; the lease brings it back.
		return false
	}
	settled := false
	switch out.status {
	case http.StatusAccepted:
		settled = w.ack(ctx, ev)
		w.emit(ctx, workerEventDelivered, audit.LevelInfo, "security event token delivered", stream, ev, out, "", nil)
	case http.StatusBadRequest:
		settled = w.ack(ctx, ev)
		w.emit(ctx, workerEventRejected, audit.LevelWarn, "security event token rejected by receiver", stream, ev, out, "", nil)
	default:
		w.retry(ctx, stream, ev, now, out)
	}
	return settled
}

// post sends set to endpoint and classifies the response. The client's
// timeout covers the whole push, the bound the lease is sized for.
func (w *Worker) post(ctx context.Context, endpoint, authz, set string) workerOutcome {
	req, err := w.fetch.NewRequest(ctx, http.MethodPost, endpoint, strings.NewReader(set))
	if err != nil {
		return workerOutcome{stage: backchannel.DeliveryStage(err), cause: err}
	}
	req.Header.Set("Content-Type", "application/"+TokenType)
	req.Header.Set("Accept", "application/json")
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := w.fetch.DoRaw(req)
	if err != nil {
		return workerOutcome{stage: backchannel.DeliveryStage(err), cause: err}
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, backchannel.MaxResponseBytes))
	out := workerOutcome{status: resp.StatusCode}
	if resp.StatusCode == http.StatusBadRequest {
		out.errCode = workerErrCode(body)
	}
	if resp.StatusCode != http.StatusAccepted {
		out.cause = fmt.Errorf("%w: %d", securefetch.ErrUnexpectedStatus, resp.StatusCode)
		out.stage = backchannel.DeliveryStage(out.cause)
	}
	return out
}

// workerErrCode extracts the err member of an RFC 8935 §2.3 error body, with
// each character an error code cannot hold replaced.
func workerErrCode(body []byte) string {
	var parsed struct {
		Err string `json:"err"`
	}
	if !jsontext.IsUnicode(body) || json.Unmarshal(body, &parsed) != nil || len(parsed.Err) > workerMaxErrCodeLen {
		return ""
	}
	return httpx.EchoValue(parsed.Err)
}

// retry reschedules ev on the backoff schedule, or abandons it once the
// retry budget is spent.
func (w *Worker) retry(ctx context.Context, stream *store.SSFStream, ev *store.SSFEvent, now time.Time, out workerOutcome) {
	// A negative count is a store fault. Counting on from it could retry forever.
	if ev.Attempts < 0 || ev.Attempts >= workerMaxRetries {
		w.abandon(ctx, stream, ev, workerReasonAttempts, out)
		return
	}
	next := now.Add(workerJitter(workerBackoff[ev.Attempts]))
	err := w.settle(ctx, func(ctx context.Context) error {
		return w.events.Reschedule(ctx, ev.JTI, next, ev.Attempts+1)
	})
	if errors.Is(err, store.ErrNotFound) {
		// Acked or purged meanwhile; nothing left to retry.
		return
	}
	if err != nil {
		// No event reports the push, since no retry is scheduled.
		audit.LogOnly(ctx, w.audit, audit.Event{
			Level: audit.LevelWarn, Message: "security event token push failed", ClientID: stream.ClientID,
			Extras: map[string]any{"failure_stage": string(out.stage)}, Cause: out.cause,
		})
		w.logger.ErrorContext(ctx, "ssf: reschedule SET", "stream_id", stream.ID, "jti", ev.JTI, "error", err)
		return
	}
	w.emit(ctx, workerEventRetried, audit.LevelWarn, "security event token push failed; retry scheduled", stream, ev, out, "",
		map[string]any{"attempts": ev.Attempts + 1, "next_attempt_at": next.UTC().Format(time.RFC3339)})
}

// abandon gives up on ev and reports whether that was settled.
func (w *Worker) abandon(ctx context.Context, stream *store.SSFStream, ev *store.SSFEvent, reason string, out workerOutcome) bool {
	settled := w.ack(ctx, ev)
	w.emit(ctx, workerEventAbandoned, audit.LevelError, "security event token abandoned", stream, ev, out, reason, nil)
	return settled
}

// settle runs one write about a SET whose push is over. It survives Stop: a
// receiver that took the SET gets it again only when the store fails here.
func (w *Worker) settle(ctx context.Context, write func(context.Context) error) error {
	ctx, end := timex.Detach(ctx, w.storeTimeout)
	defer end()
	return write(ctx)
}

// ack drops ev from the queue and reports whether it did.
func (w *Worker) ack(ctx context.Context, ev *store.SSFEvent) bool {
	err := w.settle(ctx, func(ctx context.Context) error {
		return w.events.Ack(ctx, ev.StreamID, []string{ev.JTI})
	})
	if err != nil {
		w.logger.ErrorContext(ctx, "ssf: ack SET", "stream_id", ev.StreamID, "jti", ev.JTI, "error", err)
		return false
	}
	return true
}

// emit records one ssf.push_* event; more adds extras.
func (w *Worker) emit(
	ctx context.Context,
	name string,
	level audit.Level,
	msg string,
	stream *store.SSFStream,
	ev *store.SSFEvent,
	out workerOutcome,
	reason string,
	more map[string]any,
) {
	extras := map[string]any{
		"stream_id":  stream.ID,
		"jti":        ev.JTI,
		"kind":       string(ev.Kind),
		"event_type": workerEventType(ev.Claims),
	}
	if out.status != 0 {
		extras["status"] = out.status
	}
	if out.errCode != "" {
		extras["err"] = out.errCode
	}
	if out.stage != "" {
		extras["failure_stage"] = string(out.stage)
	}
	if reason != "" {
		extras["reason"] = reason
	}
	maps.Copy(extras, more)
	audit.EmitDetached(ctx, w.audit, audit.Event{
		Name:     name,
		Level:    level,
		Message:  msg,
		ClientID: stream.ClientID,
		Extras:   extras,
		Cause:    out.cause,
	})
}

// workerEventType returns the single events member key of stored claims,
// or "" when the claims do not parse.
func workerEventType(claims []byte) string {
	var parsed struct {
		Events map[string]json.RawMessage `json:"events"`
	}
	if json.Unmarshal(claims, &parsed) != nil {
		return ""
	}
	for k := range parsed.Events {
		return k
	}
	return ""
}

// workerJitter spreads d uniformly over [d-10%, d+10%] with crypto/rand,
// so receivers recovering together are not hit in lockstep. A failed read
// returns d unjittered: the retry still happens.
func workerJitter(d time.Duration) time.Duration {
	spread := int64(d) * workerJitterPct / 100
	r, err := keys.RandomInt63Except(0)
	if err != nil {
		return d
	}
	return d - time.Duration(spread) + time.Duration(r%(2*spread+1))
}
