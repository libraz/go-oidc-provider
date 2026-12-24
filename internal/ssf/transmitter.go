package ssf

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// maxFanOut caps the receivers one Publish resolves (one grant page), so
// the synchronous logout path stays bounded. It is the same per-event
// audience cap the back-channel logout fan-out applies.
const maxFanOut = backchannel.DefaultMaxTargets

// eventTTL is how long a queued SET waits before DeleteExpired drops it.
const eventTTL = 7 * 24 * time.Hour

// enqueueAttempts bounds how often one SET is rebuilt against a re-read
// stream after the store refused it as built from a stale stream state.
const enqueueAttempts = 4

// updateAttempts bounds how often a stream change is re-applied after losing
// to a concurrent writer.
const updateAttempts = 8

const (
	eventEnqueued      = string(auditevent.AuditSSFSETEnqueued)
	eventEnqueueFailed = string(auditevent.AuditSSFEnqueueFailed)
)

// enqueue_failed reasons.
const (
	reasonFanoutCapacity = "fanout_capacity"
	reasonGrantLookup    = "grant_lookup"
	reasonStreamList     = "stream_list"
	reasonClientLookup   = "client_lookup"
	reasonProjection     = "subject_projection"
	reasonClaims         = "claims"
	reasonEnqueue        = "enqueue"
)

// Deps are the construction-time dependencies of a [Transmitter].
type Deps struct {
	// Issuer is the OP issuer stamped on iss and on iss_sub. Required.
	Issuer string

	// Streams and Events are the SSF substores. Required.
	Streams store.SSFStreamStore
	Events  store.SSFEventStore

	// Grants resolves which clients hold a grant for a subject. Required.
	Grants store.GrantClientLister

	// Clients resolves each receiver for subject projection. Required.
	Clients store.ClientStore

	// SubjectProjector converts the OP-internal subject into the
	// receiver-facing one (pairwise aware). Nil keeps the raw subject.
	SubjectProjector func(ctx context.Context, raw string, client *store.Client) (string, error)

	// Audit receives ssf.set.enqueued / ssf.enqueue_failed. Nil discards.
	Audit audit.Emitter

	// Clock stamps iat, event_timestamp and the queue times. Nil is the
	// system clock.
	Clock timex.Clock
}

// Transmitter turns security events into queued SET claims. Safe for
// concurrent use.
type Transmitter struct {
	issuer    string
	streams   store.SSFStreamStore
	events    store.SSFEventStore
	grants    store.GrantClientLister
	clients   store.ClientStore
	projector func(ctx context.Context, raw string, client *store.Client) (string, error)
	audit     audit.Emitter
	clock     timex.Clock
}

// New builds a Transmitter.
func New(d Deps) (*Transmitter, error) {
	switch {
	case d.Issuer == "":
		return nil, errors.New("ssf: Deps.Issuer is empty")
	case d.Streams == nil, d.Events == nil:
		return nil, errors.New("ssf: Deps.Streams and Deps.Events are required")
	case d.Grants == nil:
		return nil, errors.New("ssf: Deps.Grants is required")
	case d.Clients == nil:
		return nil, errors.New("ssf: Deps.Clients is required")
	}
	emitter := audit.OrDiscard(d.Audit)
	return &Transmitter{
		issuer:    d.Issuer,
		streams:   d.Streams,
		events:    d.Events,
		grants:    d.Grants,
		clients:   d.Clients,
		projector: d.SubjectProjector,
		audit:     emitter,
		clock:     timex.OrSystem(d.Clock),
	}, nil
}

// Publish enqueues one SET of event type et about subject for every
// active stream whose receiver holds a grant for the subject and whose
// events_delivered includes et. It costs two reads (grant page, active
// streams) plus one client read and one enqueue per match.
//
// A paused stream receives the SET held; a disabled one receives
// nothing. Per-receiver failures are audited as ssf.enqueue_failed and
// joined into the returned error after every other receiver has been
// served. A grant page past the fan-out cap is served up to the cap and
// the remainder is audited with reason fanout_capacity. It returns the
// number of SETs enqueued.
func (t *Transmitter) Publish(ctx context.Context, et EventType, subject string, f Fields) (int, error) {
	if subject == "" {
		return 0, fmt.Errorf("%w: empty subject", ErrInvalidEvent)
	}
	if !isOrdinary(et) {
		return 0, fmt.Errorf("%w: %q is not an ordinary event type", ErrInvalidEvent, et)
	}
	now := t.clock.Now()
	payload, err := eventPayload(et, f, now)
	if err != nil {
		return 0, err
	}
	targets, err := t.targets(ctx, et, subject)
	if err != nil || len(targets) == 0 {
		return 0, err
	}
	txn, err := NewID()
	if err != nil {
		return 0, err
	}
	var (
		n      int
		faults []error
	)
	for _, s := range targets {
		sent, err := t.publishTo(ctx, s, et, subject, txn, payload, now)
		if err != nil {
			faults = append(faults, err)
			continue
		}
		if sent {
			n++
		}
	}
	return n, errors.Join(faults...)
}

// enqueueTimeout is the [timex.Detach] limit for the SET that records something
// already done: the request that did it may be gone, and nothing would enqueue
// the SET again.
const enqueueTimeout = 10 * time.Second

// PublishDetached is [Transmitter.Publish] for something already done, whether
// or not ctx has ended. It returns nothing, since the caller cannot undo what
// was done; a failure at a store is audited as in Publish.
func (t *Transmitter) PublishDetached(ctx context.Context, et EventType, subject string, f Fields) {
	ctx, end := timex.Detach(ctx, enqueueTimeout)
	defer end()
	_, _ = t.Publish(ctx, et, subject, f)
}

// targets returns the enabled or paused streams, in grant-page order,
// whose receiver holds a grant for subject and that deliver et.
func (t *Transmitter) targets(ctx context.Context, et EventType, subject string) ([]*store.SSFStream, error) {
	page, err := t.grants.ListClientIDsBySubject(ctx, subject, "", maxFanOut)
	if err != nil {
		t.emitFailed(ctx, et, "", "", reasonGrantLookup, err)
		return nil, fmt.Errorf("ssf: list clients for subject: %w", err)
	}
	if page.NextCursor != "" {
		t.emitFailed(ctx, et, "", "", reasonFanoutCapacity, nil)
	}
	if len(page.ClientIDs) == 0 {
		return nil, nil
	}
	active, err := t.streams.ListActive(ctx)
	if err != nil {
		t.emitFailed(ctx, et, "", "", reasonStreamList, err)
		return nil, fmt.Errorf("ssf: list active streams: %w", err)
	}
	byClient := make(map[string]*store.SSFStream, len(active))
	for _, s := range active {
		if s == nil {
			continue
		}
		live := s.Status == store.SSFStreamEnabled || s.Status == store.SSFStreamPaused
		if live && slices.Contains(s.EventsDelivered, string(et)) {
			byClient[s.ClientID] = s
		}
	}
	out := make([]*store.SSFStream, 0, len(byClient))
	for _, clientID := range page.ClientIDs {
		if s, ok := byClient[clientID]; ok {
			out = append(out, s)
		}
	}
	return out, nil
}

// publishTo builds and enqueues one ordinary SET for stream s. It
// reports false without error when the receiver client no longer exists.
func (t *Transmitter) publishTo(
	ctx context.Context,
	s *store.SSFStream,
	et EventType,
	subject, txn string,
	payload map[string]any,
	now time.Time,
) (bool, error) {
	client, err := t.clients.GetClient(ctx, s.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		// A stale grant or stream for a deleted client has no receiver.
		return false, nil
	}
	if err != nil {
		t.emitFailed(ctx, et, s.ClientID, s.ID, reasonClientLookup, err)
		return false, fmt.Errorf("ssf: client %q: %w", s.ClientID, err)
	}
	sub := subject
	if t.projector != nil {
		sub, err = t.projector(ctx, subject, client)
		if err == nil && sub == "" {
			err = errors.New("subject projector returned an empty subject")
		}
		if err != nil {
			t.emitFailed(ctx, et, s.ClientID, s.ID, reasonProjection, err)
			return false, fmt.Errorf("ssf: project subject for client %q: %w", s.ClientID, err)
		}
	}
	jti, err := t.enqueue(ctx, s, et, store.SSFEventKindEvent, IssSubSubject(t.issuer, sub), txn, payload, now)
	if err != nil {
		return false, err
	}
	return jti != "", nil
}

// EnqueueControl enqueues a verification SET for s. Control events are
// never held and are queued whatever the stream's status; a verification
// replaces the stream's pending one. It returns the queued event's jti,
// or "" without error when the stream was deleted meanwhile.
func (t *Transmitter) EnqueueControl(ctx context.Context, s *store.SSFStream, et EventType, f ControlFields) (string, error) {
	if s == nil {
		return "", errors.New("ssf: nil stream")
	}
	payload, err := controlPayload(et, f)
	if err != nil {
		return "", err
	}
	if et == EventStreamUpdated {
		return "", fmt.Errorf("%w: a stream-updated SET is sent through UpdateStream", ErrInvalidEvent)
	}
	return t.enqueue(ctx, s, et, controlKind(et), StreamSubject(s.ID), "", payload, t.clock.Now())
}

// StreamChange edits next, a copy of the stored stream, and returns the
// stream-updated SET to announce the edit with, or nil for none. It runs
// again on a fresh copy when another writer got there first.
type StreamChange func(next *store.SSFStream) (*ControlFields, error)

// UpdateStream applies change to current, a stream read from the store, and
// returns the stream it stored; the store moves the queued events to match in
// the same operation. A notice replaces the stream's pending one. An error of
// change is returned as it is.
func (t *Transmitter) UpdateStream(ctx context.Context, current *store.SSFStream, change StreamChange) (*store.SSFStream, error) {
	for attempt := 1; ; attempt++ {
		next := *current
		notice, err := change(&next)
		if err != nil {
			return nil, err
		}
		next.UpdatedAt = t.nextVersion(current)
		err = t.replaceStream(ctx, current, &next, notice)
		if err == nil {
			return &next, nil
		}
		if !errors.Is(err, store.ErrConflict) || attempt == updateAttempts {
			return nil, err
		}
		if current, err = loadStream(ctx, t.streams, current.ID); err != nil {
			return nil, err
		}
	}
}

// loadStream reads stream id for a caller that drops a SET when the stream is
// gone. The stream of another id is therefore a fault, not
// [store.ErrNotFound]: the SET stays queued.
func loadStream(ctx context.Context, streams store.SSFStreamStore, id string) (*store.SSFStream, error) {
	s, err := streams.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, store.ErrNotFound
	}
	if err := lookup.Verify(s, id, streamID); err != nil {
		return nil, err
	}
	return s, nil
}

func streamID(s *store.SSFStream) string { return s.ID }

// nextVersion returns the UpdatedAt for a write derived from read. The value
// is the stream's version, so it is later than the one read even when the
// clock is not, in the microseconds every store keeps.
func (t *Transmitter) nextVersion(read *store.SSFStream) time.Time {
	now, floor := t.clock.Now().Truncate(time.Microsecond), read.UpdatedAt.Add(time.Microsecond)
	if now.Before(floor) {
		return floor
	}
	return now
}

func (t *Transmitter) replaceStream(ctx context.Context, current, next *store.SSFStream, notice *ControlFields) error {
	var ev *store.SSFEvent
	if notice != nil {
		payload, err := controlPayload(EventStreamUpdated, *notice)
		if err != nil {
			return err
		}
		ev, err = t.build(ctx, next, EventStreamUpdated, controlKind(EventStreamUpdated), StreamSubject(next.ID), "", payload, t.clock.Now())
		if err != nil {
			return err
		}
	}
	var err error
	if cas, ok := t.streams.(store.SSFStreamStoreCAS); ok {
		err = cas.CompareAndSwap(ctx, current, next, ev)
	} else {
		err = t.streams.Update(ctx, next, ev)
	}
	if ev == nil || errors.Is(err, store.ErrConflict) {
		return err
	}
	if err != nil {
		t.emitFailed(ctx, EventStreamUpdated, next.ClientID, next.ID, reasonEnqueue, err)
		return err
	}
	t.emitEnqueued(ctx, next.ClientID, ev, EventStreamUpdated)
	return nil
}

// enqueue builds and stores one SET for s under a fresh jti and returns
// the jti. When the store refuses the event as built from a stale stream
// state, the stream is re-read and the event re-tagged; it returns ""
// without error when the stream is gone or, for an ordinary event, no
// longer takes it.
func (t *Transmitter) enqueue(
	ctx context.Context,
	s *store.SSFStream,
	et EventType,
	kind store.SSFEventKind,
	subID map[string]string,
	txn string,
	payload map[string]any,
	now time.Time,
) (string, error) {
	ev, err := t.build(ctx, s, et, kind, subID, txn, payload, now)
	if err != nil {
		return "", err
	}
	for attempt := 1; ; attempt++ {
		err = t.events.Enqueue(ctx, ev)
		if !errors.Is(err, store.ErrConflict) || attempt == enqueueAttempts {
			break
		}
		fresh, gerr := loadStream(ctx, t.streams, s.ID)
		if errors.Is(gerr, store.ErrNotFound) {
			return "", nil
		}
		if gerr != nil {
			err = gerr
			break
		}
		if kind == store.SSFEventKindEvent && !acceptsOrdinary(fresh, et) {
			return "", nil
		}
		tagEvent(ev, fresh)
	}
	if err != nil {
		t.emitFailed(ctx, et, s.ClientID, s.ID, reasonEnqueue, err)
		return "", fmt.Errorf("ssf: enqueue for stream %q: %w", s.ID, err)
	}
	t.emitEnqueued(ctx, s.ClientID, ev, et)
	return ev.JTI, nil
}

// acceptsOrdinary reports whether s still takes an ordinary SET of type et.
func acceptsOrdinary(s *store.SSFStream, et EventType) bool {
	return s.Status != store.SSFStreamDisabled && slices.Contains(s.EventsDelivered, string(et))
}

// tagEvent sets the delivery tags s's current state gives a queued event.
func tagEvent(ev *store.SSFEvent, s *store.SSFStream) {
	ev.Delivery = s.Delivery.Method
	ev.Held = ev.Kind == store.SSFEventKindEvent && s.Status == store.SSFStreamPaused
}

// build makes the queue entry of one SET for s under a fresh jti.
func (t *Transmitter) build(
	ctx context.Context,
	s *store.SSFStream,
	et EventType,
	kind store.SSFEventKind,
	subID map[string]string,
	txn string,
	payload map[string]any,
	now time.Time,
) (*store.SSFEvent, error) {
	jti, err := NewID()
	if err != nil {
		return nil, err
	}
	claims, err := BuildClaims(Claims{
		Issuer:    t.issuer,
		Audience:  s.ClientID,
		IssuedAt:  now,
		JTI:       jti,
		TxN:       txn,
		SubjectID: subID,
		Event:     et,
		Payload:   payload,
	})
	if err != nil {
		t.emitFailed(ctx, et, s.ClientID, s.ID, reasonClaims, err)
		return nil, err
	}
	ev := &store.SSFEvent{
		JTI:           jti,
		StreamID:      s.ID,
		Kind:          kind,
		Claims:        claims,
		NextAttemptAt: now,
		ExpiresAt:     now.Add(eventTTL),
	}
	tagEvent(ev, s)
	return ev, nil
}

// emitEnqueued records an ssf.set.enqueued event for ev.
func (t *Transmitter) emitEnqueued(ctx context.Context, clientID string, ev *store.SSFEvent, et EventType) {
	audit.EmitDetached(ctx, t.audit, audit.Event{
		Name:     eventEnqueued,
		Level:    audit.LevelInfo,
		Message:  "security event token enqueued",
		ClientID: clientID,
		Extras: map[string]any{
			"stream_id":  ev.StreamID,
			"jti":        ev.JTI,
			"event_type": string(et),
			"delivery":   string(ev.Delivery),
			"held":       ev.Held,
		},
	})
}

// emitFailed records an ssf.enqueue_failed event. clientID and streamID
// are empty for failures before any receiver is resolved, and cause is nil
// when a limit was reached.
func (t *Transmitter) emitFailed(ctx context.Context, et EventType, clientID, streamID, reason string, cause error) {
	extras := map[string]any{
		"event_type": string(et),
		"reason":     reason,
	}
	if streamID != "" {
		extras["stream_id"] = streamID
	}
	audit.EmitDetached(ctx, t.audit, audit.Event{
		Name:     eventEnqueueFailed,
		Level:    audit.LevelError,
		Message:  "security event token not enqueued",
		ClientID: clientID,
		Extras:   extras,
		Cause:    cause,
	})
}
