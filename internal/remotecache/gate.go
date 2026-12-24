package remotecache

import (
	"context"
	"errors"
	"strconv"
	"sync"

	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/op/store"
)

// DefaultMaxInflight bounds the number of distinct remote URL loads that may be
// in flight across every client-controlled URL resolver in this process. The
// gate fails closed when saturated; callers can retry without turning a burst
// of client-supplied URLs into an unbounded socket/goroutine fanout.
const DefaultMaxInflight = 64

// UnregisteredMaxInflight bounds the loads that clients known only from
// their metadata document can hold at once: the documents, and every URL a
// document names. Anyone can publish a document, so half of the ceiling
// always stays open to registered clients.
const UnregisteredMaxInflight = DefaultMaxInflight / 2

// ErrOverloaded identifies a refusal caused by the in-flight URL-load bound.
// It is local capacity pressure, not an upstream failure, so callers must not
// negative-cache it.
var ErrOverloaded = errors.New("remotecache: URL-load capacity exhausted")

// IsLocalFault reports whether a load failed on the OP's side: no slot was
// free, or the embedder's transport or clock panicked. Every other failure is
// that of the remote host or of its document.
func IsLocalFault(err error) bool {
	return errors.Is(err, ErrOverloaded) || errors.Is(err, panicsafe.ErrPanic)
}

// processLoadSlots is the process-wide hard ceiling every [LoadGate] draws
// from. The local groups provide tighter local budgets while this channel
// keeps independently configured resolvers from exceeding the safe process
// default in aggregate.
//
//nolint:gochecknoglobals // one process-wide capacity gate is the contract.
var (
	processLoadSlots = make(chan struct{}, DefaultMaxInflight)
	loadGroupsMu     sync.Mutex
	loadGroups       = map[int]chan struct{}{}
	unregisteredGate = LoadGate{group: make(chan struct{}, UnregisteredMaxInflight), name: "unregistered"}
)

// LoadGate is a local in-flight budget inside the process-wide ceiling. The
// zero value is not usable; obtain one from [SharedLoadGate] or
// [UnregisteredLoadGate].
type LoadGate struct {
	group chan struct{}
	name  string
}

// SharedLoadGate returns the gate for limit concurrent loads. Gates asked for
// with the same limit share one budget. A non-positive limit, or one above
// [DefaultMaxInflight], selects [DefaultMaxInflight]. No limit selects the
// [UnregisteredLoadGate] budget.
func SharedLoadGate(limit int) LoadGate {
	if limit <= 0 || limit > DefaultMaxInflight {
		limit = DefaultMaxInflight
	}
	loadGroupsMu.Lock()
	defer loadGroupsMu.Unlock()
	group := loadGroups[limit]
	if group == nil {
		group = make(chan struct{}, limit)
		loadGroups[limit] = group
	}
	return LoadGate{group: group, name: strconv.Itoa(limit)}
}

// UnregisteredLoadGate returns the one budget, [UnregisteredMaxInflight]
// wide, of clients known only from their metadata document.
func UnregisteredLoadGate() LoadGate { return unregisteredGate }

// ClientLoadGate returns the gate for loading a URL client names. Clients
// known only from their metadata document share [UnregisteredLoadGate]; every
// other client gets fallback.
func ClientLoadGate(client *store.Client, fallback LoadGate) LoadGate {
	if client != nil && client.Source == store.ClientSourceMetadataDocument {
		return UnregisteredLoadGate()
	}
	return fallback
}

// lane names g's budget in a [Cache] flight key.
func (g LoadGate) lane() string { return g.name }

// Acquire takes one slot from both the process-wide ceiling and g's group. It
// never blocks: when either is saturated it returns [ErrOverloaded] rather than
// queuing goroutines behind a semaphore. The release function returns both
// slots and must be called exactly once.
func (g LoadGate) Acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case processLoadSlots <- struct{}{}:
	default:
		return nil, ErrOverloaded
	}
	select {
	case g.group <- struct{}{}:
		return func() {
			<-g.group
			<-processLoadSlots
		}, nil
	default:
		<-processLoadSlots
		return nil, ErrOverloaded
	}
}
