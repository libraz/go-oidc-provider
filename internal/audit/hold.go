package audit

import "context"

// Hold returns an [Emitter] that keeps what it is given, and the function that
// passes it on to e in the order it came. It serves one goroutine, for the
// time that e, which may use the database, must not be called. release may be
// called more than once.
func Hold(e Emitter) (held Emitter, release func()) {
	h := &heldEmitter{next: OrDiscard(e)}
	return h, func() {
		kept := h.kept
		h.kept = nil
		for _, pass := range kept {
			pass()
		}
	}
}

type heldEmitter struct {
	next Emitter
	kept []func()
}

// Emit implements [Emitter]. The context may end before the event is passed on.
func (h *heldEmitter) Emit(ctx context.Context, ev Event) {
	h.add(func() { EmitDetached(ctx, h.next, ev) })
}

func (h *heldEmitter) add(pass func()) { h.kept = append(h.kept, pass) }
