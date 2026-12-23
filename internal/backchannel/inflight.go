package backchannel

import "sync"

// inflight counts running work and lets a caller wait for none to be left.
// A [sync.WaitGroup] cannot do this here: it panics when work is added
// while a Wait that saw zero is still returning, and a drain never stops
// new fan-outs from being admitted. The zero value is ready to use.
type inflight struct {
	mu   sync.Mutex
	n    int
	zero chan struct{} // closed when n returns to 0; nil while n is 0
}

func (f *inflight) add() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n == 0 {
		f.zero = make(chan struct{})
	}
	f.n++
}

func (f *inflight) done() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n--
	if f.n == 0 {
		close(f.zero)
		f.zero = nil
	}
}

// idle returns a channel that is closed once no work is running.
func (f *inflight) idle() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n == 0 {
		idle := make(chan struct{})
		close(idle)
		return idle
	}
	return f.zero
}
