package node

import (
	"sync"
	"time"
)

// peaks keeps the worst values that the fault lab asks for. A new worst value is
// one event "most", so the lab can also see when it happened.
type peaks struct {
	mu      sync.Mutex
	log     func(ev string, more obj)
	dials   []time.Time
	accepts []time.Time
	failed  map[string][]time.Time // attempts to an address that never answered, for one day
	proven  map[string]bool
	most    map[string]int64
}

func newPeaks(log func(string, obj)) *peaks {
	return &peaks{log: log, failed: map[string][]time.Time{}, proven: map[string]bool{}, most: map[string]int64{}}
}

func within(list []time.Time, now time.Time, d time.Duration) []time.Time {
	i := 0
	for i < len(list) && now.Sub(list[i]) >= d {
		i++
	}
	return append(list[i:], now)
}

// raise is called with the lock held.
func (p *peaks) raise(what string, n int64, more obj) {
	if n <= p.most[what] {
		return
	}
	p.most[what] = n
	more["what"], more["n"] = what, n
	p.log("most", more)
}

func (p *peaks) dial(address string) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dials = within(p.dials, now, 10*time.Second)
	p.raise("dials_per_10s", int64(len(p.dials)), obj{})
	if p.proven[address] || len(p.failed) > 20000 {
		return
	}
	p.failed[address] = within(p.failed[address], now, 24*time.Hour)
	p.raise("dials_per_unproven_address_24h", int64(len(p.failed[address])), obj{"addr": address})
}

func (p *peaks) answered(address string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.proven) < 20000 {
		p.proven[address] = true
	}
	delete(p.failed, address)
}

func (p *peaks) accepted() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.accepts = within(p.accepts, time.Now(), time.Second)
	p.raise("accepts_per_s", int64(len(p.accepts)), obj{})
}

func (p *peaks) worst(what string, n int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.raise(what, n, obj{})
}
