package node

import (
	"context"
	"errors"
	"maps"
	"math"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// purpose says for what and by whose wish a connection is opened. It travels in the context, so that the event of
// an attempt can name it.
type purpose struct {
	why, by string     // by: timer, person, hand or card
	ip      netip.Addr // the address behind the name in the locator that is used now
	allowed *allowed   // the permission for one attempt
	load    *load      // of the background action, or nil
	room    int64      // the most that this answer needs, 0 when it is an object, which is always sent whole
	relay   *route     // the way to a node behind a relay, or nil
}

// allowed is the moment at which the limit for a host was asked. It counts for one connection only.
type allowed struct {
	at   time.Time
	used atomic.Bool
}

type purposeKey struct{}

func purposeOf(ctx context.Context) purpose {
	p, _ := ctx.Value(purposeKey{}).(purpose)
	return p
}

func withPurpose(ctx context.Context, p purpose) context.Context {
	return context.WithValue(ctx, purposeKey{}, p)
}

// as names the purpose of everything that is done with the context. A background action keeps its count.
func as(ctx context.Context, why, by string) context.Context {
	p := purposeOf(ctx)
	p.why, p.by = why, by
	return withPurpose(ctx, p)
}

// hostLog has the attempts to one host for the events of the lab. The limit itself is in the table (mesh.Hosts).
type hostLog struct {
	Node bool        `json:"node,omitempty"` // it has answered as a node, so the limit has ended
	At   []time.Time `json:"at,omitempty"`   // attempts before that, of the last 24 hours
}

const hostLogs = 8192 // hosts that are remembered for the events

// opening counts and writes one connection attempt (MSH-028), and the first one after the start.
func (n *Node) opening(ctx context.Context, ip netip.Addr, waited time.Duration) (ended func()) {
	host := mesh.HostKey(ip)
	if n.table != nil && n.table.Now {
		host = mesh.HostSpan(ip)
	}
	p, open := purposeOf(ctx), n.open.Add(1)
	if p.by == "" {
		p.by = "timer" // everything that the node does by itself
	}
	n.mu.Lock()
	at := n.clock.Now()
	if p.allowed != nil && p.allowed.used.CompareAndSwap(false, true) {
		at = p.allowed.at // the wait for one of the 8 places is no part of the distance between two attempts
	}
	day, gap := 0, any(nil)
	if p.why != relayWhy { // others decide how often an own relay is called, so that list would grow
		day, gap = n.countAttempt(host, at)
	}
	n.mu.Unlock()
	if n.dialed.CompareAndSwap(false, true) {
		n.log("first_attempt", obj{"after_start_ms": n.clock.Forward().Milliseconds()})
	}
	n.log("attempt", obj{"host": host, "n24": day, "gap_s": gap, "open": open, "why": p.why, "by": p.by, "waited_for_name_ms": waited.Milliseconds()})
	return func() { n.open.Add(-1) }
}

// countAttempt gives the number of attempts to a host in 24 hours, with this one, and the seconds since the last one,
// or null. For a host that has answered as a node there is no limit, and the number is 0.
func (n *Node) countAttempt(host string, at time.Time) (day int, gap any) {
	h := n.hosts[host]
	if h == nil {
		if len(n.hosts) >= hostLogs {
			n.pruneHosts(at, true)
		}
		h = &hostLog{}
		n.hosts[host] = h
	}
	if h.Node {
		return 0, nil
	}
	h.fresh(at)
	if k := len(h.At); k > 0 {
		gap = at.Sub(h.At[k-1]).Seconds()
	}
	h.At = append(h.At, at)
	n.changed.Store(true) // the limit holds over a restart, so an attempt is stored at once
	return len(h.At), gap
}

// fresh forgets what is older than 24 hours. An instant ahead of the clock counts as now, as in mesh.Hosts.
func (h *hostLog) fresh(now time.Time) {
	var kept []time.Time
	for _, t := range h.At {
		if t.After(now) {
			t = now
		}
		if now.Sub(t) < 24*time.Hour {
			kept = append(kept, t)
		}
	}
	h.At = kept
}

// pruneHosts forgets the hosts without an attempt in the last 24 hours. When the list is full, those of nodes go too.
func (n *Node) pruneHosts(now time.Time, full bool) {
	maps.DeleteFunc(n.hosts, func(_ string, h *hostLog) bool {
		h.fresh(now)
		return h.Node && full || !h.Node && len(h.At) == 0
	})
}

// nodeAt notes that a node has answered at a host. Under table.Now it records the
// proved identity at addr so the host limit ends only for that node at that address.
// The caller holds mu.
func (n *Node) nodeAt(host, addr, id string, now time.Time) {
	if n.table.Now {
		n.table.ProvedKeyAt(host, addr, id, now)
	} else {
		n.table.Attempted(host, true, now)
	}
	if h := n.hosts[host]; h == nil || !h.Node {
		if n.table.Now {
			if n.hosts[host] == nil {
				n.hosts[host] = &hostLog{}
			}
			return
		}
		n.hosts[host] = &hostLog{Node: true}
	}
}

// load counts what one background action moves: the bodies of its questions and of the answers to them, and
// nothing that others ask at the same time (MSH-036).
type load struct {
	limit          int64 // what the action may move, 0 without a limit
	meet           bool  // this is the first publish after the first contact: it offers the record before its lookup
	bytes, largest atomic.Int64
	region         atomic.Int64 // the i of the N(i) that was checked, or -1
}

// askSize is kept free for one question that asks for no records, and for its answer. Such an answer names 16 nodes and
// up to 64 records, and has about 5,000 bytes in the lab.
const askSize = 8192

// errLimit ends what an action does when it has moved what it may. Nobody has failed.
var errLimit = errors.New("this action has moved what it may")

func newLoad(limit int64) *load {
	l := &load{limit: limit}
	l.region.Store(-1)
	return l
}

// left is what the action may still move.
func (l *load) left() int64 {
	if l == nil || l.limit == 0 {
		return math.MaxInt64
	}
	return l.limit - l.bytes.Load()
}

// fits tells whether so many more bytes stay within the limit.
func (l *load) fits(size int64) bool { return size <= l.left() }

// whole is the same for one object, or one record with its evidence, which is always sent whole. As the first thing of
// an action it may go above the limit, but never on top of others.
func (l *load) whole(size int64) bool { return l.fits(size) || l != nil && l.bytes.Load() == 0 }

func (l *load) add(k int) {
	if l != nil {
		l.bytes.Add(int64(k))
	}
}

// one notes the size of something that is always sent whole: an object, or a record with its evidence.
func (l *load) one(size int) {
	for l != nil {
		if was := l.largest.Load(); int64(size) <= was || l.largest.CompareAndSwap(was, int64(size)) {
			return
		}
	}
}

// answer notes the largest record with its evidence in an answer.
func (l *load) answer(a *mesh.Answer) {
	if l == nil {
		return
	}
	evidence := map[string]int{}
	for _, list := range a.Evidence {
		items, _ := list.([]any)
		for _, x := range items {
			if m, ok := x.(obj); ok {
				evidence[identityIn(m)] += sizeOf(m)
			}
		}
	}
	for _, r := range a.Records {
		l.one(sizeOf(r.Obj) + evidence[r.Str("issuer")])
	}
}

func sizeOf(o obj) int { b, _ := wwap.Canonical(o); return len(b) }

// identityIn names the identity of an evidence record. The first identity record is its own name.
func identityIn(m obj) string {
	id, _ := m["identity"].(string)
	if id == "" {
		id, _ = wwap.RecordDigest(m)
	}
	return id
}
