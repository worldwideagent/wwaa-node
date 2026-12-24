package node

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// This file is for the pass marks of the fault lab. It looks at what the node sends, returns and keeps, and remembers
// for itself what the store and the table must know, so that a mistake in them shows here. It changes nothing.

// checks are the names of these events. The event `start` lists them, because no event means "it never happened" only
// for a program that would write it.
var labChecks = []string{"returned_withdrawn", "near_unheard", "private_sent", "attempt_silent_ms", "ended_early"}

const saidAgain = 5 * time.Second // of real time, before the same thing is written again

type outside struct {
	mu    sync.Mutex
	taken map[string]withdrawal           // slot: the newest withdrawal that this node has verified
	seen  uint64                          // number of withdrawals until now
	heard map[string]time.Time            // node: when it last answered
	gave  map[string]map[string]time.Time // slot, revision: when an answer last had it, since the start
	said  map[string]time.Time
}

type withdrawal struct{ revision, number uint64 }

// moment is what was known when the store and the table gave an answer. What arrives while the answer is on its way is no mistake.
type moment struct {
	now  time.Time
	seen uint64
}

func newOutside() *outside {
	return &outside{taken: map[string]withdrawal{}, heard: map[string]time.Time{}, gave: map[string]map[string]time.Time{}, said: map[string]time.Time{}}
}

// withdrawn notes a record with `withdrawn` true that the store has taken.
func (o *outside) withdrawn(r *wwap.Record) {
	slot, rev := mesh.SlotOf(r), revisionOf(r)
	o.mu.Lock()
	defer o.mu.Unlock()
	if slot != "" && rev > o.taken[slot].revision {
		o.seen++
		o.taken[slot] = withdrawal{rev, o.seen}
	}
}

// answered notes that a node has answered. The caller holds the lock under which the table learns it.
func (o *outside) answered(id string, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.heard[id] = now
}

func (o *outside) moment(now time.Time) moment {
	o.mu.Lock()
	defer o.mu.Unlock()
	return moment{now, o.seen}
}

// again tells whether something may be written now. The caller holds mu.
func (o *outside) again(what string) bool {
	if at, ok := o.said[what]; ok && time.Since(at) < saidAgain || len(o.said) > 10000 {
		return false
	}
	o.said[what] = time.Now()
	return true
}

// returned looks at an answer as it leaves the node (MSH-006, MSH-020).
func (n *Node) returned(found obj, with []obj, at moment) {
	o := n.outside
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, m := range with {
		t, _ := m["type"].(string)
		if t != "wwap.node" && t != "wwap.listing" && t != "wwap.feed" && t != "wwap.sealing-key" { // these have a slot and `revision`
			continue
		}
		r := &wwap.Record{Type: t, Obj: m}
		slot, rev := mesh.SlotOf(r), revisionOf(r)
		if o.gave[slot] == nil {
			o.gave[slot] = map[string]time.Time{}
		}
		o.gave[slot][r.Str("revision")] = at.now
		if w := o.taken[slot]; w.number > 0 && w.number <= at.seen && rev < w.revision && o.again("old "+slot) {
			n.log("returned_withdrawn", obj{"id": r.Str("issuer"), "type": t, "slot": slotName(r), "revision": r.Str("revision"), "withdrawn": w.revision})
		}
	}
	near, _ := found["near"].([]any)
	for _, x := range near {
		p, _ := x.(obj)
		id, _ := p["id"].(string)
		last, ok := o.heard[id]
		if since := at.now.Sub(last); (!ok || since > 24*time.Hour) && o.again("near "+id) {
			more := obj{"id": id, "hours": nil}
			if ok {
				more["hours"] = since.Hours()
			}
			n.log("near_unheard", more)
		}
	}
}

// givenOf tells for /held when an answer last had each revision of this slot.
func (o *outside) givenOf(slot string) map[string]string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := map[string]string{}
	for rev, at := range o.gave[slot] {
		out[rev] = at.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	return out
}

// verifier checks held records once more, with an own store for each identity. It gives "ok" or the code of the refusal.
type verifier struct {
	n     *Node
	now   time.Time
	known map[string]*wwap.Store
	wrong map[string]string
}

func (v *verifier) check(r *wwap.Record) string {
	id := wwap.SignerOf(r)
	s := v.known[id]
	if s == nil {
		s = wwap.NewStore(Policy())
		all := func() obj {
			v.n.mu.Lock()
			defer v.n.mu.Unlock()
			return v.n.hold.EvidenceFor(id)
		}()
		e, err := wwap.ParseEvidence(all)
		if err == nil {
			err = s.Merge(e, v.now)
		}
		if err != nil {
			v.wrong[id] = wwap.CodeOf(err)
		}
		v.known[id] = s // only now, because reading the evidence can panic
	}
	if code := v.wrong[id]; code != "" {
		return code
	}
	if _, err := s.VerifyRecord(r, v.now); err != nil {
		return wwap.CodeOf(err)
	}
	return "ok"
}

// ---- what is sent (MSH-026) ----

var openRecords = map[string]bool{"wwap.identity": true, "wwap.delegation": true, "wwap.revocation": true, "wwap.node": true, "wwap.listing": true,
	"wwap.feed": true, "wwap.held": true, "wwap.notice": true, "wwap.witness": true, "wwap.sealing-key": true}

// privateIn names what is private in the body of a question: a question with a signature, a record that is not one of
// the public ones of MSH-016, and a parcel without `seal`.
func privateIn(body obj) (out []string) {
	if q, _ := body["record"].(obj); q != nil {
		signed, _ := q["signatures"].([]any)
		if q["issuer"] != nil || len(signed) > 0 {
			out = append(out, "a signed question")
		}
	}
	list, _ := body["records"].([]any)
	for _, x := range list {
		m, _ := x.(obj)
		if t, _ := m["type"].(string); t == "wwap.parcel" && m["seal"] == nil {
			out = append(out, "a parcel without seal")
		} else if t != "wwap.parcel" && !openRecords[t] {
			out = append(out, t)
		}
	}
	return out
}

// sending is called with each body before it is sent. Without pins nothing was compared with the TLS key.
func (c *Client) sending(base string, pins []string, body obj) {
	if len(pins) > 0 {
		return
	}
	for _, what := range privateIn(body) {
		c.peaks.note("private_sent", obj{"address": base, "what": what})
	}
}

// ---- silence of the other side (MSH-028, "End of an attempt") ----

// line is one client connection. It measures how long somebody waited on it for a byte: during the handshake, and
// while a question is open. The time between two questions does not count.
type line struct {
	counted
	peaks     *peaks
	slot      *dialSlot
	closeSlot bool
	tor       bool
	mu        sync.Mutex
	last      time.Time // the last byte of the other side, or the start of the wait
	bytes     int64
	open      int
}

func (l *line) Read(b []byte) (int, error) {
	wait := silence + 50*time.Second
	if l.tor {
		wait = onion.IdleTimeout + 50*time.Second
	}
	_ = l.Conn.SetReadDeadline(time.Now().Add(wait))
	k, err := l.Conn.Read(b)
	l.n.BytesIn.Add(int64(k))
	if k > 0 {
		l.slot.onByte()
		l.mu.Lock()
		l.measure()
		l.bytes += int64(k)
		l.mu.Unlock()
	}
	return k, err
}

func (l *line) Write(b []byte) (int, error) {
	wait := silence
	if l.tor {
		wait = onion.IdleTimeout
	}
	_ = l.Conn.SetWriteDeadline(time.Now().Add(wait))
	k, err := l.Conn.Write(b)
	l.n.BytesOut.Add(int64(k))
	return k, err
}

func (l *line) Close() error {
	l.mu.Lock()
	l.measure()
	l.open = 0
	l.mu.Unlock()
	if l.closeSlot {
		l.slot.release()
	}
	return l.counted.Close()
}

// measure ends one silence. The caller holds mu.
func (l *line) measure() {
	now := time.Now()
	if l.open > 0 {
		l.peaks.worst("attempt_silent_ms", now.Sub(l.last).Milliseconds())
	}
	l.last = now
}

func (l *line) wait() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open++; l.open == 1 {
		l.last = time.Now()
	}
}

func (l *line) done() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.measure(); l.open > 0 {
		l.open--
	}
}

// early writes that this node ends a wait although bytes came a moment ago.
func (l *line) early(what string) {
	limit := silence
	if l.tor {
		limit = onion.IdleTimeout
	}
	l.mu.Lock()
	since, some := time.Since(l.last), l.bytes > 0 && l.open > 0
	l.mu.Unlock()
	if some && since < limit-50*time.Millisecond {
		l.peaks.note("ended_early", obj{"address": l.RemoteAddr().String(), "what": what, "silent_ms": since.Milliseconds()})
	}
}

// note writes an event of the client.
func (p *peaks) note(ev string, more obj) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log(ev, more)
}

type lineKey struct{}

// lineTo notes a new connection for the question that opened it. The handshake is the first wait.
func (c *Client) lineTo(ctx context.Context, k net.Conn, slot *dialSlot, closeSlot bool) net.Conn {
	l := &line{counted: counted{k, c.n}, peaks: c.peaks, slot: slot, closeSlot: closeSlot, tor: purposeOf(ctx).tor, last: time.Now(), open: 1}
	if p, _ := ctx.Value(lineKey{}).(*atomic.Pointer[line]); p != nil {
		p.Store(l)
		return l
	}
	l.open = 0
	return l
}

// watchLine follows the connection of one question. early is called when the node ends the question by itself, and
// done when it is over.
func watchLine(ctx context.Context) (_ context.Context, early, done func()) {
	var fresh, used atomic.Pointer[line]
	ctx = context.WithValue(ctx, lineKey{}, &fresh)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if l := fresh.Load(); l != nil {
				var late net.Error
				if err != nil && errors.As(err, &late) && late.Timeout() {
					l.early("handshake")
				}
				l.done()
			}
		},
		GotConn: func(i httptrace.GotConnInfo) {
			if t, ok := i.Conn.(*tls.Conn); ok {
				if l, ok := t.NetConn().(*line); ok {
					l.wait()
					if old := used.Swap(l); old != nil { // the question goes on with another connection
						old.done()
					}
				}
			}
		},
	})
	return ctx, func() {
			if l := used.Load(); l != nil {
				l.early("question")
			}
		}, func() {
			if l := used.Swap(nil); l != nil {
				l.done()
			}
		}
}

// rememberOutside takes what the store and the last state file know, once at the start.
func (n *Node) rememberOutside(heard map[string]time.Time, now time.Time) {
	for _, h := range n.hold.Records(now) {
		if b, ok := n.hold.Get(h.Name); ok {
			if r, err := foreignRecord(n, "outside/store", "store", b, ""); err == nil && r.Obj["withdrawn"] == true {
				n.outside.withdrawn(r)
			}
		}
	}
	for id, at := range heard {
		n.outside.heard[id] = at
	}
	if heard == nil { // a state file of an older program: it does not say when, so nothing is claimed about these nodes
		for _, c := range n.table.Contacts() {
			n.outside.heard[c.ID] = now
		}
	}
}

// heardUntil gives what has to survive a restart.
func (o *outside) heardUntil(now time.Time) map[string]time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := map[string]time.Time{}
	for id, at := range o.heard {
		if now.Sub(at) < 72*time.Hour {
			out[id] = at
		} else if now.Sub(at) > 90*24*time.Hour {
			delete(o.heard, id)
		}
	}
	return out
}
