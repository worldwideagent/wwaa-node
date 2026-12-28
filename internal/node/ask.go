package node

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// question is what a caller wants to know. It becomes an anonymous wwap.find.
type question struct {
	region       *mesh.Region
	types        []string
	after        string
	afterBinding string
	limit, bytes int
	sign         bool
}

func (n *Node) findRecord(q question) (*wwap.Record, error) {
	o := obj{"type": "wwap.find", "version": int64(1), "issuer": nil, "audience": nil, "mesh": n.cfg.Mesh, "region": nil, "types": []any{},
		"after": nil, "limit": int64(max(q.limit, 1)), "bytes": int64(q.bytes), "wait": int64(0), "sign": q.sign,
		"nonce": hexRandom(16), "issued_at": wwap.FormatInstant(n.clock.Now())}
	if q.region != nil {
		o["region"] = q.region.String()
	}
	if q.after != "" {
		o["after"] = q.after
	}
	types := slices.Clone(q.types)
	slices.Sort(types)
	for _, t := range types {
		o["types"] = append(o["types"].([]any), t)
	}
	return wwap.CheckRecord(o, "wwap.find")
}

var errNoAddress = errors.New("no address that can be used now")

// answer is one checked answer with the facts about its connection.
type answer struct {
	*mesh.Answer
	used mesh.Address
	*reply
}

// askAt asks one address. expect is the identity that has to answer, or "" when
// nobody knows it yet. Then the issuer of the answer is only a hint.
func (n *Node) askAt(ctx context.Context, a mesh.Address, pins []string, expect string, q question, fresh bool) (*answer, error) {
	rec, err := n.findRecord(q)
	if err != nil {
		return nil, err
	}
	if a.Binding == onion.GroupName {
		current := false
		if pins, current = n.currentTorPins(expect, a.Address); !current {
			return nil, onion.ErrNotCurrent
		}
		said := purposeOf(ctx)
		said.node, said.host, said.tor = expect, torHost(a), true
		ctx = withPurpose(ctx, said)
	}
	c := n.client
	if fresh {
		c = c.fresh()
		defer c.close()
	}
	said := purposeOf(ctx)
	if said.room = askSize + int64(q.bytes); q.sign {
		said.room += wwap.MaxPutBytes // the evidence for the signature of the answer does not count in bytes (MSH-018)
	}
	ctx = withPurpose(ctx, said)
	body, r, err := c.call(ctx, a.Address, "/wwap/v1/mesh/find", pins, obj{"record": rec.Obj, "evidence": emptyEvidence()}, 0)
	if err != nil {
		return nil, err
	}
	if expect == "" {
		f, _ := body["record"].(obj)
		expect, _ = f["issuer"].(string)
	}
	got, err := n.checkForeignAnswer(rec, expect, body, r.body, group(a, r.ip))
	if err != nil {
		return nil, err
	}
	purposeOf(ctx).load.answer(got)
	return &answer{got, a, r}, nil
}

func (n *Node) checkForeignAnswer(q *wwap.Record, expect string, body obj, raw []byte, from string) (got *mesh.Answer, err error) {
	if foreign(n, "find/answer", from, raw, true, func() { got, err = mesh.CheckAnswer(q, expect, body, n.hold, n.clock.Now()) }) {
		err = wwap.Refuse(wwap.Malformed, "the answer panicked its reader")
	}
	return
}

// tryAttempt tracks one connection attempt permitted by mayTry.
type tryAttempt struct {
	host string
	addr string
	node string
	open bool // counted as an open attempt in table.hosts under table.Now
}

// mayTry applies the limit of MSH-028 for hosts that never answered as a node. The host
// is the address behind the name, and an address whose name is not known now is passed
// over. Under the older rule, while the first attempt to a host is open, others wait for
// its result instead of being refused. Under table.Now, up to 4 attempts may be open at
// once at one host and each address has its own 600 s spacing. free leaves the limit out:
// for an address that a person gave, a contact at its proven address, and -attempts asked.
func (n *Node) mayTry(ctx context.Context, a mesh.Address, id string, free bool) (_ context.Context, att tryAttempt, ok bool) {
	if ctx.Err() != nil {
		return ctx, tryAttempt{}, false
	}
	select {
	case <-n.ready: // MSH-028: no attempt at all before the first one after a start
	case <-ctx.Done():
		return ctx, tryAttempt{}, false
	}
	if err := n.waitAttemptGate(ctx); err != nil {
		return ctx, tryAttempt{}, false
	}
	p := purposeOf(ctx)
	p.node = id
	if a.Binding == "tor" {
		if !n.torUsable(a) {
			return ctx, tryAttempt{}, false
		}
		p.host, p.tor = torHost(a), true
	} else if p.ip, _ = n.locate(a); !p.ip.IsValid() {
		return ctx, tryAttempt{}, false
	}
	if n.table.Now {
		host := p.host
		if host == "" {
			host = mesh.HostSpan(p.ip)
		}
		n.mu.Lock()
		now := n.clock.Now()
		var counted bool
		if free {
			ok = true
		} else {
			ok, counted = n.table.BeginAttempt(host, a.Address, id, now)
			if counted {
				n.changed.Store(true)
			}
		}
		n.mu.Unlock()
		p.allowed = &allowed{at: now}
		return withPurpose(ctx, p), tryAttempt{host: host, addr: a.Address, node: id, open: counted}, ok
	}
	host := p.host
	if host == "" {
		host = mesh.HostKey(p.ip)
	}
	for {
		n.mu.Lock()
		first, now := n.trying[host], n.clock.Now()
		if first == nil {
			ok = free || n.table.MayAttempt(host, now)
			if h := n.hosts[host]; ok {
				n.table.Attempted(host, false, now)
				if h == nil || !h.Node {
					n.trying[host] = make(chan struct{})
				}
			}
			n.mu.Unlock()
			p.allowed = &allowed{at: now}
			return withPurpose(ctx, p), tryAttempt{host: host, addr: a.Address, node: id}, ok
		}
		n.mu.Unlock()
		select {
		case <-first:
		case <-ctx.Done():
			return ctx, tryAttempt{host: host, addr: a.Address, node: id}, false
		}
	}
}

// waitAttemptGate waits out the randomized delay after a network return (MSH-028).
func (n *Node) waitAttemptGate(ctx context.Context) error {
	for {
		n.mu.Lock()
		wait := n.attemptAfter - n.clock.Forward()
		n.mu.Unlock()
		if wait <= 0 {
			return nil
		}
		t := time.NewTimer(n.clock.Real(wait))
		select {
		case <-t.C:
			return nil
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		}
	}
}

// waitForNames waits for a lookup when the node knows no address of the list without
// one. It is called only where nobody else is held up by that (MSH-028).
func (n *Node) waitForNames(ctx context.Context, id string, at []mesh.Address) {
	if open := n.naming(id, at); open != nil {
		select {
		case <-open:
		case <-ctx.Done():
		}
	}
}

// tried ends an attempt that mayTry allowed without proving or BUSY: under table.Now
// it frees the open slot while keeping the failed attempt in the 24-hour count.
func (n *Node) tried(att tryAttempt) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.table.Now {
		if att.open {
			n.table.FailedKey(att.host, att.addr, att.node)
		}
		return
	}
	if c := n.trying[att.host]; c != nil {
		close(c)
		delete(n.trying, att.host)
	}
}

// replied ends an attempt after a well-formed answer. Under table.Now it proves the node only over a pin, or when the
// answer is signed. Any other answer is a failed attempt (MSH-028): otherwise somebody could name one victim, which runs
// a node, under many invented identities, and the attempts at it would have no limit.
func (n *Node) replied(att tryAttempt, id string, pins []string, found *wwap.Record) {
	if !n.table.Now || len(pins) > 0 || found != nil && len(found.Arr("signatures")) > 0 {
		n.answered(att, id)
		return
	}
	n.tried(att)
}

// cancelAttempt ends an open attempt without counting it as a failure or a proof.
func (n *Node) cancelAttempt(att tryAttempt) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.table.Now {
		if att.open {
			n.table.CancelAttemptKey(att.host, att.addr, att.node)
		}
		return
	}
	if c := n.trying[att.host]; c != nil {
		close(c)
		delete(n.trying, att.host)
	}
}

// busyAttempt ends an open attempt that received BUSY (not a failed attempt, MSH-028).
func (n *Node) busyAttempt(att tryAttempt, retry *int64) [2]int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.table.AnswersBusyAt(att.host, att.addr, att.node, retry)
}

func retrySeconds(busy *refusal) *int64 {
	if busy.after > 0 {
		s := int64(busy.after / time.Second)
		return &s
	}
	return nil
}

// answered notes that a node has proved itself at a host, ending the limit for it.
func (n *Node) answered(att tryAttempt, id string) {
	n.mu.Lock()
	now := n.clock.Now()
	if n.table.Now && att.open && att.node != id {
		n.table.CancelAttemptKey(att.host, att.addr, att.node)
	}
	n.nodeAt(att.host, att.addr, id, now)
	if !n.table.Now {
		if c := n.trying[att.host]; c != nil {
			close(c)
			delete(n.trying, att.host)
		}
	}
	n.mu.Unlock()
}

func (n *Node) pinsOf(id, address string) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if i := n.info[id]; i != nil {
		return i.Pins[address]
	}
	return nil
}

// ask asks a node at the first of its addresses that answers, and keeps the state
// of a contact up to date. A failed question counts once, whatever the reason.
//
// A node that did not answer, or answered BUSY, is left alone until its wait is over
// (MSH-028, "Retry of a contact"), and while one question to it is open and silent, no second one is
// sent. The question runs to its own end also when the caller has what it wanted, so
// that a silent node is noticed and not asked again by the next search.
func (n *Node) ask(ctx context.Context, p mesh.Peer, q question) (*answer, error) {
	if !n.mayAsk(p.ID) {
		return nil, errWaiting
	}
	type result struct {
		a   *answer
		err error
	}
	done := make(chan result, 1)
	if !n.startTask(func() {
		a, err := n.askNow(withPurpose(n.ctx, purposeOf(ctx)), p, q)
		n.asking(p.ID, err)
		done <- result{a, err}
	}) {
		n.asking(p.ID, errClosing)
		return nil, errClosing
	}
	select {
	case r := <-done:
		return r.a, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

var errWaiting = errors.New("this node did not answer a moment ago")

// quiet is what is known about the silence of one node.
type quiet struct {
	open  int       // questions without an answer yet
	since time.Time // start of the oldest of them, on the clock of the machine
	fails int
	next  time.Time // no question before this
}

// heardFrom ends the waits for a host from which a connection came (MSH-028): a node
// that asks us is there again, so the rest of the time makes no sense.
func (n *Node) heardFrom(host string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	first := n.reached.IsZero()
	n.reached = n.clock.Now()
	n.changed.Store(true)
	if first {
		n.startTask(func() { n.log("reached", nil) })
	}
	if ip, err := netip.ParseAddr(host); err == nil && n.table.Now {
		host = mesh.HostSpan(ip)
	}
	same := func(ip netip.Addr) bool {
		if n.table.Now {
			return mesh.HostSpan(ip) == host
		}
		return mesh.HostKey(ip) == host
	}
	for id, s := range n.silent {
		if c := n.table.Get(id); c != nil && !s.next.IsZero() && c.IP.IsValid() && same(c.IP) {
			s.next = time.Time{}
		}
	}
	for a, h := range n.hands {
		if h.ID == "" && !h.Next.IsZero() {
			if ip, _ := n.locate(handAddress(a)); ip.IsValid() && same(ip) {
				h.Next = time.Time{}
			}
		}
	}
	n.table.Heard(host, n.clock.Now())
}

// onceMore lets this lookup ask a silent node at an address that was not tried
// (MSH-033). The wait of MSH-028 still applies to every other question.
func (n *Node) onceMore(id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if s := n.silent[id]; s != nil && s.open == 0 {
		s.next = time.Time{}
	}
}

// waits tells whether a node must not be asked yet.
func (n *Node) waits(id string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.silent[id]
	return s != nil && n.clock.Now().Before(s.next)
}

// busyFor notes that a node answered BUSY. It is an answer, so nothing has failed
// (MSH-032), but the node is left alone as after a failure, and at least as long as it
// said (WIR-046).
func (n *Node) busyFor(id string, err error) {
	busy, ok := isBusy(err)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.silent[id]
	if s == nil {
		s = &quiet{}
		n.silent[id] = s
	}
	s.fails++
	s.next = n.clock.Now().Add(max(mesh.RetryWait(s.fails, n.rnd), busy.after))
	n.table.WaitUntil(id, s.next)
}

const slow = time.Second // an open question this old counts as silent

func (n *Node) mayAsk(id string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.silent[id]
	if s == nil {
		s = &quiet{}
		n.silent[id] = s
	}
	if n.clock.Now().Before(s.next) || s.open > 0 && time.Since(s.since) > slow {
		return false
	}
	if s.open == 0 {
		s.since = time.Now()
	}
	s.open++
	return true
}

// asking ends a question that mayAsk allowed.
func (n *Node) asking(id string, err error) {
	n.busyFor(id, err)
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.silent[id]
	if s == nil {
		return
	}
	s.open--
	switch {
	case err == nil:
		s.fails, s.next, s.since = 0, time.Time{}, time.Now()
	case isRefusal(err) || errors.Is(err, errNoAddress) || errors.Is(err, errLimit) || n.ctx.Err() != nil:
	default:
		s.fails++
		s.next = n.clock.Now().Add(mesh.RetryWait(s.fails, n.rnd))
		if c := n.table.Get(id); c != nil && !c.Retry.IsZero() {
			s.next = c.Retry
		}
	}
	if s.open == 0 && s.fails == 0 {
		delete(n.silent, id)
	}
}

func (n *Node) askNow(ctx context.Context, p mesh.Peer, q question) (*answer, error) {
	err := errNoAddress
	wantSign := q.sign
	n.waitForNames(ctx, p.ID, p.At)
	for i, a := range p.At {
		free := false
		if n.table.Now {
			n.mu.Lock()
			if c := n.table.Get(p.ID); c != nil && c.Used == a {
				free = true
			}
			n.mu.Unlock()
		}
		attemptCtx, att, ok := n.mayTry(ctx, a, p.ID, free)
		if !ok {
			continue
		}
		pins := n.pinsOf(p.ID, a.Address)
		if a.Binding == onion.GroupName {
			var current bool
			if pins, current = n.currentTorPins(p.ID, a.Address); !current {
				n.cancelAttempt(att)
				continue
			}
		}
		var got *answer
		q.sign = wantSign || att.open && len(pins) == 0 // without a pin only a signature proves the node (MSH-026)
		before := err
		attemptCtx, cancel := n.torTime(attemptCtx, p.ID, p.At, i)
		after := q.after
		if q.afterBinding != a.Binding && (q.afterBinding != "" || a.Binding == onion.GroupName) {
			q.after = ""
		}
		got, err = n.askAt(attemptCtx, a, pins, p.ID, q, false)
		q.after = after
		cancel()
		if err == nil {
			n.replied(att, p.ID, pins, got.Found)
			n.up(p.ID)
			n.learn(p.ID, got, len(pins) > 0 || len(got.Found.Arr("signatures")) > 0)
			return got, nil
		}
		if skippedTor(err) {
			err = before
			n.cancelAttempt(att)
			continue
		}
		if n.table.Now {
			if busy, ok := isBusy(err); ok {
				n.busyAttempt(att, retrySeconds(busy))
			} else {
				n.tried(att)
			}
		} else {
			n.tried(att)
		}
		if isRefusal(err) || errors.Is(err, errLimit) { // neither is a failed question (MSH-032)
			if n.table.Now && isRefusal(err) {
				n.mu.Lock()
				n.table.Code(p.ID)
				n.mu.Unlock()
			}
			return nil, err
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err != errNoAddress && !errors.Is(ctx.Err(), context.Canceled) {
		n.down(p.ID)
	}
	return nil, err
}

// learn takes the nodes named in `near` as candidates (MSH-025, MSH-032), and
// notes the difference between the clocks (MSH-031). sure is true when a pin or a signature shows that this node gave
// the answer. Only then does it say in which region the contact is.
func (n *Node) learn(id string, a *answer, sure bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock.Now()
	for _, p := range a.Near {
		n.table.IntroduceBy(id, p, now)
	}
	if sure {
		n.movedTo(id, statedRegion(a.Found), now)
	}
	if i := n.info[id]; i != nil {
		i.Away = now.Sub(a.Found.Time("as_of"))
		n.guard.Heard(id, a.Found.Time("as_of"), now, n.clock.Forward())
	}
}

// movedTo gives a contact the region that it states now. The region that loses it gets its check sooner (MSH-036).
func (n *Node) movedTo(id string, r *mesh.Region, now time.Time) {
	var before *mesh.Region
	if c := n.table.Get(id); c != nil {
		before = c.Region
	}
	n.places("region", id, now, func() {
		if !n.table.States(id, r) {
			return
		}
		n.changed.Store(true)
		if c := n.table.Get(id); c == nil || !n.table.SameList(c.Region, before) {
			n.regions.Lost(before, n.table.Own())
		}
	})
}

// prove is MSH-026 for a node whose identity is known, from a card, from `near` or
// as a hint. It connects without a pin, asks for the id key, checks the records,
// and only then compares the key of the connection in use. When only names are known,
// the proof goes on by itself after the lookup, so that the caller can try others.
func (n *Node) prove(ctx context.Context, p mesh.Peer, source string) error {
	if n.naming(p.ID, p.At) != nil {
		n.startTask(func() {
			ctx := withPurpose(n.working, purposeOf(ctx))
			n.waitForNames(ctx, p.ID, p.At)
			n.report("name", n.proveNow(ctx, p, source))
		})
		return nil
	}
	return n.proveNow(ctx, p, source)
}

func (n *Node) proveNow(ctx context.Context, p mesh.Peer, source string) error {
	err := errNoAddress
	for i, a := range p.At {
		n.mu.Lock()
		given := n.table.FromPerson(p.ID, a, n.clock.Now())
		n.mu.Unlock()
		attemptCtx, att, ok := n.mayTry(ctx, a, p.ID, given)
		if !ok {
			continue
		}
		attemptCtx, cancel := n.torTime(attemptCtx, p.ID, p.At, i)
		err = n.proveAt(attemptCtx, a, p.ID, source, att)
		cancel()
		if err == nil {
			if !n.table.Now {
				n.tried(att)
			}
			return nil
		}
		if skippedTor(err) {
			n.cancelAttempt(att)
			continue
		}
		if n.table.Now {
			if busy, ok := isBusy(err); ok {
				retry := retrySeconds(busy)
				n.mu.Lock()
				now := n.clock.Now()
				span := n.table.AnswersBusyAt(att.host, att.addr, att.node, retry)
				wait := time.Duration(span[1]) * time.Second
				if retry == nil && span[1] > 0 {
					wait = time.Duration(n.rnd.Int64N(span[1]+1)) * time.Second
				}
				n.table.Keep(p.ID, now.Add(wait))
				n.mu.Unlock()
				return err
			}
		}
		n.tried(att)
		if ctx.Err() != nil {
			break
		}
	}
	if n.table.Now {
		n.mu.Lock()
		n.table.Forget(p.ID)
		n.mu.Unlock()
	}
	return err
}

func (n *Node) proveAt(ctx context.Context, a mesh.Address, id, source string, att tryAttempt) error {
	if slotOf(ctx) == nil {
		var release func()
		ctx, release = n.client.withAttempt(ctx)
		defer release()
	}
	key := mesh.OfKey(mesh.KeyOf("id", id))
	most := int(max(min(purposeOf(ctx).load.left()-askSize, 262144), 0))
	got, err := n.askAt(ctx, a, nil, id, question{region: &key, types: []string{"wwap.listing", "wwap.node"}, limit: 16, bytes: most}, false)
	if err != nil {
		return err
	}
	rec := newest(got.Records, "wwap.node", id)
	if rec == nil && len(got.Missing) > 0 { // one record with its evidence is always sent whole (MSH-036)
		if got, err = n.askAt(ctx, a, nil, id, question{region: &key, types: []string{"wwap.node"}, limit: 1, bytes: 1048576}, false); err != nil {
			return err
		}
		rec = newest(got.Records, "wwap.node", id)
	}
	if rec == nil {
		return wwap.Refuse(wwap.EvidenceMissing, "the node did not return its own record")
	}
	if rec.Str("mesh") != n.cfg.Mesh {
		return wwap.Refuse(wwap.NotWanted, "another mesh")
	}
	at, pins := locators(rec)
	used, err := listed(at, a, got.ip)
	if err != nil {
		return err
	}
	want := pins[used.Address]
	matched := len(want) > 0
	if matched && !slices.Contains(want, got.pin) {
		return wwap.Refuse(wwap.BindingMismatch, "the TLS key matches no pin")
	}
	if used.Binding == onion.GroupName && n.cfg.Mesh == "public" && !matched {
		return onion.ErrPinRequired
	}
	proofAtt := att
	if !matched { // no pins: a signature over a fresh nonce
		signedCtx, freshConn := ctx, false
		if n.table.Now {
			if ip2, _ := n.locate(a); ip2.IsValid() {
				if host2 := mesh.HostSpan(ip2); host2 != att.host {
					// At another host the signed question is an attempt of its own (MSH-028).
					n.mu.Lock()
					now := n.clock.Now()
					ok, startedNew := n.table.AsksSignedKey(host2, a.Address, id, now)
					if startedNew {
						n.changed.Store(true)
					}
					n.mu.Unlock()
					if !ok {
						return wwap.Refuse(wwap.Busy, "too many attempts to this host")
					}
					p2 := purposeOf(ctx)
					p2.ip = ip2
					p2.allowed = &allowed{at: now}
					// It has a place of its own, and the first one goes back before, so that no attempt waits with a place.
					slotOf(ctx).release()
					var end func()
					signedCtx, end = n.client.withAttempt(withPurpose(ctx, p2))
					defer end()
					freshConn = true
					proofAtt = tryAttempt{host: host2, addr: a.Address, node: id, open: startedNew}
				}
			}
		}
		signed, err := n.askAt(signedCtx, a, nil, id, question{sign: true, limit: 1}, freshConn)
		if err != nil {
			if proofAtt.host != att.host {
				n.tried(att)
				if busy, ok := isBusy(err); ok {
					n.busyAttempt(proofAtt, retrySeconds(busy))
					return wwap.Refuse(wwap.Busy, "the other host is busy")
				}
				n.tried(proofAtt)
			}
			return err
		}
		if len(signed.Found.Arr("signatures")) == 0 {
			if proofAtt.host != att.host {
				n.tried(proofAtt)
			}
			return wwap.Refuse(wwap.SignatureInvalid, "the answer is not signed")
		}
		got.Found = signed.Found // what the first answer said about the node itself is not proved
		if proofAtt.host != att.host {
			// The first host did not prove id; the second host did.
			n.tried(att)
			got.ip = signed.ip
		}
	}
	n.proven(rec, at, pins, used, got, matched, source, proofAtt)
	return nil
}

// proven gives the node its place and offers its records to the own store.
func (n *Node) proven(rec *wwap.Record, at []mesh.Address, pins map[string][]string, used mesh.Address, got *answer, matched bool, source string, att tryAttempt) {
	id := rec.Str("issuer")
	var region *mesh.Region
	if s := rec.Str("region"); s != "" {
		if r, err := mesh.ParseRegion(s); err == nil {
			region = &r
		}
	}
	revision, _ := strconv.ParseUint(rec.Str("revision"), 10, 64)
	n.mu.Lock()
	now := n.clock.Now()
	if n.table.Now && att.open && att.node != id {
		n.table.CancelAttemptKey(att.host, att.addr, att.node)
	}
	n.nodeAt(att.host, att.addr, id, now)
	i := n.info[id]
	if i == nil {
		i = &info{Since: now}
		n.info[id] = i
	}
	i.Pins, i.Revision, i.Away = pins, revision, now.Sub(got.Found.Time("as_of"))
	i.At, i.Expires = slices.Clone(at), rec.Time("expires_at")
	n.guard.Heard(id, got.Found.Time("as_of"), now, n.clock.Forward())
	if name := labName(got.Records, id); name != "" {
		i.Name = name
	}
	c := mesh.Contact{ID: id, At: at, Region: region, Used: used, IP: got.ip, PinMatched: matched, Unlisted: rec.Obj["listed"] == false}
	if source != "" {
		c.Sources = []string{source}
	}
	var placed bool
	n.places("proven", id, now, func() { placed = n.table.Proven(c, now) })
	n.outside.answered(id, now)
	sources, name := n.table.Sources(id), i.Name
	n.mu.Unlock()
	n.offerLocked(got.Records, got.Evidence, group(used, got.ip), sources, now)
	n.up(id)
	n.learn(id, got, true)
	n.log("proven", obj{"peer": name, "id": id, "address": used.Address, "placed": placed, "pin": matched})
	n.publishSoon()
}

func group(a mesh.Address, ip netip.Addr) string { return mesh.Group(a.Binding, a.Address, ip) }

// offerLocked gives checked records to the own store, which decides what it keeps.
// sources are those of the contact that returned them. It returns the number of records
// that are new there.
func (n *Node) offerLocked(records []*wwap.Record, evidence obj, from string, sources []string, now time.Time) int {
	kept, _ := n.offerWithStatus(records, evidence, from, sources, now)
	return kept
}

// A refusal that points at a known revision may still have advanced the
// mark. Other refusals include a failed write after an in-memory change.
func (n *Node) offerWithStatus(records []*wwap.Record, evidence obj, from string, sources []string, now time.Time) (kept int, refused bool) {
	for len(records) > 0 {
		part := records[:min(len(records), 16)]
		records = records[len(part):]
		p := mesh.Put{Evidence: evidence}
		for _, r := range part {
			p.Records = append(p.Records, r.Obj)
		}
		var results []mesh.Result
		if foreign(n, "answer/offer", from, nil, true, func() {
			now = n.clock.Now() // the lock was free since the last part
			results = n.hold.Offer(p, from, now)
		}) {
			results = mesh.RefusePut(p)
		}
		refused = refused || slices.ContainsFunc(results, func(r mesh.Result) bool {
			return r.Status == "refused" && r.Known == nil
		})
		kept += n.applyResults(results, from, sources, nil, now)
	}
	return kept, refused
}

// arrivedLocked looks at a record that is new in the own store.
func (n *Node) arrivedLocked(r *wwap.Record, from string, now time.Time) {
	n.newRecordArrived()
	if r.Obj["withdrawn"] == true {
		if i := n.info[r.Str("issuer")]; i != nil {
			i.At, i.Expires = nil, time.Time{}
		}
		n.outside.withdrawn(r)
		n.log("withdrawal_seen", obj{"id": r.Str("issuer"), "revision": r.Str("revision"), "from": from})
	}
}

// nameIssuer makes the issuer of a verified node record a candidate, whether the record is
// new here or not (MSH-028, with -intake record). It has the sources of the contact that
// returned or offered the record, and none when somebody else did.
func (n *Node) nameIssuer(r *wwap.Record, sources []string, fromGroup string, now time.Time) {
	if r.Type == "wwap.node" && r.Obj["withdrawn"] != true && r.Str("issuer") != n.self.ID {
		at, _ := locators(r)
		if n.table.Now && len(at) == 0 {
			return // MSH-028: a verified node record with an address
		}
		p := mesh.Peer{ID: r.Str("issuer"), At: at}
		if reg, err := mesh.ParseRegion(r.Str("region")); err == nil {
			p.Region = &reg
		}
		if n.table.Now {
			g := ""
			if len(sources) == 0 {
				g = fromGroup
			}
			n.table.IntroduceRecordFrom(p, sources, g, now)
			return
		}
		n.table.IntroduceRecord(p, sources, now)
	}
}

func handAddress(hostport string) mesh.Address {
	return mesh.Address{Binding: "https", Address: httpsAddress(hostport)}
}

// proveHand finds out who answers at an address that the operator typed in, takes
// the issuer as a hint, and then proves it. Each such address is one source.
func (n *Node) proveHand(ctx context.Context, hostport string) error {
	a, ctx := handAddress(hostport), as(ctx, "hand", "hand")
	n.mu.Lock()
	h := n.hands[hostport]
	if h.busy {
		n.mu.Unlock()
		return nil
	}
	h.busy, h.Tries, h.Tried = true, h.Tries+1, n.clock.Now()
	h.Next = h.Tried.Add(mesh.RetryWait(h.Tries, n.rnd))
	given := h.given(h.Tried)
	n.changed.Store(true)
	n.mu.Unlock()
	defer func() { n.mu.Lock(); h.busy = false; n.mu.Unlock() }()
	ctx, att, ok := n.mayTry(ctx, a, "", given)
	if !ok {
		return errNoAddress
	}
	ctx, release := n.client.withAttempt(ctx)
	defer release()
	got, err := n.askAt(ctx, a, nil, "", question{limit: 1}, false)
	if err != nil {
		if n.table.Now {
			if busy, ok := isBusy(err); ok {
				n.busyAttempt(att, retrySeconds(busy))
				return err
			}
		}
		n.tried(att)
		return err
	}
	if !n.table.Now {
		n.answered(att, "")
	}
	id := got.Found.Str("issuer")
	if id == n.self.ID {
		n.tried(att)
		return wwap.Refuse(wwap.NotWanted, "this is the node itself")
	}
	n.mu.Lock()
	h.ID = id
	n.table.Introduce(mesh.Peer{ID: id, At: []mesh.Address{a}}, "hand "+hostport, n.clock.Now())
	n.mu.Unlock()
	err = n.proveAt(ctx, a, id, "hand "+hostport, att)
	if err != nil {
		if n.table.Now {
			if busy, ok := isBusy(err); ok {
				n.busyAttempt(att, retrySeconds(busy))
				return err
			}
		}
		n.tried(att)
		return err
	}
	if !n.table.Now {
		n.tried(att)
	}
	return nil
}

// ---- reading records ----

// newest gives the record of a type and issuer with the highest revision.
func newest(records []*wwap.Record, recordType, issuer string) *wwap.Record {
	var best *wwap.Record
	for _, r := range records {
		if r.Type == recordType && r.Str("issuer") == issuer && (best == nil || revisionOf(r) > revisionOf(best)) {
			best = r
		}
	}
	if best != nil && best.Obj["withdrawn"] == true {
		return nil
	}
	return best
}

func revisionOf(r *wwap.Record) uint64 {
	v, _ := strconv.ParseUint(r.Str("revision"), 10, 64)
	return v
}

// locators gives the addresses of a node record and the pins of each.
func locators(r *wwap.Record) (at []mesh.Address, pins map[string][]string) {
	pins = map[string][]string{}
	for _, v := range r.Arr("at") {
		m, _ := v.(obj)
		b, _ := m["binding"].(string)
		a, _ := m["address"].(string)
		at = append(at, mesh.Address{Binding: b, Address: a})
		list, _ := m["pins"].([]any)
		for _, p := range list {
			pins[a] = append(pins[a], p.(string))
		}
		if pins[a] == nil {
			pins[a] = []string{}
		}
	}
	return at, pins
}

const labTopic = "/lab/"

// labName reads the name of a node in the lab from its listing.
func labName(records []*wwap.Record, id string) string {
	for _, r := range records {
		if r.Type != "wwap.listing" || r.Str("issuer") != id {
			continue
		}
		for _, t := range r.Arr("topics") {
			if s, _ := t.(string); len(s) > len(labTopic) && s[:len(labTopic)] == labTopic {
				return s[len(labTopic):]
			}
		}
	}
	return ""
}
