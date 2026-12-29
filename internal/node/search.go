package node

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// looking is a lookup of MSH-033 that can stop between two questions and go on later, because one action of the timer
// moves only so many bytes (MSH-036).
type looking struct {
	l              *mesh.Lookup
	target         mesh.Region
	types          []string
	goal           mesh.Goal
	readNames      func() int      // remaining change in the count after any reads by name
	bytes          int             // of records in each answer. 0 asks for names only
	asked, waiting map[string]bool // waiting: named, usable and not asked
	silent, hits   int
	took           time.Duration
	told           bool // the event is written
}

// lookingFor begins a lookup. The caller holds mu.
func (n *Node) lookingFor(key mesh.Key, types []string, goal mesh.Goal, bytes int) *looking {
	target := mesh.OfKey(key)
	return &looking{l: n.table.Lookup(target, goal), target: target, types: types, goal: goal, bytes: bytes, asked: map[string]bool{}, waiting: map[string]bool{}}
}

// visit gives the best revision and the change in the number of listings after this answer.
// enough ends the lookup early.
type visit func(p mesh.Peer, a *answer) (best uint64, found int, enough bool)

// lookup runs MSH-033 for one key from its begin to its end.
func (n *Node) lookup(ctx context.Context, key mesh.Key, types []string, goal mesh.Goal, readNames func() int, see visit) *mesh.Lookup {
	n.mu.Lock()
	k := n.lookingFor(key, types, goal, 262144)
	n.mu.Unlock()
	k.readNames = readNames
	if !n.look(ctx, k, see) {
		n.lookEnds(ctx, k, "stopped") // by the one who asked
	}
	return k.l
}

// look goes on with a lookup. It is false when the lookup has not ended, because the action has moved what it may or
// because the context ended.
//
// The text asks one node after the other. This client starts the next question when an answer takes longer than the
// hedge time, with at most one open question on each path, so that one silent node costs a moment and not ten seconds.
func (n *Node) look(ctx context.Context, k *looking, see visit) (over bool) {
	begin, load := time.Now(), purposeOf(ctx).load
	// A lookup can span several turns. Include the final turn before
	// writing the event, even when the caller has seen enough.
	var end string
	defer func() {
		k.took += time.Since(begin)
		if over {
			n.lookEnds(ctx, k, end)
		}
	}()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		p       mesh.Peer
		a       *answer
		refused bool
	}
	results := make(chan result, 8)
	open := map[string]bool{}
	hedge := time.Duration(n.cfg.Hedge) * time.Millisecond
	for {
		room, next := load.fits(int64(len(open)+1)*askSize), false
		if room {
			var p mesh.Peer
			if p, next = k.l.Next(); next {
				if k.asked[p.ID] { // the same lookup, another address (MSH-033)
					n.onceMore(p.ID)
				}
				open[p.ID], k.asked[p.ID] = true, true
				delete(k.waiting, p.ID)
				if !n.startTask(func() {
					region := shortened(k.target, p.Region)
					a, err := n.ask(ctx, p, question{region: &region, types: k.types, limit: 64, bytes: k.bytes})
					results <- result{p, a, isRefusal(err) && wwap.CodeOf(err) == wwap.NotWanted}
				}) {
					delete(open, p.ID)
					return false
				}
			}
		}
		if !next && len(open) == 0 {
			if room && k.readNames != nil {
				change := k.readNames()
				k.hits += change
				k.l.AddListings(change)
				if !k.l.Over() {
					continue
				}
			}
			return room
		}
		var late <-chan time.Time
		if room && !k.l.Over() && len(open) < 8 {
			late = time.After(hedge)
		}
		select {
		case r := <-results:
			delete(open, r.p.ID)
			if r.refused {
				k.l.Refused(r.p.ID)
				continue
			}
			if r.a == nil {
				k.l.Silent(r.p.ID)
				k.silent++
				continue
			}
			best, found, enough := see(r.p, r.a)
			k.hits += found
			k.l.Reached(r.p.ID, groupOf(r.a.used, r.a.reply))
			k.take(r.p.ID, r.a.Answer, best, found)
			for _, p := range r.a.Near[:min(len(r.a.Near), 16)] {
				if p.ID != n.self.ID && !k.asked[p.ID] && slices.ContainsFunc(p.At, k.l.Usable) {
					k.waiting[p.ID] = true
				}
			}
			if enough {
				end = "enough"
				return true
			}
		case <-late:
		case <-ctx.Done():
			for id := range open { // they count as asked when the lookup goes on
				k.l.Silent(id)
			}
			return false
		}
	}
}

// take records a checked answer. A node that leaves something out
// can still return useful records and name other nodes.
func (k *looking) take(id string, a *mesh.Answer, best uint64, found int) {
	if a.Found != nil {
		if _, present := a.Found.Map("extensions")["left-out/1"]; present {
			k.l.MarkLeftOut(id)
		}
	}
	k.l.Take(id, a.Covers, statedRegion(a.Found), a.Near, best, found)
}

// lookEnds writes how a lookup ended.
func (n *Node) lookEnds(ctx context.Context, k *looking, how string) {
	if k.told {
		return
	}
	k.told = true
	covering, _, _, _ := k.l.Result()
	found := k.l.Best() > 0 || k.hits > 0 || k.goal == (mesh.Goal{}) && covering > 0
	n.peaks.worst("lookup_requests", int64(len(k.asked)))
	n.lookedUp(purposeOf(ctx), k.target, k.l, cmp.Or(k.l.End(), how), found, k.silent, k.waiting, k.took)
}

// statedRegion is the region in an answer, or nil when that answer has none (MSH-033).
func statedRegion(f *wwap.Record) *mesh.Region {
	if f == nil {
		return nil
	}
	s, ok := f.Obj["region"].(string)
	if !ok {
		return nil
	}
	r, err := mesh.ParseRegion(s)
	if err != nil {
		return nil
	}
	return &r
}

// shortened is the region in a question: at most 8 bits more of the key than the
// region of the asked node has, when that region does not contain it (MSH-033).
func shortened(target mesh.Region, r *mesh.Region) mesh.Region {
	if r == nil {
		return target.First(8)
	}
	if r.Contains(target) {
		return target
	}
	return target.First(min(r.Bits+8, target.Bits))
}

// localAnswer asks the own store in the same way as a stranger would.
func (n *Node) localAnswer(key mesh.Key, types []string) (records []*wwap.Record, evidence obj) {
	region := mesh.OfKey(key)
	q, err := n.findRecord(question{region: &region, types: types, limit: 64, bytes: 1048576})
	if err != nil {
		return nil, nil
	}
	var with []obj
	var ev obj
	if foreign(n, "local/store", "store", nil, true, func() {
		_, with, ev, err = n.hold.Find(q, "", nil, false, n.clock.Now())
	}) || err != nil {
		return nil, nil
	}
	for _, o := range with {
		t, _ := o["type"].(string)
		if r, err := foreignCheck(n, "local/record", "store", o, t); err == nil {
			records = append(records, r)
		}
	}
	return records, ev
}

// ---- the search of the lab ----

// found is the answer to a search for a node by its lab name.
type found struct {
	Found   bool   `json:"found"`
	Reached bool   `json:"reached"`
	Addr    string `json:"addr"`
	Via     string `json:"via"`
	Ms      int64  `json:"ms"`
	Err     string `json:"err"`
	Asked   int    `json:"asked"`
	Report  string `json:"report"`
}

// search finds the current record of a node as a user would: the listing under its
// topic gives the identity, the id key gives the node record, and then the node
// itself has to answer over a new connection with the right key. A record that is
// out of date costs time but does not end the search.
//
// Anybody can use a topic, so a lab name proves nothing. want is the identity that
// the asker expects, or "" when it knows only the name.
func (n *Node) search(ctx context.Context, name, want string, onlyKnown, reach bool) (out found) {
	begin := time.Now()
	defer func() { out.Ms = time.Since(begin).Milliseconds() }()
	ctx, cancel := context.WithCancel(as(ctx, "search", "person"))
	defer cancel()
	topic := labTopic + name
	hits := make(chan hit, 64)
	seen := map[string]bool{}
	tries := 0
	// try tests a node record in the background. It is called from this goroutine only.
	try := func(r *wwap.Record, via string) {
		if r == nil || seen[r.Digest()] {
			return
		}
		seen[r.Digest()] = true
		if !out.Found {
			out.Found, out.Via = true, via
			if at, _ := locators(r); len(at) > 0 {
				out.Addr = trimScheme(at[0].Address)
			}
		}
		if reach {
			if n.startTask(func() { hits <- n.reach(ctx, r, via) }) {
				tries++
			}
		}
	}
	ids := map[string]bool{}
	var records []*wwap.Record
	if want != "" {
		ids[want] = true
	} else {
		records, _ = n.localAnswer(mesh.KeyOf("topic", topic), []string{"wwap.listing"})
	}
	for _, r := range records {
		for _, id := range r.Arr("nodes") {
			ids[id.(string)] = true
		}
	}
	for id := range ids {
		local, _ := n.localAnswer(mesh.KeyOf("id", id), []string{"wwap.node"})
		try(newest(local, "wwap.node", id), "store")
	}
	if onlyKnown || (!reach && out.Found) {
		if !out.Found {
			out.Err = "not in the own store"
		}
		return n.collect(ctx, out, hits, tries)
	}
	// The own store has the first word. The network is asked at the same moment
	// when the store knows nothing, and otherwise after a short while.
	if tries > 0 {
		select {
		case h := <-hits:
			tries--
			if h.ok {
				return h.into(out)
			}
		case <-time.After(time.Duration(n.cfg.Hedge) * time.Millisecond):
		case <-ctx.Done():
			return n.collect(ctx, out, hits, tries)
		}
	}
	records2 := make(chan *wwap.Record, 256)
	ended := make(chan *mesh.Lookup, 1)
	if !n.startTask(func() { ended <- n.searchNetwork(ctx, topic, ids, records2) }) {
		ended <- nil
	}
	for {
		select {
		case r := <-records2:
			try(r, "lookup")
		case h := <-hits:
			tries--
			if h.ok {
				return h.into(out)
			}
			out.Err = h.err
		case l := <-ended:
			for len(records2) > 0 {
				try(<-records2, "lookup")
			}
			if l != nil {
				_, _, out.Asked, _ = l.Result()
				out.Report = notFound(l)
			}
			return n.collect(ctx, out, hits, tries)
		case <-ctx.Done():
			out.Err = "timeout"
			return out
		}
	}
}

// searchNetwork looks for the listing and then for the node records of the nodes
// that it names. Every node that knew the listing is asked for the id key in the
// same lookup, because the first starts are the same contacts.
func (n *Node) searchNetwork(ctx context.Context, topic string, known map[string]bool, out chan<- *wwap.Record) (last *mesh.Lookup) {
	ids := map[string]bool{}
	for id := range known {
		ids[id] = true
	}
	if len(ids) == 0 {
		last = n.lookup(ctx, mesh.KeyOf("topic", topic), []string{"wwap.listing"}, mesh.Goal{Wanted: 1}, nil, func(_ mesh.Peer, a *answer) (uint64, int, bool) {
			for _, r := range a.Records {
				if r.Type == "wwap.listing" && r.Obj["withdrawn"] != true && slices.Contains(r.Arr("topics"), any(topic)) {
					for _, id := range r.Arr("nodes") {
						ids[id.(string)] = true
					}
				}
			}
			return 0, len(ids), len(ids) > 0 // the node itself has to prove who it is
		})
	}
	for id := range ids {
		last = n.lookup(ctx, mesh.KeyOf("id", id), []string{"wwap.node"}, mesh.Goal{Slot: true}, nil, func(_ mesh.Peer, a *answer) (uint64, int, bool) {
			r := newest(a.Records, "wwap.node", id)
			if r == nil {
				return 0, 0, false
			}
			select {
			case out <- r:
			default:
			}
			return revisionOf(r), 0, false
		})
	}
	return last
}

func (n *Node) collect(ctx context.Context, out found, hits <-chan hit, tries int) found {
	for ; tries > 0; tries-- {
		select {
		case h := <-hits:
			if h.ok {
				return h.into(out)
			}
			out.Err = h.err
		case <-ctx.Done():
			out.Err = "timeout"
			return out
		}
	}
	return out
}

type hit struct {
	ok             bool
	addr, via, err string
}

func (h hit) into(out found) found {
	out.Found, out.Reached, out.Addr, out.Via, out.Err = true, true, h.addr, h.via, ""
	return out
}

// pause is the wait after failed attempts that a person asked for.
type pause struct {
	fails int
	next  time.Time
}

// askedMay is a remedy that the text does not have, switched on with -attempts asked:
// an attempt of a search that a person asked for follows the row "Retry of a contact" of
// MSH-028, also when the host never answered. By the letter one refused connection
// makes a node unreachable for 600 s, and three make it so for a day.
func (n *Node) askedMay(a mesh.Address) bool {
	if !n.rules.asked {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return !n.clock.Now().Before(n.asked[a.Address].next)
}

func (n *Node) askedDone(a mesh.Address, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err == nil || len(n.asked) > 4096 {
		delete(n.asked, a.Address)
		return
	}
	p := n.asked[a.Address]
	p.fails++
	p.next = n.clock.Now().Add(mesh.RetryWait(p.fails, n.rnd))
	n.asked[a.Address] = p
}

// reach opens a new connection to the node of a record, requires one of its pins
// and asks a question, so that the right identity has answered now.
func (n *Node) reach(ctx context.Context, r *wwap.Record, via string) hit {
	at, pins := locators(r)
	id, last := r.Str("issuer"), errNoAddress
	n.waitForNames(ctx, at)
	for _, a := range at {
		if len(pins[a.Address]) == 0 {
			continue
		}
		ctx, att, ok := n.mayTry(ctx, a, id, n.askedMay(a))
		if !ok {
			continue
		}
		got, err := n.askAt(ctx, a, pins[a.Address], id, question{limit: 1}, true)
		n.askedDone(a, err)
		if err != nil {
			if n.table.Now {
				if busy, ok := isBusy(err); ok {
					n.busyAttempt(att, retrySeconds(busy))
				} else {
					n.tried(att)
				}
			} else {
				n.tried(att)
			}
			last = err
			continue
		}
		n.answered(att, id)
		n.mu.Lock()
		known := n.table.Get(id) != nil
		n.mu.Unlock()
		if known {
			n.up(id)
		}
		_ = got
		return hit{ok: true, addr: trimScheme(a.Address), via: via}
	}
	return hit{err: last.Error()}
}

// notFound is the only thing that software may say about a search without a result
// (MSH-034). It never says that something does not exist.
func notFound(l *mesh.Lookup) string {
	nodes, groups, _, _ := l.Result()
	others := l.Others()
	if nodes+others == 0 {
		return "no answer"
	}
	return fmt.Sprintf("not found by %d nodes in %d address groups, nor by %d others. %d of them left something out by choice",
		nodes, groups, others, l.LeaveOut())
}

func trimScheme(a string) string {
	if len(a) > 8 && a[:8] == "https://" {
		return a[8:]
	}
	return a
}
