package mesh

import (
	"container/heap"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// This file runs 300 nodes in one process with this package alone, a fake network
// and no real time. The only records are the wwap.node records of the nodes. It
// measures the text, and mainly one open point: whether a stored wwap.node record
// makes its issuer a candidate (Table.IntakeRecords).
//
// The short story takes a few seconds. MESH_SIM=long runs a long one
// for some minutes, with -timeout 60m.

const (
	simNodes    = 300
	simGroups   = 150   // address groups
	simStore    = 60    // records that an operator allows before the node narrows its region
	simRecord   = 11400 // bytes of a node record with its evidence (section 16)
	simNear     = 250   // bytes of one entry in near
	simReadBack = 3 * time.Hour
)

// simPaper is the wwap.node record of one node, as far as this package needs it.
type simPaper struct {
	Peer
	Revision uint64
}

type simNode struct {
	Peer
	net      *simNet
	ip       netip.Addr
	key      Region
	alive    bool
	side     int
	revision uint64 // the newest that it signed
	public   uint64 // the newest that another node holds. 0: its record does not exist for others yet

	table  *Table
	timer  Timer
	checks Checks
	covers *Covers

	store   map[string]simPaper // the records that it holds, by issuer
	log     []simPaper          // in the order in which it received them
	after   map[string]int      // how far it has copied the log of each contact
	copies  int                 // copies of its own record found at the last look
	backAt  time.Time           // last read-back
	backs   []time.Time         // covering nodes that returned its record
	changes int                 // changes of its region

	asks, actions, mostAsks int
	asked                   int // questions that it answered since the last measurement
	bytes                   int64
}

type simNet struct {
	rnd   *rand.Rand
	now   time.Time
	nodes []*simNode
	byID  map[string]*simNode
	queue simQueue
	split bool
	rules simRules
}

// simRules are the points in which the stories differ.
type simRules struct {
	name        string
	intake      bool // IntakeRecords
	cards       int  // cards of each node. One card names the first node, more name nodes that started earlier
	failedFirst bool // task 6 asks a contact whose last question failed before a random one
	storeHolds  bool // a node does not widen its region when it expects more records than its operator allows
}

type simTurn struct {
	at   time.Time
	node *simNode
}
type simQueue []simTurn

func (q simQueue) Len() int           { return len(q) }
func (q simQueue) Less(i, j int) bool { return q[i].at.Before(q[j].at) }
func (q simQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *simQueue) Push(x any)        { *q = append(*q, x.(simTurn)) }
func (q *simQueue) Pop() any {
	last := (*q)[len(*q)-1]
	*q = (*q)[:len(*q)-1]
	return last
}

func newSimNet(n int, rules simRules, seed uint64) *simNet {
	net := &simNet{rnd: rand.New(rand.NewPCG(seed, 7)), now: netAt(0), byID: map[string]*simNode{}, rules: rules}
	for i := range n {
		id := wwap.RawDigest(fmt.Appendf(nil, "node %d", i))
		raw, _ := digestBytes(id)
		g := net.rnd.IntN(simGroups)
		ip := netip.AddrFrom4([4]byte{byte(20 + g/100), byte(g % 100), byte(i / 250), byte(1 + i%250)})
		a := &simNode{net: net, ip: ip, key: OfKey(Key(raw)), side: i % 2, copies: -1,
			store: map[string]simPaper{}, after: map[string]int{}}
		region := FirstRegion(1, 0, net.rnd)
		a.Peer = Peer{id, []Address{{"https", "https://" + netip.AddrPortFrom(ip, 443).String()}}, &region}
		a.table = NewTable(id, "public", &region, net.rnd)
		a.table.IntakeRecords = rules.intake
		net.nodes, net.byID[id] = append(net.nodes, a), a
	}
	return net
}

// start switches node i on.
func (n *simNet) start(i int, at time.Time) {
	a := n.nodes[i]
	a.alive, a.covers, a.revision = true, NewCovers(a.Region, at), 1
	a.keep(simPaper{a.Peer, a.revision})
	for card := range min(n.rules.cards, i) {
		named := n.nodes[0]
		if card > 0 {
			named = n.nodes[n.rnd.IntN(i)]
		}
		a.table.Introduce(Peer{ID: named.ID, At: named.At}, fmt.Sprint("card ", card+1), at)
	}
	heap.Push(&n.queue, simTurn{at.Add(FirstAttemptWait(n.rnd)), a})
}

// run lets all timers go on for a while.
func (n *simNet) run(d time.Duration) {
	end := n.now.Add(d)
	for len(n.queue) > 0 && n.queue[0].at.Before(end) {
		turn := heap.Pop(&n.queue).(simTurn)
		n.now = turn.at
		if turn.node.alive {
			heap.Push(&n.queue, simTurn{n.now.Add(turn.node.act()), turn.node})
		}
	}
	n.now = end
}

// reach gives the other node when a question to it is answered.
func (n *simNet) reach(from *simNode, id string) *simNode {
	to := n.byID[id]
	if to == nil || !to.alive || n.split && to.side != from.side {
		return nil
	}
	to.asked++
	return to
}

// ---- what a node does ----

// act is one action of the timer of MSH-036, and gives the wait after it.
func (a *simNode) act() time.Duration {
	asks, moved, now := a.asks, a.bytes, a.net.now
	live := len(a.table.Live(now))
	work := map[int]bool{TaskPublish: a.copies < copiesWanted || now.Sub(a.backAt) >= simReadBack,
		TaskCopy: true, TaskCheck: a.Region.Bits > 0, TaskNear: true}
	switch a.timer.Next(work, live, a.net.rnd) {
	case TaskCandidate:
		if !a.tryCandidate() {
			a.tryFormer()
		}
	case TaskPublish:
		a.publish()
	case TaskCopy:
		a.copy()
	case TaskCheck:
		a.check()
	case TaskNear:
		if c, ok := a.someContact(); ok {
			a.ask(c.ID, nil)
		}
		if a.timer.Former {
			a.tryFormer()
		} else {
			a.tryCandidate()
		}
	}
	a.limitStore()
	a.actions++
	a.mostAsks = max(a.mostAsks, a.asks-asks)
	return Wait(live, a.bytes-moved, a.net.rnd)
}

// someContact is the contact of task 6.
func (a *simNode) someContact() (Contact, bool) {
	if a.net.rules.failedFirst {
		for _, c := range a.table.Contacts() {
			if len(c.Fails) > 0 && !a.net.now.Before(c.Retry) {
				return *c, true
			}
		}
	}
	return a.table.NextContact(a.net.now)
}

// ask asks a contact, takes its near, and sees its present node record.
func (a *simNode) ask(id string, region *Region) bool {
	b := a.net.reach(a, id)
	a.asks++
	if b == nil {
		a.table.Failed(id, a.net.now)
		return false
	}
	a.covers.Answered(a.net.now)
	a.table.Proven(b.contact(), a.net.now)
	a.name(b, b.table.Near(region, a.net.now))
	return true
}

func (a *simNode) name(by *simNode, near []Peer) {
	a.bytes += int64(simNear * len(near))
	for _, p := range near {
		a.table.IntroduceBy(by.ID, p, a.net.now)
	}
}

func (a *simNode) contact() Contact {
	return Contact{ID: a.ID, At: a.At, Region: a.Region, Used: a.At[0], IP: a.ip, PinMatched: true}
}

func (a *simNode) tryCandidate() bool {
	p, ok := a.table.NextCandidate(a.net.now)
	return ok && a.connect(p.ID)
}

func (a *simNode) tryFormer() {
	if c, ok := a.table.NextFormer(a.net.now); ok {
		a.connect(c.ID)
	}
}

// connect opens a connection to a node that is no contact. The host limit of
// MSH-028 holds until it has answered once.
func (a *simNode) connect(id string) bool {
	if a.table.Try(a.net.byID[id].ip, a.net.now) != nil {
		return false
	}
	return a.ask(id, nil)
}

// keep stores a record and makes its issuer a candidate when IntakeRecords is set.
func (a *simNode) keep(p simPaper) (kept bool) {
	if old, ok := a.store[p.ID]; ok && old.Revision >= p.Revision {
		return old.Revision == p.Revision
	}
	a.store[p.ID] = p
	a.log = append(a.log, p)
	return true
}

// publish looks up its own key, counts the copies and offers the record until 8
// nodes hold it (MSH-035).
func (a *simNode) publish() {
	l := NewLookup(a.ID, a.key, a.table.StartsFor(&a.key), a.table.Reference(), Goal{})
	holders := map[string]bool{}
	a.backs = nil
	for p, ok := l.Next(); ok; p, ok = l.Next() {
		b := a.question(p.ID)
		if b == nil {
			l.Silent(p.ID)
			continue
		}
		if b.store[a.ID].Revision == a.revision {
			holders[p.ID] = true
			if b.Region.Contains(a.key) { // a covering node, as section 2 defines it
				a.backs = append(a.backs, a.net.now)
			}
		}
		near := b.table.Near(&a.key, a.net.now)
		a.name(b, near)
		l.Answer(p.ID, b.covers.Covers(&a.key, a.net.now), nil, near, 0, 0)
	}
	a.copies, a.backAt = len(holders), a.net.now
	offers := l.Placing()
	for p, ok := offers.Next(); ok; p, ok = offers.Next() {
		b := a.net.byID[p.ID]
		if !holders[p.ID] {
			a.bytes += simRecord
			if !b.keep(simPaper{a.Peer, a.revision}) {
				continue
			}
			b.table.IntroduceRecord(a.Peer, nil, a.net.now) // a stranger put it
			a.copies++
		}
		offers.Kept(b.contact().Used.Address)
	}
	if a.copies > 0 {
		a.public = a.revision
	}
}

// question asks any node inside a lookup.
func (a *simNode) question(id string) *simNode {
	known, ip := a.table.Get(id) != nil, a.net.byID[id].ip
	if !known && a.table.Try(ip, a.net.now) != nil {
		return nil
	}
	a.asks++
	b := a.net.reach(a, id)
	switch {
	case b == nil && known:
		a.table.Failed(id, a.net.now)
	case b != nil && known:
		a.table.Answered(id, a.net.now)
		a.covers.Answered(a.net.now)
	case b != nil:
		a.table.Attempted(HostKey(ip), true, a.net.now)
	}
	return b
}

// copy takes what is new from one contact that covers the own region (task 2).
func (a *simNode) copy() {
	all := keep(a.table.Contacts(), func(c *Contact) bool {
		return c.Region.Contains(*a.Region) && !a.net.now.Before(c.Retry)
	})
	if len(all) == 0 {
		return
	}
	c := all[a.net.rnd.IntN(len(all))]
	b := a.net.reach(a, c.ID)
	if !a.ask(c.ID, a.Region) {
		return
	}
	from := a.table.Sources(b.ID)
	place := min(a.after[b.ID], len(b.log))
	for budget := ActionLimit(len(a.table.Live(a.net.now))); place < len(b.log) && budget >= simRecord; place++ {
		p := b.log[place]
		if b.store[p.ID].Revision != p.Revision || !a.Region.Contains(a.net.byID[p.ID].key) || a.store[p.ID].Revision >= p.Revision {
			continue
		}
		a.keep(p)
		a.table.IntroduceRecord(p.Peer, from, a.net.now)
		a.bytes, budget = a.bytes+simRecord, budget-simRecord
	}
	a.after[b.ID] = place
	if place == len(b.log) && b.covers.Covers(a.Region, a.net.now) {
		a.covers.Copied(b.ID, *a.Region)
	}
}

// check looks at one neighbour region (task 3, MSH-038).
func (a *simNode) check() {
	i, ok := a.checks.Next(a.Region.Bits)
	if !ok {
		return
	}
	n := a.Region.Neighbour(i)
	for _, c := range a.table.ToCheck(i, a.net.now) {
		a.ask(c.ID, &n)
	}
	if a.checks.Done(i, *a.Region, a.table.Contacts(), a.table.CandidatesIn(n)) && a.mayWiden(i) {
		a.move(a.Region.First(i))
	}
}

// mayWiden is the test of the store, or true when the rules leave it out.
func (a *simNode) mayWiden(bits int) bool {
	return !a.net.rules.storeHolds || MayWiden(len(a.store), a.Region.Bits, bits, simStore)
}

// limitStore narrows the region when the store holds more than its operator allows.
func (a *simNode) limitStore() {
	if len(a.store) <= simStore {
		return
	}
	if r, ok := Narrow(*a.Region, a.table.Contacts(), a.Region.Bits, a.net.rnd); ok {
		a.move(r)
	}
}

// move changes the own region and signs a new node record.
func (a *simNode) move(r Region) {
	a.changes++
	a.Region = &r
	a.revision++
	a.table.SetRegion(&r)
	a.covers.SetRegion(&r, a.net.now)
	a.after = map[string]int{}
	for id := range a.store {
		if !r.Contains(a.net.byID[id].key) {
			delete(a.store, id)
		}
	}
	a.log = slices.DeleteFunc(a.log, func(p simPaper) bool { return a.store[p.ID].Revision != p.Revision })
	a.keep(simPaper{a.Peer, a.revision})
	a.copies = 0 // publish at once
}

// ---- measuring ----

// probe is a lookup for the node record of target that leaves no trace.
func (n *simNet) probe(asker, target *simNode) (found bool, asked int) {
	l := NewLookup(asker.ID, target.key, asker.table.StartsFor(&target.key), asker.table.Reference(), Goal{Slot: true})
	for p, ok := l.Next(); ok; p, ok = l.Next() {
		b := n.reach(asker, p.ID)
		if b == nil {
			l.Silent(p.ID)
			continue
		}
		l.Answer(p.ID, b.covers.Covers(&target.key, n.now), nil, b.table.Near(&target.key, n.now), b.store[target.ID].Revision, 0)
	}
	_, _, asked, _ = l.Result()
	return target.public > 0 && l.Best() >= target.public, asked
}

type simReport struct {
	found, foundOther      float64 // part of the lookups that found the newest record that was published. Other: across the split
	asked, askedMost       float64
	contacts               [3]int  // least, median, most
	live, candidates       int     // medians
	dead                   float64 // part of all contacts that cannot be reached
	bits                   map[int]int
	full                   int // nodes that may answer with covers true for their whole region
	covering               int // the fewest living nodes whose region contains the key of a living node
	copies                 int // the fewest living nodes that hold the newest published record of a living node
	groups                 int // parts of the network that contacts connect
	states                 map[string]int
	asksPerAction, changes float64
	movers, mostChanges    int // nodes that changed their region at all, and most changes of one
	mostAsks, tableBytes   int
	knownBy, load          [2]int // median and most: nodes that have it as a contact, questions answered since the last measurement
}

func middleAndMost(list []int) [2]int {
	slices.Sort(list)
	return [2]int{list[len(list)/2], list[len(list)-1]}
}

func (n *simNet) living() []*simNode {
	return slices.DeleteFunc(slices.Clone(n.nodes), func(a *simNode) bool { return !a.alive })
}

func (n *simNet) measure(label string) simReport {
	r := simReport{bits: map[int]int{}, states: map[string]int{}, covering: simNodes, copies: simNodes}
	all := n.living()
	var load, knownBy []int
	in := map[string]int{}
	for _, a := range all {
		load, a.asked = append(load, a.asked), 0
		for _, c := range a.table.Contacts() {
			in[c.ID]++
		}
	}
	for _, a := range all {
		knownBy = append(knownBy, in[a.ID])
	}
	r.knownBy, r.load = middleAndMost(knownBy), middleAndMost(load)
	var contacts, live, candidates []int
	var same, other [2]float64
	var asks, actions, places float64
	for _, a := range all {
		asker := all[n.rnd.IntN(len(all))]
		found, asked := n.probe(asker, a)
		count := &same
		if asker.side != a.side {
			count = &other
		}
		if count[1]++; found {
			count[0]++
		}
		r.asked += float64(asked) / float64(len(all))
		r.askedMost = max(r.askedMost, float64(asked))

		contacts = append(contacts, len(a.table.Contacts()))
		live = append(live, len(a.table.Live(n.now)))
		for _, c := range a.table.Contacts() {
			if places++; n.reach(a, c.ID) == nil {
				r.dead++
			}
		}
		candidates = append(candidates, a.table.Candidates())
		r.bits[a.Region.Bits]++
		state, _ := StateOf(true, a.table.Contacts(), true, a.backs, n.now)
		r.states[state]++
		if a.covers.Covers(a.Region, n.now) {
			r.full++
		}
		covering, copies := 0, 0
		for _, b := range all {
			if b.Region.Contains(a.key) {
				covering++
			}
			if b != a && b.store[a.ID].Revision >= max(a.public, 1) {
				copies++
			}
		}
		r.covering, r.copies = min(r.covering, covering), min(r.copies, copies)
		asks, actions = asks+float64(a.asks), actions+float64(a.actions)
		r.changes += float64(a.changes) / float64(len(all))
		r.mostAsks = max(r.mostAsks, a.mostAsks)
		if a.changes > 0 {
			r.movers++
		}
		r.mostChanges = max(r.mostChanges, a.changes)
	}
	b, _ := json.Marshal(all[len(all)/2].table)
	r.tableBytes = len(b)
	slices.Sort(contacts)
	slices.Sort(live)
	slices.Sort(candidates)
	r.contacts = [3]int{contacts[0], contacts[len(contacts)/2], contacts[len(contacts)-1]}
	r.live, r.candidates = live[len(live)/2], candidates[len(candidates)/2]
	r.found = (same[0] + other[0]) / (same[1] + other[1])
	r.foundOther = other[0] / max(other[1], 1)
	r.asksPerAction = asks / max(actions, 1)
	r.groups = n.parts(all)
	r.dead /= max(places, 1)
	for _, a := range all {
		a.asked = 0 // the questions of the measurement do not count
	}
	fmt.Printf("%-30s found %5.1f%% (other side %5.1f%%) asked %4.1f most %2.0f | contacts %d/%d/%d live %d dead %.0f%% cand %d | bits %v changes %.1f (%d nodes, most %d) | full %d covering>=%d copies>=%d parts %d %v | asks/action %.1f most %d | known by %v answered %v\n",
		label, 100*r.found, 100*r.foundOther, r.asked, r.askedMost, r.contacts[0], r.contacts[1], r.contacts[2], r.live, 100*r.dead,
		r.candidates, r.bits, r.changes, r.movers, r.mostChanges, r.full, r.covering, r.copies, r.groups, r.states, r.asksPerAction, r.mostAsks, r.knownBy, r.load)
	return r
}

// parts counts the pieces of the network when each contact joins two nodes.
func (n *simNet) parts(all []*simNode) int {
	root := map[string]string{}
	var top func(id string) string
	top = func(id string) string {
		if root[id] == "" || root[id] == id {
			return id
		}
		root[id] = top(root[id])
		return root[id]
	}
	for _, a := range all {
		for _, c := range a.table.Contacts() {
			if n.reach(a, c.ID) != nil {
				root[top(a.ID)] = top(c.ID)
			}
		}
	}
	parts := 0
	for _, a := range all {
		if top(a.ID) == a.ID {
			parts++
		}
	}
	return parts
}

// simPlan has the hours at which a story is measured in each of its parts.
type simPlan struct {
	starts                         time.Duration // all nodes start within this time
	joining, split, healed, halved []float64
}

var (
	shortPlan = simPlan{10 * time.Minute, []float64{0.6}, []float64{0.25}, []float64{0.25}, []float64{0, 0.25}}
	longPlan  = simPlan{time.Hour, []float64{1, 3, 6, 26}, []float64{0, 6}, []float64{0, 1, 6}, []float64{0, 1, 3, 6, 12}}
)

// simLife is one story: everybody joins from its card, the network is
// split for some hours and heals, and then half of the nodes stop at once, with
// the first one among them.
func simLife(rules simRules, plan simPlan) map[string]simReport {
	n := newSimNet(simNodes, rules, 1)
	reports := map[string]simReport{}
	part := func(name string, hours []float64) {
		begin := n.now
		for _, h := range hours {
			n.run(begin.Add(time.Duration(h * float64(time.Hour))).Sub(n.now))
			label := fmt.Sprintf("%s %g h", name, h)
			reports[label] = n.measure(label)
			reports[name] = reports[label] // the last one of this part
		}
	}
	for i := range n.nodes {
		n.start(i, netAt(0).Add(time.Duration(i)*plan.starts/simNodes))
	}
	part("joining", plan.joining)
	n.split = true
	part("split", plan.split)
	n.split = false
	part("healed", plan.healed)
	n.nodes[0].alive = false
	for _, i := range n.rnd.Perm(simNodes - 1)[:simNodes/2-1] {
		n.nodes[i+1].alive = false
	}
	part("half stopped", plan.halved)
	return reports
}

func TestNetwork(t *testing.T) {
	stories := []simRules{{name: "literal", cards: 1}, {name: "intake", cards: 1, intake: true}}
	plan := shortPlan
	if os.Getenv("MESH_SIM") == "long" {
		plan = longPlan
		stories = append(stories, simRules{name: "literal-three-cards", cards: 3},
			simRules{name: "literal-three-cards-store-holds", cards: 3, storeHolds: true},
			simRules{name: "intake-failed-first", cards: 1, intake: true, failedFirst: true})
	}
	for _, rules := range stories {
		t.Run(rules.name, func(t *testing.T) {
			began := time.Now()
			fmt.Printf("--- %d nodes, %+v\n", simNodes, rules)
			checkStory(t, rules, simLife(rules, plan))
			fmt.Printf("--- %.1f s of real time\n", time.Since(began).Seconds())
		})
	}
}

// checkStory holds what was measured, so that a change of the code or of the text
// shows. With the literal text one card gives a star around the node that it names.
func checkStory(t *testing.T, rules simRules, r map[string]simReport) {
	if !rules.intake {
		if rules.cards == 1 && (r["joining"].contacts[2] > 1 || r["half stopped"].found > 0.05) {
			t.Error("the literal text now gives more than a star:", r["joining"].contacts, r["half stopped"].found)
		}
		return
	}
	for _, part := range []string{"joining", "healed", "half stopped"} {
		if got := r[part]; got.found < 0.95 || got.groups != 1 || got.covering < 1 {
			t.Errorf("%s: %.1f%% found, %d parts, %d covering nodes", part, 100*got.found, got.groups, got.covering)
		}
	}
	got, bits := r["joining"], 0
	for b := range got.bits {
		bits = max(bits, b)
	}
	if got.contacts[2] > ownPlaces+neighbourPlaces*bits+barePlaces || got.mostAsks > lookupAsked+checkAsks {
		t.Errorf("one node has %d contacts, one action asked %d nodes", got.contacts[2], got.mostAsks)
	}
}
