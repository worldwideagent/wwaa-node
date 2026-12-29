package mesh

import (
	"cmp"
	"net/netip"
	"slices"
)

// Numbers of MSH-033, MSH-034 and MSH-035.
const (
	lookupPaths   = 8
	lookupAsked   = 64
	lookupEvery   = 32 // asked nodes after which the paths need not arrive any more
	lookupGroupsL = 2  // the first L
	lookupFitting = 8
	lookupGroups  = 8
	lookupSince   = 8
	copiesWanted  = 8
	copyGroups    = 4
)

// How a lookup ends.
const (
	EndDone   = "done"
	EndNobody = "nobody left"
	EndLimit  = "64 asked"
)

// Goal says when a lookup has found what it wants: the newest record of one
// slot, or so many verified listings of a topic. Goal{} only looks for covering
// nodes, as a publisher does (MSH-035).
type Goal struct {
	Slot   bool
	Wanted int
}

// Lookup is the procedure of MSH-033, one step at a time. The caller asks the
// node that Next gives and then calls Answer or Silent. It can ask up to 8 at
// once, one on each path: then Next gives false while it has to wait, and Over
// tells whether the lookup has ended.
type Lookup struct {
	// Usable tells which addresses this client can use. The default is `https`. It
	// does not know the mesh: Table.Lookup leaves out the hosts of the last row of
	// MSH-028 too.
	Usable func(Address) bool

	// EveryPath is the path rule: a lookup of one slot also waits until each path has reached a fitting node that
	// covers the key, or 32 nodes were asked. A path that has reached one rests while nothing else is missing.
	EveryPath bool

	// Now selects the present MSH-033. Contacts past the first 8 are used when no
	// answer has passed its checks, and a silent node is asked once more at an
	// address that was not tried. It counts twice. The last lines of done need EveryPath too.
	Now bool

	self   string
	target Region
	ref    int
	goal   Goal

	paths   []*lookupPath
	perL    int // L
	turn    int // the path whose turn is next
	hadNode bool
	end     string // how the lookup ended

	asked      map[string]*question
	groups     map[string]int // how often an address group was asked
	answered   []*question
	refused    int // NOT_WANTED replies have no checked records or routing information
	best       uint64
	sinceBest  int
	foundCount int

	askedN   int                        // questions, counting a second ask
	asks     map[string]int             // how often this node was asked
	flying   map[string]bool            // a question to this node is open
	finished map[string]bool            // a checked answer arrived
	tried    map[string]map[string]bool // addresses already handed out
	proven   map[string]Address         // proven address of a contact, tried first
	rest     []Contact                  // starts past the first 8, in that order
}

type lookupPath struct {
	answers []*lookupAnswer // oldest first
	open    *question       // the one that has no answer yet
	arrived bool            // reached a fitting node that covers the key
}

// lookupAnswer is one `near`. The first answer of a path is one contact.
type lookupAnswer struct {
	nodes []namedNode
	taken int
}

type namedNode struct {
	Peer
	group string
	level int
}

type question struct {
	namedNode
	path    *lookupPath
	covers  bool
	leftOut bool
}

// NewLookup starts up to 8 paths, one for each contact in starts. ref are the
// reference bits of the asking node.
func NewLookup(self string, target Region, starts []Contact, ref int, goal Goal) *Lookup {
	l := &Lookup{Usable: Usable, self: self, target: target, ref: ref, goal: goal,
		perL: lookupGroupsL, asked: map[string]*question{}, groups: map[string]int{},
		asks: map[string]int{}, flying: map[string]bool{}, finished: map[string]bool{},
		tried: map[string]map[string]bool{}}
	n := min(len(starts), lookupPaths)
	for _, c := range starts[:n] {
		group := c.Group
		if group == "" {
			group = Group(c.Used.Binding, c.Used.Address, c.IP)
		}
		first := namedNode{c.Peer(), group, Level(c.Region, target, ref)}
		l.paths = append(l.paths, &lookupPath{answers: []*lookupAnswer{{nodes: []namedNode{first}}}})
	}
	if len(starts) > n {
		l.rest = slices.Clone(starts[n:])
	}
	return l
}

// Lookup starts a lookup with the contacts of this node, its reference bits and the
// addresses that it can use.
func (t *Table) Lookup(target Region, goal Goal) *Lookup {
	most := lookupPaths
	if t.Now {
		n := len(t.contacts)
		if n == 0 {
			n = len(t.unplaced.list)
		}
		if n > most {
			most = n
		}
	}
	l := NewLookup(t.self, target, t.startsFor(&target, most), t.Reference(), goal)
	l.Usable, l.EveryPath = t.usable(true), t.EveryPath
	if t.Now {
		l.Now = true
		l.proven = make(map[string]Address, len(t.contacts))
		for id, c := range t.contacts {
			if c != nil && c.Used != (Address{}) {
				l.proven[id] = c.Used
			}
		}
	}
	return l
}

// Next gives the next node to ask. False means that the lookup is over, or that
// open questions have to end first.
func (l *Lookup) Next() (Peer, bool) {
	for l.end == "" {
		switch {
		case l.done(): // after each question
			l.end = EndDone
			return Peer{}, false
		case l.askedCount() >= lookupAsked:
			l.end = EndLimit
			return Peer{}, false
		}
		if l.turn == len(l.paths) { // a round is complete
			if !l.endRound() {
				return Peer{}, false
			}
			continue
		}
		path := l.paths[l.turn]
		l.turn++
		if path.open != nil {
			l.hadNode = true
			continue
		}
		if l.rests(path) {
			continue
		}
		if node, ok := l.next(path); ok {
			l.hadNode, path.open = true, &question{namedNode: node, path: path}
			l.asked[node.ID] = path.open
			l.groups[node.group]++
			if l.Now {
				l.note(node)
			}
			return node.Peer, true
		}
	}
	return Peer{}, false
}

// endRound begins the next round. It is false when nothing can be asked before
// an open question has ended.
func (l *Lookup) endRound() bool {
	waiting := slices.ContainsFunc(l.paths, func(p *lookupPath) bool { return p.open != nil })
	l.turn = 0
	switch {
	case waiting:
		l.hadNode = false
		return false
	case l.hadNode:
		l.hadNode = false
	case l.namesUnasked():
		l.perL++
	case l.refill():
	default:
		if l.end = EndNobody; l.EveryPath && l.ready() {
			l.end = EndDone // the paths that have not arrived have nobody left
		}
	}
	return true
}

// refill gives each path the next start contact that was not asked, when no
// answer has passed its checks (MSH-033). It is false when Now is not set.
func (l *Lookup) refill() bool {
	if !l.Now || len(l.answered) != 0 || len(l.paths) == 0 {
		return false
	}
	var more []Contact
	for _, c := range l.rest {
		if c.ID == "" || c.ID == l.self || l.asks[c.ID] > 0 || l.flying[c.ID] || l.finished[c.ID] {
			continue
		}
		more = append(more, c)
	}
	if len(more) == 0 {
		return false
	}
	n := min(len(more), len(l.paths))
	used := map[string]bool{}
	for i := 0; i < n; i++ {
		c := more[i]
		used[c.ID] = true
		group := c.Group
		if group == "" {
			group = Group(c.Used.Binding, c.Used.Address, c.IP)
		}
		node := namedNode{c.Peer(), group, Level(c.Region, l.target, l.ref)}
		l.paths[i].answers = append(l.paths[i].answers, &lookupAnswer{nodes: []namedNode{node}})
	}
	var left []Contact
	for _, c := range l.rest {
		if !used[c.ID] {
			left = append(left, c)
		}
	}
	l.rest = left
	return true
}

// next is next(path) of MSH-033.
func (l *Lookup) next(path *lookupPath) (namedNode, bool) {
	if l.Now {
		return l.nextNow(path)
	}
	var best *namedNode
	var from *lookupAnswer
	for _, answer := range path.answers {
		for i := range answer.nodes {
			node := &answer.nodes[i]
			if l.asked[node.ID] != nil || l.groups[node.group] >= l.perL {
				continue
			}
			if best == nil || node.level > best.level ||
				node.level == best.level && node.level == fittingLevel && answer.taken < from.taken {
				best, from = node, answer
			}
		}
	}
	if best == nil {
		return namedNode{}, false
	}
	from.taken++
	return *best, true
}

// nextNow is next(path) when a silent node may be asked once more.
func (l *Lookup) nextNow(path *lookupPath) (namedNode, bool) {
	var best namedNode
	var from *lookupAnswer
	found := false
	for _, answer := range path.answers {
		for i := range answer.nodes {
			node := answer.nodes[i]
			peer, group, ok := l.eligible(node)
			if !ok || l.groups[group] >= l.perL {
				continue
			}
			node.Peer, node.group = peer, group
			if !found || node.level > best.level ||
				node.level == best.level && node.level == fittingLevel && answer.taken < from.taken {
				best, from, found = node, answer, true
			}
		}
	}
	if !found {
		return namedNode{}, false
	}
	from.taken++
	return best, true
}

// eligible tells whether this naming can be asked, and at which addresses.
// The first question uses the proven address first. The second uses an address
// of this naming that was not tried.
func (l *Lookup) eligible(node namedNode) (Peer, string, bool) {
	if node.ID == "" || node.ID == l.self || l.finished[node.ID] || l.flying[node.ID] {
		return Peer{}, "", false
	}
	switch l.asks[node.ID] {
	case 0:
		peer, group := node.Peer, node.group
		if a, ok := l.proven[node.ID]; ok && l.allow(a) && (len(peer.At) == 0 || peer.At[0] != a) {
			peer = provenFirst(peer, a)
			group = Group(a.Binding, a.Address, netip.Addr{})
		}
		return peer, group, true
	case 1:
		left := l.untried(node.ID, node.At)
		if len(left) == 0 {
			return Peer{}, "", false
		}
		a := left[0]
		return Peer{ID: node.ID, At: left, Region: copyRegion(node.Region)}, Group(a.Binding, a.Address, netip.Addr{}), true
	default:
		return Peer{}, "", false
	}
}

func (l *Lookup) allow(a Address) bool {
	if l.Usable == nil {
		return Usable(a)
	}
	return l.Usable(a)
}

func provenFirst(p Peer, a Address) Peer {
	at := []Address{a}
	for _, b := range p.At {
		if b != a {
			at = append(at, b)
		}
	}
	p.At = at
	return p
}

func (l *Lookup) untried(id string, at []Address) []Address {
	var out []Address
	for _, a := range at {
		if l.allow(a) && !l.tried[id][a.Binding+"\x00"+a.Address] {
			out = append(out, a)
		}
	}
	return out
}

// note records one question. Every address handed out counts as tried, because
// the caller walks them until one answers.
func (l *Lookup) note(node namedNode) {
	l.askedN++
	l.asks[node.ID]++
	l.flying[node.ID] = true
	if l.tried[node.ID] == nil {
		l.tried[node.ID] = map[string]bool{}
	}
	for _, a := range node.At {
		if l.allow(a) {
			l.tried[node.ID][a.Binding+"\x00"+a.Address] = true
		}
	}
}

func (l *Lookup) namesUnasked() bool {
	return slices.ContainsFunc(l.paths, func(p *lookupPath) bool {
		return !l.rests(p) && slices.ContainsFunc(p.answers, func(a *lookupAnswer) bool {
			return slices.ContainsFunc(a.nodes, func(n namedNode) bool {
				if !l.Now {
					return l.asked[n.ID] == nil
				}
				_, _, ok := l.eligible(n)
				return ok
			})
		})
	})
}

func (l *Lookup) anyNamed(ok func(namedNode) bool) bool {
	for _, path := range l.paths {
		for _, answer := range path.answers {
			if slices.ContainsFunc(answer.nodes, ok) {
				return true
			}
		}
	}
	return false
}

// Reached records the address group to which the connection to an asked node went. A
// caller that uses another address than the first one has to call it before Answer.
// Until then a node counts in the group of the first address in its `at` that the
// client can use, and whoever named it chose that address: 12 nodes of one owner in
// one network would count as 12 groups and end the lookup (MSH-033, done).
func (l *Lookup) Reached(id, group string) {
	q := l.asked[id]
	if q == nil || group == "" || group == q.group {
		return
	}
	l.groups[q.group]--
	l.groups[group]++
	q.group = group
}

// Take records an answer and uses the region written in it, including none (MSH-033).
// Answer leaves a nil region as the one under which the node was named.
func (l *Lookup) Take(id string, covers bool, region *Region, near []Peer, best uint64, found int) {
	if region == nil {
		if q := l.asked[id]; q != nil && q.path.open == q {
			q.Region, q.level = nil, 0
		}
	}
	l.Answer(id, covers, region, near, best, found)
}

// Answer records a checked answer. covers and near are those of the answer and
// region is the region that the node declares, or nil when only the one is known
// under which it was named. best is the highest verified revision for the slot in
// this answer, or 0 for none. found is the change in the number of verified
// listings, which can decrease when an answer withdraws an earlier result.
func (l *Lookup) Answer(id string, covers bool, region *Region, near []Peer, best uint64, found int) {
	q := l.asked[id]
	if q == nil || q.path.open != q { // an answer counts once
		return
	}
	q.path.open = nil
	if l.Now {
		delete(l.flying, id)
		l.finished[id] = true
	}
	if region != nil {
		q.Region, q.level = copyRegion(region), Level(region, l.target, l.ref)
	}
	q.covers = covers
	if covers && q.level == fittingLevel {
		q.path.arrived = true
	}
	l.answered = append(l.answered, q)
	l.AddListings(found)
	if best > l.best {
		l.best, l.sinceBest = best, 0
	} else if l.best > 0 {
		l.sinceBest++
	}
	answer := &lookupAnswer{}
	for _, p := range near[:min(len(near), nearPlaces)] {
		first, ok := firstUsable(p.At, l.Usable)
		if !ok || p.ID == l.self {
			continue
		}
		answer.nodes = append(answer.nodes, namedNode{p, Group(first.Binding, first.Address, netip.Addr{}), Level(p.Region, l.target, l.ref)})
	}
	q.path.answers = append(q.path.answers, answer)
}

// AddListings applies the change in the number of matching slots. An answer
// already in flight or a record read by name may withdraw a result (MSH-033).
// Keep the paths, address groups and question limit of the same lookup.
func (l *Lookup) AddListings(change int) {
	l.foundCount += change
	if l.end == EndDone && !l.goal.Slot && l.foundCount < l.goal.Wanted {
		l.end = ""
	}
}

// MarkLeftOut notes left-out/1 on a checked answer before calling Take or
// Answer. Count nodes, irrespective of how many records they omitted.
func (l *Lookup) MarkLeftOut(id string) {
	if q := l.asked[id]; q != nil && q.path.open == q {
		q.leftOut = true
	}
}

// Refused records NOT_WANTED for the report only (MSH-034). It supplies
// neither an answer for the stopping rule nor a holder for publication.
func (l *Lookup) Refused(id string) {
	if q := l.asked[id]; q != nil && q.path.open == q {
		l.Silent(id)
		l.finished[id] = true
		l.refused++
	}
}

// Silent records that a node gave no well-formed answer. It counts as asked.
func (l *Lookup) Silent(id string) {
	if q := l.asked[id]; q != nil && q.path.open == q {
		q.path.open = nil
		if l.Now {
			delete(l.flying, id)
		}
	}
}

// covering gives the fitting nodes that answered with covers true, and their
// address groups.
func (l *Lookup) covering() (n int, groups map[string]bool) {
	groups = map[string]bool{}
	for _, q := range l.answered {
		if q.covers && q.level == fittingLevel {
			n++
			groups[q.group] = true
		}
	}
	return n, groups
}

// done is the last part of MSH-033.
func (l *Lookup) done() bool {
	return l.ready() && (!l.EveryPath || !l.goal.Slot || l.askedCount() >= lookupEvery ||
		!slices.ContainsFunc(l.paths, func(p *lookupPath) bool { return !p.arrived }))
}

func (l *Lookup) askedCount() int {
	if l.Now {
		return l.askedN
	}
	return len(l.asked)
}

// rests tells whether a path is not asked in its turn: it has arrived, and only other paths have not.
func (l *Lookup) rests(p *lookupPath) bool {
	return l.EveryPath && l.goal.Slot && p.arrived && l.ready()
}

// ready tells whether everything is fulfilled but the path rule.
func (l *Lookup) ready() bool {
	switch {
	case l.goal.Slot && (l.best == 0 || l.sinceBest < lookupSince):
		return false
	case !l.goal.Slot && l.foundCount < l.goal.Wanted:
		return false
	}
	n, groups := l.covering()
	if n < lookupFitting {
		return false
	}
	return len(groups) >= lookupGroups || !l.anyNamed(func(node namedNode) bool {
		if node.level != fittingLevel || groups[node.group] {
			return false
		}
		if l.Now {
			_, _, ok := l.eligible(node)
			return ok
		}
		return l.asked[node.ID] == nil
	})
}

// Over tells whether the lookup has ended.
func (l *Lookup) Over() bool { return l.end != "" }

// End tells how the lookup ended, or "".
func (l *Lookup) End() string { return l.end }

// Best is the highest verified revision that was reported, or 0.
func (l *Lookup) Best() uint64 { return l.best }

// Result gives the numbers for the report of MSH-034: the fitting nodes that
// answered with covers true, their address groups, the nodes asked, and whether
// any node answered.
func (l *Lookup) Result() (n, groups, asked int, any bool) {
	n, in := l.covering()
	return n, len(in), l.askedCount(), len(l.answered) > 0
}

// Answerers gives the nodes that answered.
func (l *Lookup) Answerers() (ids []string) {
	for _, q := range l.answered {
		ids = append(ids, q.ID)
	}
	return ids
}

// Others is m in that report: answers that are not a fitting node with covers true.
// A node that stayed silent is not among them.
func (l *Lookup) Others() int {
	n, _ := l.covering()
	return len(l.answered) - n + l.refused
}

// LeaveOut counts the nodes that left something out by choice (MSH-034).
func (l *Lookup) LeaveOut() int {
	n := l.refused
	for _, q := range l.answered {
		if q.leftOut {
			n++
		}
	}
	return n
}

// Placing chooses the nodes to which a publisher offers a record after a lookup
// (MSH-035): those that cover the key first, and in each of the two parts the highest
// level first, until 8 of them have kept it. After these, only covering nodes of further
// address groups follow, until there are 4 groups.
type Placing struct {
	left   []*question
	target Region
	kept   int
	groups map[string]bool
}

func (l *Lookup) Placing() *Placing {
	left := slices.Clone(l.answered)
	outside := func(q *question) int {
		if q.Region != nil && q.Region.Contains(l.target) {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(left, func(a, b *question) int { return cmp.Or(outside(a)-outside(b), b.level-a.level) })
	return &Placing{left: left, target: l.target, groups: map[string]bool{}}
}

// Next gives the next node for an offer.
func (p *Placing) Next() (Peer, bool) {
	for len(p.left) > 0 {
		q := p.left[0]
		p.left = p.left[1:]
		if p.kept < copiesWanted || len(p.groups) < copyGroups && !p.groups[q.group] && q.Region != nil && q.Region.Contains(p.target) {
			return q.Peer, true
		}
	}
	return Peer{}, false
}

// Kept records that a node, whose address group is given, has kept the record.
func (p *Placing) Kept(group string) {
	p.kept++
	p.groups[group] = true
}
