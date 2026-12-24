package mesh

import (
	"cmp"
	"maps"
	"math/rand/v2"
	"slices"
	"time"
)

// Numbers of MSH-038.
const (
	thinCount  = 12
	thinnest   = 4
	thinChecks = 3
	checkAsks  = 8
	narrowFrom = 32 // more contacts of its own width than this
	wideFrom   = 32 // fewer known nodes than this
)

// Check decides after a check of N(i) whether the node widens its region to its
// first i bits (MSH-038). contacts are all contacts of the node, low is the
// number of checks in a row before this one in which the count was below 4, and
// newLow the same with this one. It is kept for each i.
func Check(i int, own Region, contacts []*Contact, candidatesLeft bool, low int) (widen bool, newLow int) {
	count := CountIn(own.Neighbour(i), own.Bits, contacts)
	if count < thinnest {
		newLow = low + 1
	}
	return count < thinCount && !candidatesLeft || newLow >= thinChecks, newLow
}

// CountIn counts, under the group limit, the contacts whose region lies in n and
// the fitting contacts whose region contains n.
func CountIn(n Region, ref int, contacts []*Contact) int {
	all, in := map[string]bool{}, map[string]int{}
	for _, c := range contacts {
		if c.Used.Binding != RelayBinding {
			all[c.Group] = true
		}
		if c.Region != nil && (n.Contains(*c.Region) || Fits(c.Region, n, ref)) {
			in[c.Group]++
		}
	}
	count := 0
	for _, k := range in {
		if len(all) >= groupsForLimit {
			k = min(k, groupPlaces)
		}
		count += k
	}
	return count
}

// MayWiden is "if its store allows it" of MSH-038 for a region of own bits that
// would get fewer bits. The text does not say how a node knows this before it has
// copied anything. Here each bit less is expected to double the records. most is the
// limit of the operator, 0 without one. Without this test a node whose store is too
// small widens and narrows again and again.
func MayWiden(records, own, bits, most int) bool {
	for ; bits < own && most > 0; bits++ {
		if records > most/2 { // not records*2 > most, which can overflow
			return false
		}
		records *= 2
	}
	return true
}

// MayNarrow tells whether a node may narrow its region by one bit, and gives the
// half with fewer nodes, the first half when both have equally many. A node
// should use Narrow, which draws lots in that case.
func MayNarrow(own Region, contacts []*Contact, ref int) (Region, bool) {
	return Narrow(own, contacts, ref, nil)
}

// Narrow is MayNarrow with a random choice between two equal halves. Without it
// all nodes of a region would leave the same half when they see the same numbers.
func Narrow(own Region, contacts []*Contact, ref int, rnd *rand.Rand) (Region, bool) {
	wide, zeros, ones := 0, 0, 0
	for _, c := range contacts {
		if c.Region == nil || !c.Region.Contains(own) && !own.Contains(*c.Region) {
			continue // not in the list of the own region
		}
		if c.Region.Bits < ref-fitSlack {
			continue // a wide claim must not make a node leave
		}
		wide++
		if own.Bits < KeyBits {
			if h := own.half(false); c.Region.Contains(h) || h.Contains(*c.Region) {
				zeros++
			}
			if h := own.half(true); c.Region.Contains(h) || h.Contains(*c.Region) {
				ones++
			}
		}
	}
	if wide <= narrowFrom || own.Bits == KeyBits {
		return own, false
	}
	return own.half(ones < zeros || ones == zeros && rnd != nil && rnd.IntN(2) == 1), true
}

// FirstRegion is the region of a new node: the whole space when it knows fewer
// than 32 nodes, and otherwise random bits, as many as its reference bits.
func FirstRegion(known int, ref int, rnd *rand.Rand) Region {
	var k Key
	for i := range k {
		k[i] = byte(rnd.Uint32())
	}
	return firstRegion(known, ref, k)
}

func firstRegion(known, ref int, drawn Key) Region {
	if known < wideFrom {
		return Region{}
	}
	return OfKey(drawn).First(ref)
}

// ChooseRegion is the choice of a new node after the first lookup of its own id key that brought an answer (MSH-038). It
// counts the contacts, the candidates and all nodes that this lookup asked or heard of. ok is false while nobody has answered.
func (t *Table) ChooseRegion(l *Lookup) (r Region, ok bool) {
	if len(l.Answerers()) == 0 {
		return r, false
	}
	known, bits := t.Known(l)
	return FirstRegion(known, bits, t.rnd), true
}

// Known gives the number of nodes that a new node knows after this lookup, and its reference bits:
// the lower median over all of them that state a region. After one lookup a node has 1 to 4 contacts, which say little.
func (t *Table) Known(l *Lookup) (nodes, bits int) {
	known := map[string]*Region{}
	l.anyNamed(func(n namedNode) bool { known[n.ID] = n.Region; return false })
	for id := range l.asked {
		if _, ok := known[id]; !ok {
			known[id] = nil
		}
	}
	for _, c := range t.candidates {
		if known[c.ID] == nil {
			known[c.ID] = c.Region
		}
	}
	for _, c := range t.contacts { // what a node says of itself counts more than what others say of it
		known[c.ID] = c.Region
	}
	delete(known, "") // an address alone is not a known node
	delete(known, l.self)
	return len(known), ReferenceBits(nil, slices.Collect(maps.Values(known)))
}

// Checks gives the neighbour regions their turns: the nearer ones first, but all
// of them (MSH-038). Low has the thin checks in a row for each i.
type Checks struct {
	Bits int         `json:"bits"`
	Turn int         `json:"turn"` // how many of this round are done
	Low  map[int]int `json:"low,omitempty"`
}

// Next gives the next i for a region of so many bits. ok is false for the whole
// space, which has no neighbour regions.
func (c *Checks) Next(bits int) (i int, ok bool) {
	if c.Low == nil {
		c.Low = map[int]int{}
	}
	if c.Bits != bits {
		c.move(bits)
	}
	if bits == 0 {
		return 0, false
	}
	i = bits - 1 - c.Turn%bits
	c.Turn = (c.Turn + 1) % bits
	return i, true
}

// move goes on after the own region has become wider or smaller. The N(i) that both
// have are the same regions, so their thin checks still count, and the round goes on
// where it was. Otherwise a region that changes often would never see the far ones
// checked, or three checks in a row.
func (c *Checks) move(bits int) {
	next, both := c.Bits-1-c.Turn, min(c.Bits, bits)
	maps.DeleteFunc(c.Low, func(i, _ int) bool { return i >= both })
	c.Bits, c.Turn = bits, 0
	if next >= 0 && next < bits {
		c.Turn = bits - 1 - next
	}
}

// Done applies Check to the round of i and remembers the number of thin ones.
func (c *Checks) Done(i int, own Region, contacts []*Contact, candidatesLeft bool) (widen bool) {
	widen, low := Check(i, own, contacts, candidatesLeft, c.Low[i])
	c.Low[i] = low
	return widen
}

// ToCheck gives up to 8 contacts to ask about N(i): those in it that were not
// heard from for longest, and others, the highest level first, when there are
// fewer (MSH-038).
func (t *Table) ToCheck(i int, now time.Time) []Contact {
	if t.own == nil || i >= t.own.Bits {
		return nil
	}
	n, ref := t.own.Neighbour(i), t.own.Bits
	all := keep(t.Contacts(), func(c *Contact) bool { return c.Due(now) })
	rank := func(c *Contact) int {
		if c.Region != nil && n.Contains(*c.Region) {
			return fittingLevel + 1
		}
		return Level(c.Region, n, ref)
	}
	slices.SortStableFunc(all, func(a, b *Contact) int {
		return cmp.Or(rank(b)-rank(a), a.Answered.Compare(b.Answered))
	})
	out := make([]Contact, 0, checkAsks)
	for _, c := range all[:min(len(all), checkAsks)] {
		out = append(out, *c)
	}
	return out
}
