package mesh

import (
	"slices"
	"time"
)

// ReferenceBits is the term of section 2: the bits of the own region or, without
// one, the median of the contacts, the lower one of two, or 0 without contacts.
// A contact without a region has no bits and is left out.
func ReferenceBits(own *Region, contacts []*Region) int {
	if own != nil {
		return own.Bits
	}
	var all []int
	for _, r := range contacts {
		if r != nil {
			all = append(all, r.Bits)
		}
	}
	if len(all) == 0 {
		return 0
	}
	slices.Sort(all)
	return all[(len(all)-1)/2]
}

// fitSlack is by how many bits a fitting region may be wider than the reference.
const fitSlack = 2

// Fits tells whether a node with region r is a fitting node for target: it
// covers it, and its region has at least the reference bits less 2 (section 2).
func Fits(r *Region, target Region, ref int) bool {
	return r != nil && r.Contains(target) && r.Bits >= ref-fitSlack
}

// fittingLevel is above every level of shared bits.
const fittingLevel = 2*KeyBits + 2

// Level orders nodes for a key or region (MSH-020). The highest is a fitting
// node. Below it, more shared bits come first, and with equally many a covering
// node. A node without a region shares nothing.
func Level(r *Region, target Region, ref int) int {
	switch {
	case r == nil:
		return 0
	case Fits(r, target, ref):
		return fittingLevel
	case r.Contains(target):
		return 2*r.Bits + 1
	default:
		return 2 * Shared(*r, target)
	}
}

// Near chooses whom an asker should ask next (MSH-020): of the contacts that
// answered within the last 24 hours, at most 16 under the group limit.
func (t *Table) Near(region *Region, now time.Time) []Peer {
	return peers(t.near(region, t.Reference(), now, func(rest []*Contact) {
		t.rnd.Shuffle(len(rest), func(i, j int) { rest[i], rest[j] = rest[j], rest[i] })
	}))
}

func (t *Table) near(region *Region, ref int, now time.Time, draw func([]*Contact)) []*Contact {
	// A node that does not want to be found is never named in near (MSH-008).
	proven := keep(t.Contacts(), func(c *Contact) bool { return !c.Unlisted && since(c.Answered, now) < nearFor })
	return choose(proven, region, ref, t.limited(), draw)
}

// choose is the choice of MSH-020 from proven nodes, known longest first. draw
// puts nodes into a random order.
func choose(proven []*Contact, region *Region, ref int, limited bool, draw func([]*Contact)) []*Contact {
	pick := &limitedPick{limited: limited, groups: map[string]int{}}
	out := make([]*Contact, 0, nearPlaces)
	if region != nil { // at most 8 places for the half that is known longest, rounded up
		old := byLevel(proven[:(len(proven)+1)/2], *region, ref)
		out = append(out, pick.take(old, nearOld)...)
	}
	rest := make([]*Contact, 0, len(proven))
	for _, c := range proven {
		if !slices.Contains(out, c) {
			rest = append(rest, c)
		}
	}
	draw(rest)
	drawn := pick.take(rest, nearPlaces-len(out))
	if region != nil {
		drawn = byLevel(drawn, *region, ref)
	}
	return append(out, drawn...)
}

// byLevel gives the contacts with the highest level for a region first, and
// those of one level in the order of list.
func byLevel(list []*Contact, region Region, ref int) []*Contact {
	type ranked struct {
		level int
		c     *Contact
	}
	all := make([]ranked, len(list))
	for i, c := range list {
		all[i] = ranked{Level(c.Region, region, ref), c}
	}
	slices.SortStableFunc(all, func(a, b ranked) int { return b.level - a.level })
	out := make([]*Contact, len(list))
	for i, r := range all {
		out[i] = r.c
	}
	return out
}

// limitedPick takes contacts in order, under the group limit.
type limitedPick struct {
	limited bool
	groups  map[string]int
}

func (p *limitedPick) take(from []*Contact, most int) []*Contact {
	var out []*Contact
	for _, c := range from {
		if len(out) == most {
			break
		}
		if p.limited && p.groups[c.Group] >= groupPlaces {
			continue
		}
		p.groups[c.Group]++
		out = append(out, c)
	}
	return out
}
