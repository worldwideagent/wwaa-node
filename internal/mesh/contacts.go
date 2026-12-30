package mesh

import (
	"cmp"
	"encoding/json"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Sizes of the lists of MSH-020, MSH-028, MSH-029 and MSH-032.
const (
	ownPlaces       = 48 // regions that contain the own one or lie inside it
	neighbourPlaces = 16 // regions inside one N(i)
	allPlaces       = 32 // the one list of a node without a region

	groupPlaces    = 2 // nodes of one address group
	groupsForLimit = 8 // with fewer groups the limit does not apply

	candidatePlaces = 1024
	sourcePlaces    = 256
	candidateTries  = 3

	formerPlaces = 1024
	formerLife   = 400 * 24 * time.Hour

	nearPlaces = 16
	nearOld    = 8
	nearFor    = 24 * time.Hour
	cardAt     = 4

	failsToLose = 3
	failsSpan   = 10 * time.Minute

	// Limits that the text does not name.
	barePlaces       = 16 // contacts without a region
	sourcesKept      = 16 // sources of one node
	failsKept        = 10 // failures in a row
	unplacedMax      = 64 // proven nodes without a place
	addressSize      = 512
	addressHistory   = 8               // locators of one wwap.node record (MSH-008)
	addressStrangers = candidatePlaces // retained without a candidate or proof
)

// Peer is a node as it is named in a card or in `near`.
type Peer struct {
	ID     string    `json:"id"`
	At     []Address `json:"at"`
	Region *Region   `json:"region"`
}

// Contact is a node that passed MSH-026.
type Contact struct {
	ID         string      `json:"id"`
	At         []Address   `json:"at"`
	Region     *Region     `json:"region"`
	Used       Address     `json:"used"` // address, IP address and group of the proven connection
	IP         netip.Addr  `json:"ip"`
	Group      string      `json:"group"`
	PinMatched bool        `json:"pin_matched"`
	Unlisted   bool        `json:"unlisted,omitempty"` // its node record has listed false (MSH-008)
	Known      time.Time   `json:"known"`              // since its first proof
	Answered   time.Time   `json:"answered"`
	Fails      []time.Time `json:"fails,omitempty"`      // failed questions in a row: the first one and the newest
	Unanswered int         `json:"unanswered,omitempty"` // questions since the last answer, failed or with an error code
	Retry      time.Time   `json:"retry,omitzero"`       // not asked again before this instant (MSH-028)
	Sources    []string    `json:"sources"`
}

// Candidate is a node that was named and is not yet proven.
type Candidate struct {
	Peer
	Sources   []string  `json:"sources"`
	Payer     string    `json:"payer"` // the source that pays for the place
	Group     string    `json:"group"` // of the first address that can be used
	Named     bool      `json:"named"` // named by a node and not by a person. A missing region means that it has none
	Record    bool      `json:"record,omitempty"`
	FromGroup string    `json:"from_group,omitempty"` // address group a stranger record came from
	Tries     int       `json:"tries"`
	Tried     time.Time `json:"tried,omitzero"`
	Given     time.Time `json:"given,omitzero"` // when a person named it last
	Next      time.Time `json:"next,omitzero"`  // not tried before this instant (MSH-028)
	pos       int
}

// Table holds the contacts of one node, the candidates and the former contacts.
// The caller holds the lock. All lists are limited, so the work of one call does
// not grow with the network.
type Table struct {
	// IntakeRecords lets IntroduceRecord make the issuer of a stored wwap.node
	// record a candidate. The text says nowhere that a node does this.
	IntakeRecords bool

	// EveryPath is the path rule of MSH-033 for the lookups of this node.
	EveryPath bool

	// Usable tells which addresses this node can use. The default is `https`. A node
	// that resolves no names leaves out the addresses with a name, or strangers fill
	// its turns with them.
	Usable func(Address) bool

	// Now follows the current mesh.md rules for candidates and attempts (set from Config.Final in node.Open). It is not stored.
	Now        bool
	preferNear bool // the last non-person turn was a record, so the next is a name

	self, mesh string
	own        *Region
	rnd        *rand.Rand

	contacts   map[string]*Contact
	aged       []*Contact         // the same contacts, known longest first
	places     map[int]*placeList // by list number
	groups     map[string]int     // address group: contacts in it
	candidates []*Candidate       // oldest first
	named      map[string]*Candidate
	aside      map[string]*Candidate // taken out for an attempt that has not ended
	kept       map[string][]string   // sources of a candidate that left because it proved
	addrs      map[string][]Address  // addresses in the order they are tried
	paid       map[string]int        // source: candidates that it pays for
	turns      map[string]time.Time
	former     *memory // contacts that lost their place, lost longest ago first
	unplaced   *memory // proven nodes that got no place
	hosts      *Hosts
}

// NewTable makes an empty table. own is null for a node without a region.
func NewTable(self, mesh string, own *Region, rnd *rand.Rand) *Table {
	t := &Table{Usable: Usable, self: self, mesh: mesh, rnd: rnd, named: map[string]*Candidate{},
		paid: map[string]int{}, turns: map[string]time.Time{}, hosts: newHosts(),
		former: &memory{most: formerPlaces}, unplaced: &memory{most: unplacedMax}}
	t.clear(own)
	return t
}

// UseNow switches to the present rules. A contact without a region then stands in the list of the own region, also one that
// was read from the disk before.
func (t *Table) UseNow() {
	t.Now = true
	bare := t.places[bareList]
	if bare == nil {
		return
	}
	delete(t.places, bareList)
	if t.places[ownList] == nil {
		t.places[ownList] = &placeList{groups: map[string]int{}}
	}
	for _, c := range bare.contacts {
		t.places[ownList].add(c)
	}
}

func (t *Table) clear(own *Region) {
	t.own = copyRegion(own)
	t.contacts, t.places, t.groups, t.aged = map[string]*Contact{}, map[int]*placeList{}, map[string]int{}, nil
}

func copyRegion(r *Region) *Region {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

// ---- places ----

// The number of a list is i of N(i), or one of these.
const (
	ownList  = -1
	bareList = -2 // contacts without a region
)

// placeList is one list of MSH-032.
type placeList struct {
	contacts []*Contact     // known longest first
	groups   map[string]int // address group: contacts in this list
	over     int            // contacts above the group limit
}

func (l *placeList) add(c *Contact) {
	l.contacts = insertByAge(l.contacts, c)
	if l.groups[c.Group]++; l.groups[c.Group] > groupPlaces {
		l.over++
	}
}

func (l *placeList) remove(c *Contact) {
	l.contacts = slices.DeleteFunc(l.contacts, func(o *Contact) bool { return o == c })
	if l.groups[c.Group] > groupPlaces {
		l.over--
	}
	if l.groups[c.Group]--; l.groups[c.Group] <= 0 {
		delete(l.groups, c.Group)
	}
}

// youngest is the contact known for the shortest time among those that fit.
func (l *placeList) youngest(fit func(*Contact) bool) *Contact {
	for _, c := range slices.Backward(l.contacts) {
		if fit(c) {
			return c
		}
	}
	return nil
}

// listOf gives the list in which a node with this region has its place (MSH-032).
// Without Now, a contact without a region gets no place in the lists of the text.
// It is a contact all the same: it can be the only one of a node, and has to keep
// it `linked` and survive a restart. So it stands in a list of its own. With Now
// it stands in the list of the own region.
func (t *Table) listOf(r *Region) int {
	switch {
	case t.own == nil:
		return ownList
	case r == nil:
		if t.Now {
			return ownList
		}
		return bareList
	case r.Contains(*t.own) || t.own.Contains(*r):
		return ownList
	default:
		return Shared(*r, *t.own)
	}
}

func (t *Table) size(list int) int {
	switch {
	case t.own == nil:
		return allPlaces
	case list == ownList:
		return ownPlaces
	case list == bareList:
		return barePlaces
	default:
		return neighbourPlaces
	}
}

// SameList tells whether contacts with these two regions stand in the same list.
func (t *Table) SameList(a, b *Region) bool { return t.listOf(a) == t.listOf(b) }

// limited tells whether this node applies the group limit (section 2).
func (t *Table) limited() bool { return len(t.groups) >= groupsForLimit }

// rival finds who has to go for a newcomer with this group and age. ok is false
// when the newcomer gets no place, and rival is nil when a place is free. A full
// address group is like a full list: only a younger contact of the group goes.
//
// The contacts of a node can lie in fewer than 8 address groups at first, and then in
// more. From then on those above the group limit have no right to their places. They
// stay while nobody needs them, and give way to any newcomer whatever its age.
// Otherwise the first 48 nodes of one network would hold a list for ever.
func (t *Table) rival(list int, group string, known time.Time) (rival *Contact, ok bool) {
	l := t.places[list]
	switch {
	case l == nil:
		return nil, true
	case t.limited() && l.groups[group] >= groupPlaces:
		rival = l.youngest(func(c *Contact) bool { return c.Group == group })
	case len(l.contacts) < t.size(list):
		return nil, true
	case t.limited() && l.over > 0:
		return l.youngest(func(c *Contact) bool { return l.groups[c.Group] > groupPlaces }), true
	default:
		rival = l.contacts[len(l.contacts)-1]
	}
	return rival, rival.Known.After(known)
}

// rivalNow chooses who loses a place for this newcomer when Now is set (MSH-032).
// A free place gives a nil rival. ok is false when the newcomer is not kept.
// While the group limit holds, a third of an address group in this list is refused
// and nobody leaves. A full list gives up one above that limit, then one without a
// region when the newcomer has one, then the one known for the shortest time among
// those known for a shorter time than the newcomer. Of several, the one known
// shortest leaves. The list is ordered by age and then by id, so equal times break
// toward the greater id.
func (t *Table) rivalNow(list int, neu *Contact) (*Contact, bool) {
	l := t.places[list]
	if l == nil {
		return nil, true
	}
	if t.limited() && l.groups[neu.Group] >= groupPlaces {
		return nil, false
	}
	if len(l.contacts) < t.size(list) {
		return nil, true
	}
	if t.limited() {
		if over := l.youngest(func(c *Contact) bool { return l.groups[c.Group] > groupPlaces }); over != nil {
			return over, true
		}
	}
	if neu.Region != nil {
		if bare := l.youngest(func(c *Contact) bool { return c.Region == nil }); bare != nil {
			return bare, true
		}
	}
	if younger := l.youngest(func(c *Contact) bool { return c.Known.After(neu.Known) }); younger != nil {
		return younger, true
	}
	return nil, false
}

func (t *Table) place(c *Contact) bool {
	list := t.listOf(c.Region)
	var rival *Contact
	var ok bool
	if t.Now {
		rival, ok = t.rivalNow(list, c)
	} else {
		rival, ok = t.rival(list, c.Group, c.Known)
	}
	if !ok {
		return false
	}
	if rival != nil {
		t.lose(rival)
	}
	t.put(list, c)
	return true
}

func (t *Table) put(list int, c *Contact) {
	if t.places[list] == nil {
		t.places[list] = &placeList{groups: map[string]int{}}
	}
	t.places[list].add(c)
	t.aged = insertByAge(t.aged, c)
	t.contacts[c.ID] = c
	t.groups[c.Group]++
}

func insertByAge(list []*Contact, c *Contact) []*Contact {
	i, _ := slices.BinarySearchFunc(list, c, byAge)
	return slices.Insert(list, i, c)
}

// remove takes a contact out of its list.
func (t *Table) remove(c *Contact) {
	t.aged = slices.DeleteFunc(t.aged, func(o *Contact) bool { return o == c })
	list := t.listOf(c.Region)
	if t.places[list].remove(c); len(t.places[list].contacts) == 0 {
		delete(t.places, list)
	}
	delete(t.contacts, c.ID)
	if t.groups[c.Group]--; t.groups[c.Group] <= 0 {
		delete(t.groups, c.Group)
	}
}

// lose makes a contact a former contact (MSH-029).
func (t *Table) lose(c *Contact) {
	t.remove(c)
	t.rememberFormer(c)
}

// rememberFormer keeps the most recent half and the longest-known of
// the earlier departures (MSH-029). Leave the list in departure order.
func (t *Table) rememberFormer(c *Contact) {
	m := t.former
	if t.Now && len(m.list) == formerPlaces && m.get(c.ID) == nil {
		// The new departure takes one recent place. Include the contact
		// just leaving that half. MinFunc takes the first on equal times.
		earlier := m.list[:formerPlaces/2+1]
		shortest := slices.MinFunc(earlier, func(a, b *Contact) int {
			return cmp.Compare(a.Answered.Sub(a.Known), b.Answered.Sub(b.Known))
		})
		m.remove(shortest.ID)
	}
	m.add(c)
}

// memory is a list of nodes with a limit. The oldest entry makes room.
type memory struct {
	most int
	list []*Contact // oldest first
	byID map[string]*Contact
}

func (m *memory) get(id string) *Contact { return m.byID[id] }

func (m *memory) add(c *Contact) {
	m.remove(c.ID)
	if m.byID == nil {
		m.byID = map[string]*Contact{}
	}
	if len(m.list) >= m.most {
		m.remove(m.list[0].ID)
	}
	m.list, m.byID[c.ID] = append(m.list, c), c
}

func (m *memory) remove(id string) {
	if c := m.byID[id]; c != nil {
		delete(m.byID, id)
		m.list = slices.DeleteFunc(m.list, func(o *Contact) bool { return o == c })
	}
}

func byAge(a, b *Contact) int {
	return cmp.Or(a.Known.Compare(b.Known), cmp.Compare(a.ID, b.ID))
}

// SetRegion changes the own region. All contacts are placed again, those known
// longest first. Who gets no place becomes a former contact.
func (t *Table) SetRegion(own *Region) {
	all := t.Contacts()
	t.clear(own)
	for _, c := range all { // the group limit looks at all of them
		t.groups[c.Group]++
	}
	for _, c := range all {
		placed := t.place(c)
		if t.groups[c.Group]--; t.groups[c.Group] <= 0 {
			delete(t.groups, c.Group)
		}
		if !placed {
			t.rememberFormer(c)
		}
	}
}

// ---- introductions ----

// Introduce adds a node from a card, a pack, an entry by hand, an outside carrier
// or the local link. A known node gets the source in addition (section 2). The
// result tells whether anything new was stored.
func (t *Table) Introduce(p Peer, source string, now time.Time) bool {
	if t.Now {
		return t.introducePerson(p, source, false, now)
	}
	seen := t.known(p.ID) != nil || t.named[p.ID] != nil
	added := seen && !slices.Contains(t.sourcesOf(p.ID), source)
	if added {
		t.addSource(p.ID, source)
	}
	return t.addCandidate(p, []string{source}, false, now) || added
}

// IntroducePack adds a node from a pack. Under the present text it is not tried
// before the other candidates: a pack is not a name a person gave outside a pack.
func (t *Table) IntroducePack(p Peer, source string, now time.Time) bool {
	if !t.Now {
		return t.Introduce(p, source, now)
	}
	return t.introducePerson(p, source, true, now)
}

// IntroduceBy adds a node that a proven node named in `near`. It has the sources
// of that node at this moment. A node that is known already gets none.
func (t *Table) IntroduceBy(contact string, p Peer, now time.Time) bool {
	if t.Now {
		return t.namedByNow(contact, p, now)
	}
	from := t.known(contact)
	return from != nil && t.addCandidate(p, from.Sources, true, now)
}

// IntroduceRecord adds the issuer of a verified wwap.node record. holderSources
// are the sources of the contact that handed it over, and empty when a stranger
// put it. It does nothing unless IntakeRecords is set, because the text names only
// cards, packs, entries by hand, carriers, the local link and `near`.
func (t *Table) IntroduceRecord(p Peer, holderSources []string, now time.Time) bool {
	if t.Now {
		return t.recordFrom(p, holderSources, "", now)
	}
	return t.IntakeRecords && t.addCandidate(p, holderSources, true, now)
}

// IntroduceRecordFrom is IntroduceRecord with the address group the record came
// from, when no contact brought it. That group fills at most 2 places (MSH-028).
func (t *Table) IntroduceRecordFrom(p Peer, holderSources []string, fromGroup string, now time.Time) bool {
	if !t.Now {
		return t.IntroduceRecord(p, holderSources, now)
	}
	return t.recordFrom(p, holderSources, fromGroup, now)
}

// known gives a proven node: a contact, one without a place, or a former contact.
func (t *Table) known(id string) *Contact {
	if c := t.contacts[id]; c != nil {
		return c
	}
	if c := t.unplaced.get(id); c != nil {
		return c
	}
	return t.former.get(id)
}

// Sources gives the introductions that led to a node (MSH-025).
func (t *Table) Sources(id string) []string {
	s := t.sourcesOf(id)
	if s == nil && t.Now && t.holds(id) {
		return []string{}
	}
	return slices.Clone(s)
}

func (t *Table) sourcesOf(id string) []string {
	if c := t.known(id); c != nil {
		return c.Sources
	}
	if c := t.named[id]; c != nil {
		return c.Sources
	}
	if c := t.aside[id]; c != nil {
		return c.Sources
	}
	if s, ok := t.kept[id]; ok {
		return s
	}
	return nil
}

// holds tells whether this node still knows id, including a candidate that proved
// and left the list but is not a contact yet.
func (t *Table) holds(id string) bool {
	return t.known(id) != nil || t.named[id] != nil || t.aside[id] != nil || t.kept[id] != nil
}

func (t *Table) addSource(id, source string) {
	if c := t.known(id); c != nil {
		c.Sources = union(c.Sources, []string{source})
	}
	if c := t.named[id]; c != nil {
		c.Sources = union(c.Sources, []string{source})
	}
	if c := t.aside[id]; c != nil {
		c.Sources = union(c.Sources, []string{source})
	}
	if s, ok := t.kept[id]; ok {
		t.kept[id] = union(s, []string{source})
	}
}

// union keeps the order of a, then of b, up to the limit.
func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if len(out) < sourcesKept && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func (t *Table) addCandidate(p Peer, sources []string, named bool, now time.Time) bool {
	if p.ID == "" || p.ID == t.self {
		return false
	}
	at := t.shortAt(p.At, named)
	if old := t.named[p.ID]; old != nil {
		if named {
			return false
		}
		old.Given, old.Next = now, time.Time{} // tried again whenever the person asks (MSH-028)
		return old.correct(at, p.Region)
	}
	if k := t.contacts[p.ID]; k != nil && (named || !k.hasOther(at)) {
		return false
	}
	if k := t.known(p.ID); k != nil {
		sources = k.Sources // remembering a node, or naming it again, adds none (section 2)
	}
	c := &Candidate{Peer: Peer{p.ID, at, copyRegion(p.Region)}, Sources: union(nil, sources), Named: named,
		Payer: t.payer(sources), Group: groupOfFirst(at)}
	if !named {
		c.Given = now
	}
	if t.unplaced.get(p.ID) != nil && !t.wanted(c) {
		return false // proven a short while ago, and there was no place for it
	}
	if !t.makeRoom(c, now) {
		return false // MSH-028: 1,024 places, of which one source fills at most 256
	}
	t.candidates = append(t.candidates, c)
	t.named[p.ID] = c
	t.paid[c.Payer]++
	return true
}

// correct takes the addresses that a person gave for a candidate. A stranger may have
// named the node before, with addresses that lead nowhere. Then a valid card would not
// be enough to join (MSH-025).
func (c *Candidate) correct(at []Address, region *Region) bool {
	isNew := func(a Address) bool { return !slices.Contains(c.At, a) }
	if len(at) == 0 || !c.Named && !slices.ContainsFunc(at, isNew) {
		return false
	}
	for _, a := range c.At {
		if len(at) < cardAt && !slices.Contains(at, a) {
			at = append(at, a)
		}
	}
	c.At, c.Group = at, groupOfFirst(at)
	c.Named, c.Region, c.Tries = false, copyRegion(region), 0 // the region was the word of the stranger too
	return true
}

// hasOther tells whether at has an address that this contact did not give itself. A
// contact that has moved is found again only through a card with its new address:
// while no other contact answers it is never removed (MSH-032).
func (c *Contact) hasOther(at []Address) bool {
	return slices.ContainsFunc(at, func(a Address) bool { return a != c.Used && !slices.Contains(c.At, a) })
}

// shortAt keeps the first 4 addresses that this node can use. As many as a card has.
func (t *Table) shortAt(at []Address, named bool) []Address {
	out, usable := make([]Address, 0, cardAt), t.usable(named)
	for _, a := range at {
		if len(out) < cardAt && len(a.Address) <= addressSize && usable(a) {
			out = append(out, a)
		}
	}
	return out
}

// usable is Usable and, for an address that another node named, the last row of
// MSH-028. A person may name a host in the own network.
func (t *Table) usable(named bool) func(Address) bool {
	return func(a Address) bool {
		if !t.Usable(a) {
			return false
		}
		ip, err := netip.ParseAddr(HostOf(a.Binding, a.Address))
		return err != nil || !named || MayConnect(ip, t.mesh)
	}
}

func groupOfFirst(at []Address) string {
	if len(at) == 0 {
		return ""
	}
	return Group(at[0].Binding, at[0].Address, netip.Addr{})
}

// payer chooses the source that pays for a new place: the one that pays for the fewest.
func (t *Table) payer(sources []string) string {
	payer := sourcesOrNone(sources)[0]
	for _, s := range sources {
		if t.paid[s] < t.paid[payer] {
			payer = s
		}
	}
	return payer
}

// makeRoom tells whether a new candidate gets a place. When its source is at the
// limit, or the list is full, somebody has to go for it: first a candidate that was
// tried in vain or could not become a contact now. When there is none, the newest one
// of the source with the most places goes for a source that has fewer. One that a
// person named goes only for another one that a person named. So strangers cannot fill
// the list and keep out the card of a friend (MSH-025).
func (t *Table) makeRoom(c *Candidate, now time.Time) bool {
	from := c.Payer
	if t.paid[c.Payer] < sourcePlaces {
		if len(t.candidates) < candidatePlaces {
			return true
		}
		from = t.mostPaid()
	}
	if !t.wanted(c) {
		return false
	}
	sameSource := t.paid[c.Payer] >= sourcePlaces
	i := slices.IndexFunc(t.candidates, func(o *Candidate) bool {
		return (!sameSource || o.Payer == from) && !o.open(now) && (o.inVain(now) || !t.wanted(o))
	})
	fewer := t.paid[c.Payer]+1 < t.paid[from]
	if i < 0 && (fewer || !c.Named) {
		for k, o := range slices.Backward(t.candidates) {
			if o.Payer == from && !o.open(now) && (o.Named || fewer && !c.Named) {
				i = k
				break
			}
		}
	}
	if i >= 0 {
		t.dropCandidate(t.candidates[i])
	}
	return i >= 0
}

func (t *Table) mostPaid() (source string) {
	for s, n := range t.paid {
		if n > t.paid[source] || n == t.paid[source] && s < source {
			source = s
		}
	}
	return source
}

// open tells whether an attempt to a candidate can still be open, or is too near for
// another one: an attempt ends after 600 s in any case. If the candidate were dropped
// now, its sources would be lost when it answers.
func (c *Candidate) open(now time.Time) bool { return c.Tries > 0 && now.Sub(c.Tried) < hostSpacing }

// inVain tells whether a candidate has had its chance. One that a person named has
// a day, and at least three tries, before it makes room.
func (c *Candidate) inVain(now time.Time) bool {
	return !c.given(now) && (c.Tries >= candidateTries || c.Named && c.Tries > 0)
}

// given tells whether a person named the candidate within the last 24 hours. Then it
// follows the row "Retry of a contact" of MSH-028, as a proven contact does, and not the
// row for all other hosts: its node may have been off at the first attempt.
func (c *Candidate) given(now time.Time) bool {
	return !c.Named && !c.Given.IsZero() && since(c.Given, now) < GivenFor
}

// FromPerson tells whether a person gave this address of a candidate within the last
// 24 hours, so that an attempt does not depend on the attempts to its host before.
func (t *Table) FromPerson(id string, a Address, now time.Time) bool {
	c := t.named[id]
	return c != nil && c.given(now) && slices.Contains(c.At, a)
}

func (t *Table) dropCandidate(c *Candidate) {
	if t.aside[c.ID] == c {
		delete(t.aside, c.ID)
	} else {
		t.detach(c)
	}
	t.forgetAddresses(c.ID)
}

// detach takes a candidate out of the list and frees the place its source paid for.
func (t *Table) detach(c *Candidate) {
	t.candidates = slices.DeleteFunc(t.candidates, func(o *Candidate) bool { return o == c })
	delete(t.named, c.ID)
	if t.paid[c.Payer]--; t.paid[c.Payer] <= 0 {
		delete(t.paid, c.Payer)
		delete(t.turns, c.Payer)
	}
}

// ---- proofs, answers and failures ----

// Proof has what a client saw when it connected to a node (MSH-026).
type Proof struct {
	Verified     bool     // identity records, delegation and current wwap.node record
	InRecord     bool     // the connection went to an address in that record
	Pins         []string // the pins of that locator
	TLSKey       string   // digest of the key that the other side used
	SignedAnswer bool     // it signed a wwap.found for a fresh nonce
	Answered     bool     // it gave a well-formed answer to a find
}

// Check tells whether the node is a proven contact, and whether private records
// may go over this connection. When pins are present one of them has to match
// (MSH-009), and a signature does not help. Without a match somebody in between
// can pass on question and answer, so nothing private goes there.
func (p Proof) Check() (contact, private bool) {
	matched := slices.Contains(p.Pins, p.TLSKey)
	key := matched || len(p.Pins) == 0 && p.SignedAnswer
	contact = p.Verified && p.InRecord && p.Answered && key
	return contact, contact && matched
}

// Proven records that a node passed MSH-026 and tells whether it got a place in the
// lists of MSH-032. Without Now, one without a region gets none there and is a
// contact all the same, see listOf. With Now that contact stands in the list of the
// own region, and the result says so. A node that is known already keeps its age
// and its sources.
func (t *Table) Proven(c Contact, now time.Time) (placed bool) {
	if c.ID == "" || c.ID == t.self {
		return false
	}
	if c.Known.IsZero() {
		c.Known = now
	}
	if c.Group == "" {
		c.Group = Group(c.Used.Binding, c.Used.Address, c.IP)
	}
	if cand := t.named[c.ID]; cand != nil {
		c.Sources = union(cand.Sources, c.Sources)
		t.dropCandidate(cand)
	} else if cand := t.aside[c.ID]; cand != nil {
		c.Sources = union(cand.Sources, c.Sources)
		t.dropCandidate(cand)
	}
	if src, ok := t.kept[c.ID]; ok {
		c.Sources = union(src, c.Sources)
		delete(t.kept, c.ID)
	}
	old := t.known(c.ID)
	if old != nil { // a former contact is known since its first proof
		c.Sources = union(old.Sources, c.Sources)
		if old.Known.Before(c.Known) {
			c.Known = old.Known
		}
	}
	c.Sources = union(nil, c.Sources)
	c.Region = copyRegion(c.Region)
	c.Answered, c.Fails, c.Unanswered, c.Retry = now, nil, 0, time.Time{}
	if c.IP.IsValid() {
		if t.Now {
			t.ProvedHostAt(c.IP, c.Used.Address, c.ID, now)
		} else {
			t.hosts.Attempted(HostKey(c.IP), true, now)
		}
	}
	placed = t.settle(&c, old)
	if t.Now {
		return placed
	}
	return placed && (t.own == nil || c.Region != nil)
}

// settle gives a proven node its place, or remembers it without one. old is what
// was known about it.
func (t *Table) settle(c, old *Contact) bool {
	held := t.contacts[c.ID]
	if held != nil {
		list, was := t.listOf(c.Region), t.listOf(held.Region)
		t.remove(held)
		if list == was && c.Group == held.Group {
			*held = *c
			t.put(list, held) // the same place, whatever the group limit says now
			return true
		}
		t.groups[held.Group]++ // it is still a contact while it looks for another place
		defer func() {
			if t.groups[held.Group]--; t.groups[held.Group] <= 0 {
				delete(t.groups, held.Group)
			}
		}()
	}
	if t.place(c) {
		t.former.remove(c.ID)
		t.unplaced.remove(c.ID)
		return true
	}
	switch {
	case held != nil:
		t.rememberFormer(c)
	case old != nil && t.former.get(c.ID) == old:
		*old = *c
	default:
		t.unplaced.add(c)
	}
	return false
}

// Answered records a well-formed answer of a proven node.
func (t *Table) Answered(id string, now time.Time) {
	if c := t.known(id); c != nil {
		c.Answered, c.Fails, c.Unanswered, c.Retry = now, nil, 0, time.Time{}
	}
}

// States records the region in an answer of a proven node, nil when the answer states none, and tells whether it is another
// one than before. The region of a contact is the one that its last answer states (section 2), so it can stand in another
// list from now on. When it finds no place there, it is a former contact.
func (t *Table) States(id string, r *Region) (changed bool) {
	old := t.known(id)
	if old == nil || old.Region == nil && r == nil || old.Region != nil && r != nil && *old.Region == *r {
		return false
	}
	c := *old
	c.Region = copyRegion(r)
	t.settle(&c, old)
	return true
}

// Failed records a question without a well-formed answer or an error code. The contact
// loses its place after three or more in a row over at least 10 minutes (MSH-032), but
// not while no other contact answers: then the fault is probably in the own connection.
// With Now that answer falls strictly between the last two failures. Without Now an
// answer stored up to 300 s ahead of this failure still counts.
func (t *Table) Failed(id string, now time.Time) (removed bool) {
	c := t.contacts[id]
	if c == nil {
		return false
	}
	if len(c.Fails) > 0 && c.Fails[0].After(now) { // stored with a clock that was ahead
		c.Fails = nil
	}
	c.Fails, c.Unanswered = append(c.Fails, now), c.Unanswered+1
	if len(c.Fails) > failsKept {
		c.Fails = slices.Delete(c.Fails, 1, 2)
	}
	n := len(c.Fails)
	c.Retry = now.Add(RetryWait(n, t.rnd))
	if n < failsToLose || now.Sub(c.Fails[0]) < failsSpan || !t.answeredBetween(id, c.Fails[n-2], now) {
		return false
	}
	t.lose(c)
	return true
}

// Code records an error code from this contact. The question did not fail, so the
// row of failed questions begins again (MSH-032). It is not an answer, and it does
// not count for another contact that may lose its place. Without Now it does nothing.
func (t *Table) Code(id string) {
	if !t.Now {
		return
	}
	if c := t.contacts[id]; c != nil {
		c.Fails, c.Unanswered = nil, c.Unanswered+1
	}
}

// WaitUntil notes that a contact is not asked before an instant although no question to it
// failed: it answered BUSY.
func (t *Table) WaitUntil(id string, at time.Time) {
	if c := t.contacts[id]; c != nil && at.After(c.Retry) {
		c.Retry = at
	}
}

// NetworkReturned ends the waits of all contacts when none is live: the questions failed because this node had no network
// (MSH-028). A real node calls it when the addresses of the machine come back or change.
func (t *Table) NetworkReturned(now time.Time) {
	if len(t.Live(now)) > 0 {
		return
	}
	for _, c := range t.contacts {
		if len(c.Fails) > 0 { // the wait after BUSY goes on
			c.Retry = time.Time{}
		}
	}
}

// Heard ends the waits for a host from which a connection came (MSH-028): that of a
// contact at its proven address, and that of an address that a person gave. The source
// address of a TCP connection cannot be invented, so nobody can use this to send the
// node to a third party.
func (t *Table) Heard(host string, now time.Time) {
	if ip, err := netip.ParseAddr(host); err == nil {
		host = t.hostKey(ip)
	}
	for _, c := range t.contacts {
		if c.IP.IsValid() && t.hostKey(c.IP) == host {
			c.Retry = time.Time{}
		}
	}
	for _, c := range t.candidates {
		if c.given(now) && slices.ContainsFunc(c.At, func(a Address) bool {
			ip, err := netip.ParseAddr(HostOf(a.Binding, a.Address))
			return err == nil && t.hostKey(ip) == host
		}) {
			c.Next = time.Time{}
		}
	}
}

// AtHost gives the contact whose proven address is a host, when it is the only one there.
func (t *Table) AtHost(host string) *Contact {
	if ip, err := netip.ParseAddr(host); err == nil {
		host = t.hostKey(ip)
	}
	var one *Contact
	for _, c := range t.contacts {
		if c.IP.IsValid() && t.hostKey(c.IP) == host {
			if one != nil {
				return nil
			}
			one = c
		}
	}
	return one
}

// Due tells whether a contact may be asked again (MSH-028). A wait lasts 3,600 s at
// most, so a longer one was stored with a clock that was ahead.
func (c *Contact) Due(now time.Time) bool {
	return !now.Before(c.Retry) || c.Retry.Sub(now) > retryMost
}

// answeredBetween tells whether another contact answered after at and before this
// failure. Without Now, an answer stored up to 300 s ahead of now still counts, and
// the contact itself counts. With Now the window is strict and the contact itself
// does not count: the text says another contact, between the last two.
func (t *Table) answeredBetween(id string, at, now time.Time) bool {
	for _, c := range t.contacts {
		if !c.Answered.After(at) {
			continue
		}
		if t.Now {
			if c.ID != id && c.Answered.Before(now) {
				return true
			}
			continue
		}
		if !c.Answered.After(now.Add(clockSlack)) {
			return true
		}
	}
	return false
}

// ---- reading ----

// Contacts gives all contacts, also those without a region, known longest first.
func (t *Table) Contacts() []*Contact { return slices.Clone(t.aged) }

func (t *Table) Get(id string) *Contact { return t.contacts[id] }

// Own is the own region, or nil.
func (t *Table) Own() *Region { return copyRegion(t.own) }

// ClockConfirmed brings past observations back to the confirmed wall time
// when they lie ahead of it (MSH-031). Retry deadlines stay in place.
func (t *Table) ClockConfirmed(now time.Time) {
	for _, list := range [][]*Contact{t.aged, t.former.list, t.unplaced.list} {
		for _, c := range list {
			c.confirmed(now)
		}
	}
	for _, list := range []map[string]*Candidate{t.named, t.aside} {
		for _, c := range list {
			c.Tried = notAhead(c.Tried, now)
			c.Given = notAhead(c.Given, now)
		}
	}
	for id, at := range t.turns {
		t.turns[id] = notAhead(at, now)
	}
}

func (c *Contact) confirmed(now time.Time) {
	c.Known = notAhead(c.Known, now)
	c.Answered = notAhead(c.Answered, now)
	for i, at := range c.Fails {
		c.Fails[i] = notAhead(at, now)
	}
}

// Live gives the contacts that answered within the last 30 minutes.
func (t *Table) Live(now time.Time) []*Contact {
	return keep(t.Contacts(), func(c *Contact) bool { return c.Live(now) })
}

func keep(list []*Contact, ok func(*Contact) bool) []*Contact {
	return slices.DeleteFunc(list, func(c *Contact) bool { return !ok(c) })
}

// Reference gives the reference bits of this node (section 2).
func (t *Table) Reference() int {
	if t.own != nil {
		return t.own.Bits
	}
	var regions []*Region
	for _, c := range t.contacts {
		regions = append(regions, c.Region)
	}
	return ReferenceBits(t.own, regions)
}

func peers(list []*Contact) []Peer {
	out := make([]Peer, 0, len(list))
	for _, c := range list {
		out = append(out, c.Peer())
	}
	return out
}

// Peer is the entry of a contact in `near`: the proven address first, and at most
// 4 of them.
func (c *Contact) Peer() Peer {
	at := []Address{c.Used}
	for _, a := range c.At {
		if a != c.Used && len(at) < cardAt {
			at = append(at, a)
		}
	}
	if c.Used == (Address{}) {
		at = at[1:]
	}
	return Peer{c.ID, at, copyRegion(c.Region)}
}

// ---- present MSH-028 ----

const (
	kindPerson = iota
	kindNear
	kindRecord
)

func (t *Table) kind(c *Candidate) int {
	switch {
	case c == nil || !c.Named:
		return kindPerson
	case c.Record:
		return kindRecord
	default:
		return kindNear
	}
}

// introducePerson adds a node a person gave, by card, by hand or, when pack is
// set, in a pack. A pack can pass the 1,024 places, as a card can, and it does
// not come first.
func (t *Table) introducePerson(p Peer, source string, pack bool, now time.Time) bool {
	if p.ID == "" || p.ID == t.self {
		return false
	}
	if len(p.At) > 0 {
		t.orderAddresses(p.ID, p.At, true)
	}
	if old := t.named[p.ID]; old != nil {
		before, was := slices.Clone(old.Sources), t.kind(old)
		t.addSource(p.ID, source)
		changed := !slices.Equal(before, old.Sources)
		if !pack {
			old.Named, old.Record, old.FromGroup = false, false, ""
			old.Given, old.Next = now, time.Time{}
			if p.Region != nil {
				old.Region = copyRegion(p.Region)
			}
			t.applyAddrs(old)
			changed = changed || was != kindPerson
		}
		return changed
	}
	if t.contacts[p.ID] != nil || t.unplaced.get(p.ID) != nil || t.kept[p.ID] != nil {
		before := slices.Clone(t.sourcesOf(p.ID))
		t.addSource(p.ID, source)
		return !slices.Equal(before, t.sourcesOf(p.ID))
	}
	sources := []string{source}
	if old := t.former.get(p.ID); old != nil {
		t.addSource(p.ID, source)
		sources = slices.Clone(old.Sources)
	}
	how := kindPerson
	if pack {
		how = kindNear
	}
	return t.admit(p, sources, how, true, "", now)
}

func (t *Table) namedByNow(by string, p Peer, now time.Time) bool {
	from := t.known(by)
	if from == nil || p.ID == "" || p.ID == t.self || p.ID == by {
		return false
	}
	if t.named[p.ID] != nil || t.contacts[p.ID] != nil || t.unplaced.get(p.ID) != nil || t.kept[p.ID] != nil {
		if len(p.At) > 0 {
			t.orderAddresses(p.ID, p.At, false)
		}
		return false
	}
	sources := from.Sources
	if old := t.former.get(p.ID); old != nil {
		sources = old.Sources
	}
	if !t.admit(p, sources, kindNear, false, "", now) {
		return false
	}
	if len(p.At) > 0 {
		t.orderAddresses(p.ID, p.At, false)
	}
	return true
}

func (t *Table) recordFrom(p Peer, holderSources []string, fromGroup string, now time.Time) bool {
	if p.ID == "" || p.ID == t.self {
		return false
	}
	if old := t.named[p.ID]; old != nil {
		if len(p.At) > 0 {
			t.orderAddresses(p.ID, p.At, false)
		}
		if t.kind(old) == kindNear {
			old.Record, old.FromGroup = true, ""
			return true
		}
		return false
	}
	if t.contacts[p.ID] != nil || t.unplaced.get(p.ID) != nil || t.kept[p.ID] != nil {
		if len(p.At) > 0 {
			t.orderAddresses(p.ID, p.At, false)
		}
		return false
	}
	sources := holderSources
	stranger := len(holderSources) == 0 && t.former.get(p.ID) == nil
	if old := t.former.get(p.ID); old != nil {
		sources = old.Sources
	}
	if stranger {
		if fromGroup == "" {
			fromGroup = groupOfFirst(t.addressList(p.ID, p.At))
		}
		if fromGroup == "" {
			fromGroup = "?"
		}
		if t.brought(fromGroup) >= groupPlaces {
			return false
		}
	} else {
		fromGroup = ""
	}
	if !t.admit(p, sources, kindRecord, false, fromGroup, now) {
		return false
	}
	if len(p.At) > 0 {
		t.orderAddresses(p.ID, p.At, false)
	}
	return true
}

func (t *Table) brought(group string) int {
	n := 0
	for _, c := range t.candidates {
		if c.FromGroup == group {
			n++
		}
	}
	return n
}

// admit stores one candidate. person is set for a card and for a pack, which may
// pass 1,024 places and may not pass 256 of their earliest source. The earliest
// source pays, and it is not changed later. A full list ignores any other name.
func (t *Table) admit(p Peer, sources []string, how int, person bool, fromGroup string, now time.Time) bool {
	src := union(nil, sources)
	if src == nil {
		src = []string{}
	}
	first := sourcesOrNone(src)[0]
	if t.paid[first] >= sourcePlaces {
		return false
	}
	if !person && len(t.candidates) >= candidatePlaces {
		return false
	}
	named := how != kindPerson
	at := t.shortAt(t.addressList(p.ID, p.At), named)
	c := &Candidate{
		Peer:    Peer{ID: p.ID, At: at, Region: copyRegion(p.Region)},
		Sources: src, Payer: first, Group: groupOfFirst(at),
		Named: named, Record: how == kindRecord, FromGroup: fromGroup,
	}
	if how == kindPerson {
		c.Given = now
	}
	t.candidates = append(t.candidates, c)
	t.named[p.ID] = c
	t.paid[first]++
	return true
}

// OrderAddresses stores the addresses of a node in the order they are tried.
// Addresses a person gave come first (MSH-028).
func (t *Table) OrderAddresses(id string, at []Address, person bool) []Address {
	if !t.Now {
		return slices.Clone(at)
	}
	return t.orderAddresses(id, at, person)
}

func (t *Table) orderAddresses(id string, at []Address, person bool) []Address {
	if t.addrs == nil {
		t.addrs = map[string][]Address{}
	}
	var merged []Address
	if person {
		merged = append(append([]Address{}, at...), t.addrs[id]...)
	} else {
		merged = append(append([]Address{}, t.addrs[id]...), at...)
	}
	out := make([]Address, 0, min(len(merged), addressHistory))
	for _, a := range merged {
		if len(out) < addressHistory && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	_, held := t.addrs[id]
	if len(out) > 0 && (held || t.holds(id) || len(t.addrs) < addressStrangers) {
		t.addrs[id] = out
	} else if held {
		delete(t.addrs, id)
	}
	if c := t.named[id]; c != nil {
		t.applyAddrs(c)
	}
	return slices.Clone(out)
}

// forgetAddresses releases input that did not become a candidate or proven node.
func (t *Table) forgetAddresses(id string) {
	if !t.holds(id) {
		delete(t.addrs, id)
	}
}

func (t *Table) addressList(id string, at []Address) []Address {
	if len(t.addrs[id]) > 0 {
		return t.addrs[id]
	}
	return at
}

func (t *Table) applyAddrs(c *Candidate) {
	if at := t.addrs[c.ID]; len(at) > 0 {
		c.At = t.shortAt(at, c.Named)
		c.Group = groupOfFirst(c.At)
	}
}

func (t *Table) peerOf(c *Candidate) Peer {
	p := c.Peer
	p.Region = copyRegion(c.Region)
	if at := t.addrs[c.ID]; len(at) > 0 {
		p.At = slices.Clone(at)
	} else {
		p.At = slices.Clone(c.At)
	}
	return p
}

// Turn is the candidate tried now. drawn is a random order of the names. proves
// holds those that prove the named identity, waits those whose retry is not due,
// busy those that answer BUSY and stay, and noPlace those for which MSH-032 has
// no place or whose host may not be tried. The order is that of the reference.
func (t *Table) Turn(drawn, proves, waits, noPlace, busy []string) (string, bool) {
	return t.turn(drawnPick(drawn), setOf(proves), setOf(waits), setOf(noPlace), setOf(busy), false)
}

func (t *Table) nextCandidateNow(now time.Time) (Peer, bool) {
	waits, noPlace := map[string]bool{}, map[string]bool{}
	for _, c := range t.candidates {
		if c.Next.After(now) {
			waits[c.ID] = true
			continue
		}
		if !t.wanted(c) || !t.hostOK(c, now) {
			noPlace[c.ID] = true
		}
	}
	id, ok := t.turn(func(recs []*Candidate) *Candidate { return recs[t.rnd.IntN(len(recs))] }, nil, waits, noPlace, nil, true)
	if !ok {
		return Peer{}, false
	}
	c := t.named[id]
	if c == nil {
		c = t.aside[id]
	}
	if c == nil {
		return Peer{}, false
	}
	if t.named[id] != nil && t.kind(c) == kindPerson {
		t.tries(c, now)
	}
	return t.peerOf(c), true
}

// turn follows Known.turn. deferProof keeps the sources of a candidate that is
// tried now, until the attempt ends: the caller does not yet know whether it proves.
func (t *Table) turn(pick func([]*Candidate) *Candidate, proves, waits, noPlace, busy map[string]bool, deferProof bool) (string, bool) {
	for _, c := range t.candidates {
		if t.kind(c) != kindPerson || waits[c.ID] || noPlace[c.ID] {
			continue
		}
		if proves[c.ID] {
			t.remember(c)
		}
		return c.ID, true
	}
	for {
		var recs, nears []*Candidate
		for _, c := range t.candidates {
			if waits[c.ID] {
				continue
			}
			switch t.kind(c) {
			case kindRecord:
				recs = append(recs, c)
			case kindNear:
				nears = append(nears, c)
			}
		}
		if len(recs)+len(nears) == 0 {
			return "", false
		}
		var c *Candidate
		if len(recs) > 0 && (!t.preferNear || len(nears) == 0) {
			c = pick(recs)
			t.preferNear = true
		} else {
			c = nears[0]
			t.preferNear = false
		}
		if busy[c.ID] && !noPlace[c.ID] {
			return c.ID, true
		}
		switch {
		case proves[c.ID] && !noPlace[c.ID]:
			t.remember(c)
		case deferProof && !noPlace[c.ID]:
			t.takeOut(c)
		default:
			t.dropCandidate(c)
		}
		if !noPlace[c.ID] {
			return c.ID, true
		}
	}
}

func (t *Table) remember(c *Candidate) {
	sources := slices.Clone(c.Sources)
	t.detach(c)
	delete(t.aside, c.ID)
	if t.kept == nil {
		t.kept = map[string][]string{}
	}
	if sources == nil {
		sources = []string{}
	}
	t.kept[c.ID] = sources
}

func (t *Table) takeOut(c *Candidate) {
	c.pos = slices.Index(t.candidates, c)
	t.detach(c)
	if t.aside == nil {
		t.aside = map[string]*Candidate{}
	}
	t.aside[c.ID] = c
}

// Keep puts a candidate back after BUSY. until is the instant it may be tried again.
func (t *Table) Keep(id string, until time.Time) {
	c := t.aside[id]
	if c == nil {
		if c = t.named[id]; c != nil && until.After(c.Next) {
			c.Next = until
		}
		return
	}
	delete(t.aside, id)
	c.Next = until
	i := c.pos
	if i < 0 || i > len(t.candidates) {
		i = len(t.candidates)
	}
	t.candidates = slices.Insert(t.candidates, i, c)
	t.named[id] = c
	t.paid[c.Payer]++
}

// Forget drops a candidate whose attempt ended without BUSY and without a proof.
func (t *Table) Forget(id string) {
	if c := t.aside[id]; c != nil {
		delete(t.aside, id)
	}
	t.forgetAddresses(id)
}

func setOf(ids []string) map[string]bool {
	if len(ids) == 0 {
		return nil
	}
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func drawnPick(drawn []string) func([]*Candidate) *Candidate {
	at := make(map[string]int, len(drawn))
	for i, id := range drawn {
		if _, ok := at[id]; !ok {
			at[id] = i
		}
	}
	miss := len(drawn) + 1
	return func(recs []*Candidate) *Candidate {
		best, bi := recs[0], miss
		if i, ok := at[best.ID]; ok {
			bi = i
		}
		for _, c := range recs[1:] {
			i := miss
			if n, ok := at[c.ID]; ok {
				i = n
			}
			if i < bi {
				best, bi = c, i
			}
		}
		return best
	}
}

func (t *Table) hostKey(ip netip.Addr) string {
	if t.Now {
		return HostSpan(ip)
	}
	return HostKey(ip)
}

func (t *Table) hostOK(c *Candidate, now time.Time) bool {
	if c.given(now) {
		return !now.Before(c.Next)
	}
	if c.open(now) {
		return false
	}
	return t.someHost(c, func(host, addr string) bool { return t.MayAttemptAt(host, addr, c.ID, now) })
}

func (t *Table) someHost(c *Candidate, ok func(host, addr string) bool) bool {
	return slices.ContainsFunc(c.At, func(a Address) bool {
		ip, err := netip.ParseAddr(HostOf(a.Binding, a.Address))
		if err != nil {
			return true
		}
		return ok(t.hostKey(ip), a.Address)
	})
}

// AnswersBusy records that the host answered BUSY, so the last attempt did not
// fail. retry is retry_after_seconds, or nil when the answer gave none. The result
// is the shortest and the longest wait before another attempt, in seconds.
func (t *Table) AnswersBusy(ip netip.Addr, retry *int64) [2]int64 {
	return t.AnswersBusyAt(t.hostKey(ip), "", "", retry)
}

// AnswersBusyKey is AnswersBusy for a host key that is already HostSpan or HostKey.
func (t *Table) AnswersBusyKey(host string, retry *int64) [2]int64 {
	return t.AnswersBusyAt(host, "", "", retry)
}

// AnswersBusyAt records BUSY for one (address, node) at host under the present
// MSH-028, ending only that open attempt without touching another node's failures.
func (t *Table) AnswersBusyAt(host, addr, node string, retry *int64) [2]int64 {
	var n int
	if t.Now {
		n = t.hosts.noteBusyAt(host, addr, node)
	} else {
		n = t.hosts.noteBusy(host)
	}
	if retry != nil {
		return [2]int64{*retry, *retry}
	}
	return [2]int64{0, int64(RetryLimit(n) / time.Second)}
}

// ProvedHost forgets the last attempt: the other side proved the identity that was named.
func (t *Table) ProvedHost(ip netip.Addr) { t.ProvedKey(t.hostKey(ip)) }

// ProvedKey is ProvedHost for a host key that is already HostSpan or HostKey.
func (t *Table) ProvedKey(host string) {
	if t.Now {
		t.hosts.provedAt(host, "", "", t.hosts.seen)
		return
	}
	t.hosts.popTry(host)
	delete(t.hosts.busy, host)
}

// ProvedHostAt records that node was proved at (ip, addr) at now under the present
// MSH-028, ending its open attempt and ending the host limit for (node, addr) only.
func (t *Table) ProvedHostAt(ip netip.Addr, addr, node string, now time.Time) {
	t.ProvedKeyAt(t.hostKey(ip), addr, node, now)
}

// ProvedKeyAt is ProvedHostAt for a host key that is already HostSpan or HostKey.
func (t *Table) ProvedKeyAt(host, addr, node string, now time.Time) {
	if t.Now {
		t.hosts.provedAt(host, addr, node, now)
		return
	}
	t.hosts.Attempted(host, true, now)
}

// FailedHost marks the open attempt for (addr, node) at ip as failed, freeing its
// open slot while keeping it in the 24-hour count.
func (t *Table) FailedHost(ip netip.Addr, addr, node string) {
	t.FailedKey(t.hostKey(ip), addr, node)
}

// FailedKey is FailedHost for a host key that is already HostSpan or HostKey.
func (t *Table) FailedKey(host, addr, node string) {
	if t.Now {
		t.hosts.failedAt(host, addr, node)
	}
}

// CancelAttemptKey removes an open attempt for (addr, node) at host without
// counting it as a failure or recording a proof.
func (t *Table) CancelAttemptKey(host, addr, node string) {
	if t.Now {
		t.hosts.removeOpen(host, addr, node)
	}
}

// ---- whom to try and to ask ----

// NextCandidate gives the next node to try, among those that MSH-028 allows now.
// It takes one whose list has the fewest contacts, then of the source that had no
// turn for longest, and draws lots among those left. With the oldest one first all
// nodes would choose the few that everybody is told first. A node for which there
// is no place now is not tried.
func (t *Table) NextCandidate(now time.Time) (Peer, bool) {
	if t.Now {
		return t.nextCandidateNow(now)
	}
	t.dropInVain(now)
	var best *Candidate
	bestRoom, equal := 0, 0
	for _, c := range t.candidates {
		room := t.room(c)
		order := -1
		if best != nil {
			order = cmp.Compare(room, bestRoom)
		}
		if order == 0 && c.Payer != best.Payer {
			order = t.turns[c.Payer].Compare(t.turns[best.Payer])
		}
		if order > 0 || !t.wanted(c) || !t.allowed(c, now) {
			continue
		}
		if equal++; order < 0 {
			equal = 1
		}
		if t.rnd.IntN(equal) == 0 {
			best, bestRoom = c, room
		}
	}
	if best == nil {
		return Peer{}, false
	}
	t.tries(best, now)
	return best.Peer, true
}

func (t *Table) tries(c *Candidate, now time.Time) {
	c.Tries, c.Tried = c.Tries+1, now
	if c.given(now) {
		c.Next = now.Add(RetryWait(c.Tries, t.rnd))
	}
	t.turns[c.Payer] = now
}

// Trying notes an attempt to a candidate beside the turns of the timer, as with a card
// that a person has just taken.
func (t *Table) Trying(id string, now time.Time) {
	if c := t.named[id]; c != nil {
		t.tries(c, now)
	}
}

// dropInVain forgets candidates that failed three times. One that a person named
// stays, and gets three attempts on the next day too, until it answers: the friend on
// the only card of a node may be away for a day (MSH-025).
func (t *Table) dropInVain(now time.Time) {
	for _, c := range slices.Clone(t.candidates) {
		c.Tried = notAhead(c.Tried, now)
		k := t.contacts[c.ID]
		if c.Tries >= candidateTries && !c.open(now) && (c.Named || k != nil && len(k.Fails) == 0) {
			t.dropCandidate(c)
		}
	}
}

// newest is younger than every contact.
var newest = time.Unix(1<<40, 0)

// wanted tells whether a candidate could get a place now, as far as its name in
// a card or in `near` tells its region and address group. Without an address that
// this node can use it could not.
func (t *Table) wanted(c *Candidate) bool {
	switch {
	case c.Group == "":
		return false
	case t.contacts[c.ID] != nil: // a card brought another address for it
		return true
	case !t.Now && c.Region == nil && t.own != nil: // a card does not tell the region
		return !c.Named || len(t.contacts) < enoughLive
	}
	known := newest
	if f := t.former.get(c.ID); f != nil {
		known = f.Known
	}
	if t.Now {
		_, ok := t.rivalNow(t.listOf(c.Region), &Contact{Group: c.Group, Region: c.Region, Known: known})
		return ok
	}
	_, ok := t.rival(t.listOf(c.Region), c.Group, known)
	return ok
}

// room orders candidates by the number of contacts in the list where they would
// go. A node from a card is tried at once, and one that is said to have no region last.
func (t *Table) room(c *Candidate) int {
	if c.Region == nil && t.own != nil {
		if c.Named {
			return ownPlaces
		}
		return 0
	}
	if l := t.places[t.listOf(c.Region)]; l != nil {
		return len(l.contacts)
	}
	return 0
}

// allowed tells whether a candidate has an address whose host may be tried now.
// The host behind a name is known only after it was resolved, so the caller asks
// MayAttempt again before it connects.
func (t *Table) allowed(c *Candidate, now time.Time) bool {
	if c.given(now) {
		return !now.Before(c.Next)
	}
	return !c.open(now) && c.anyHost(func(host string) bool { return t.MayAttempt(host, now) })
}

// anyHost tells whether ok holds for the host of one of the addresses. A name counts
// as a host for which it holds.
func (c *Candidate) anyHost(ok func(host string) bool) bool {
	return slices.ContainsFunc(c.At, func(a Address) bool {
		ip, err := netip.ParseAddr(HostOf(a.Binding, a.Address))
		return err != nil || ok(HostKey(ip))
	})
}

// MayAttempt tells whether a connection to a host may be opened now (MSH-028).
func (t *Table) MayAttempt(host string, now time.Time) bool {
	return t.MayAttemptAt(host, "", "", now)
}

// MayAttemptAt tells whether a connection for (addr, node) at host may be opened now.
func (t *Table) MayAttemptAt(host, addr, node string, now time.Time) bool {
	if t.Now {
		return t.hosts.mayOpenAt(host, addr, node, now)
	}
	return t.hosts.May(host, now)
}

// BeginAttempt checks MayAttemptAt and records an open attempt when allowed and not
// already proved at (host, addr, node). counted is true when an open attempt was added.
func (t *Table) BeginAttempt(host, addr, node string, now time.Time) (ok, counted bool) {
	if t.Now {
		return t.hosts.beginAt(host, addr, node, now)
	}
	if !t.hosts.May(host, now) {
		return false, false
	}
	t.hosts.Attempted(host, false, now)
	return true, true
}

// Try asks for one attempt to a host that a remote record names, and records it.
// It is NOT_WANTED for a host that is never used, and BUSY when it is too early.
func (t *Table) Try(ip netip.Addr, now time.Time) error {
	return t.TryFrom(ip, now, netip.Addr{}, false, time.Time{})
}

// TryFrom is Try with the two exceptions of the last row of MSH-028 and the 24 hours
// of an address a person gave. source is the address at the other end of the
// connection that brought the record, opened tells whether this node opened it,
// and given is when a person gave this address. A zero given means nobody did.
func (t *Table) TryFrom(ip netip.Addr, now time.Time, source netip.Addr, opened bool, given time.Time) error {
	return t.TryHost(ip, "", "", now, source, opened, given)
}

// TryHost is TryFrom for a named address (name, port and path) and expected node
// identity under the present MSH-028.
func (t *Table) TryHost(ip netip.Addr, addr, node string, now time.Time, source netip.Addr, opened bool, given time.Time) error {
	if !t.Now {
		if !MayConnect(ip, t.mesh) {
			return &wwap.Error{Code: "NOT_WANTED", Msg: "a host that is never used from a remote record"}
		}
		if !t.MayAttempt(HostKey(ip), now) {
			return &wwap.Error{Code: wwap.Busy, Msg: "too many attempts to this host"}
		}
		t.Attempted(HostKey(ip), false, now)
		return nil
	}
	if !given.IsZero() && since(given, now) < GivenFor {
		return nil
	}
	if given.IsZero() && !MayConnectFrom(ip, source, opened, t.mesh) {
		return &wwap.Error{Code: "NOT_WANTED", Msg: "a host that is never used from a remote record"}
	}
	if ok, _ := t.hosts.beginAt(HostSpan(ip), addr, node, now); !ok {
		return &wwap.Error{Code: wwap.Busy, Msg: "too many attempts to this host"}
	}
	return nil
}

// AsksSigned checks and records the second question with sign true of MSH-026.
// At the same host as the open attempt it belongs to that attempt; at another host
// it is an attempt of its own (MSH-028).
func (t *Table) AsksSigned(ip netip.Addr, addr, node string, now time.Time) error {
	if !t.Now {
		return t.Try(ip, now)
	}
	if !MayConnectFrom(ip, netip.Addr{}, false, t.mesh) {
		return &wwap.Error{Code: "NOT_WANTED", Msg: "a host that is never used from a remote record"}
	}
	if ok, _ := t.hosts.asksSignedAt(HostSpan(ip), addr, node, now); !ok {
		return &wwap.Error{Code: wwap.Busy, Msg: "too many attempts to this host"}
	}
	return nil
}

// AsksSignedKey is AsksSigned for a host key that is already HostSpan.
func (t *Table) AsksSignedKey(host, addr, node string, now time.Time) (ok, startedNew bool) {
	if t.Now {
		return t.hosts.asksSignedAt(host, addr, node, now)
	}
	return t.BeginAttempt(host, addr, node, now)
}

// Attempted records an attempt to a host when it begins, and again with
// answeredAsNode when the host turned out to be a node.
func (t *Table) Attempted(host string, answeredAsNode bool, now time.Time) {
	t.hosts.Attempted(host, answeredAsNode, now)
}

// CandidatesIn tells whether a candidate in a region is left to try (MSH-038). One that
// will not be tried is not left to try: it has no address that can be used, or no
// place could be free for it, or its host has had the attempts of this day. If it
// counted, one invented node could hold up the repair for ever.
func (t *Table) CandidatesIn(r Region) bool {
	return slices.ContainsFunc(t.candidates, func(c *Candidate) bool {
		if c.Region == nil || !r.Contains(*c.Region) || c.Tries >= candidateTries || !t.wanted(c) {
			return false
		}
		if t.Now {
			return t.someHost(c, func(host, addr string) bool { return !t.hosts.usedAt(host, addr, c.ID) })
		}
		return c.anyHost(func(host string) bool { return !t.hosts.Used(host) })
	})
}

// Candidates gives the number of candidates.
func (t *Table) Candidates() int { return len(t.candidates) }

// NextFormer gives one former contact at random, however often it failed before
// (MSH-029, MSH-036). One that answered more than 400 days ago is passed over and not
// deleted: a clock that is years ahead would delete all of them at once. The list has
// its limit anyway.
func (t *Table) NextFormer(now time.Time) (Contact, bool) {
	may := keep(t.Former(), func(c *Contact) bool { return now.Sub(c.Answered) <= formerLife })
	if len(may) == 0 {
		return Contact{}, false
	}
	return *may[t.rnd.IntN(len(may))], true
}

// Former gives the former contacts, lost longest ago first.
func (t *Table) Former() []*Contact { return slices.Clone(t.former.list) }

// NextContact gives one random contact that may be asked now, for `near`.
func (t *Table) NextContact(now time.Time) (Contact, bool) {
	may := keep(t.Contacts(), func(c *Contact) bool { return c.Due(now) })
	if len(may) == 0 {
		return Contact{}, false
	}
	return *may[t.rnd.IntN(len(may))], true
}

// Starts gives the first contacts of the 8 paths of a lookup, from different
// sources where possible (MSH-033).
func (t *Table) Starts() []Contact { return t.StartsFor(nil) }

// StartsFor does the same for a key: inside one source a contact with a higher
// level for the key comes first. Contacts that failed last come after the others.
func (t *Table) StartsFor(target *Region) []Contact {
	return t.startsFor(target, lookupPaths)
}

// startsFor is StartsFor with room for more than the first 8. The first 8 of a
// longer list are the same contacts in the same order.
func (t *Table) startsFor(target *Region, most int) []Contact {
	all := t.Contacts()
	if len(all) == 0 {
		all = slices.Clone(t.unplaced.list)
	}
	t.rnd.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	if target != nil {
		all = byLevel(all, *target, t.Reference())
	}
	slices.SortStableFunc(all, func(a, b *Contact) int {
		return min(len(a.Fails), 1) - min(len(b.Fails), 1)
	})
	return spread(all, most)
}

// spread takes contacts in order, so that each source has a turn before one has a
// second.
func spread(all []*Contact, most int) []Contact {
	var out []Contact
	turns := map[string]int{}
	for len(out) < most && len(all) > 0 {
		best, least := 0, -1
		for i, c := range all {
			if n := fewestTurns(c.Sources, turns); least < 0 || n < least {
				best, least = i, n
			}
			if least == 0 {
				break
			}
		}
		c := all[best]
		all = slices.Delete(all, best, best+1)
		out = append(out, *c)
		for _, s := range sourcesOrNone(c.Sources) {
			turns[s]++
		}
	}
	return out
}

// sourcesOrNone lets all nodes without a source count as one.
func sourcesOrNone(sources []string) []string {
	if len(sources) == 0 {
		return []string{""}
	}
	return sources
}

// fewestTurns gives the turns of that source which had the fewest.
func fewestTurns(sources []string, turns map[string]int) int {
	least := -1
	for _, s := range sourcesOrNone(sources) {
		if n := turns[s]; least < 0 || n < least {
			least = n
		}
	}
	return least
}

// ---- storing ----

type tableFile struct {
	Self       string               `json:"self"`
	Mesh       string               `json:"mesh"`
	Own        *Region              `json:"own"`
	Contacts   []*Contact           `json:"contacts"`
	Former     []*Contact           `json:"former"`
	Candidates []*Candidate         `json:"candidates"`
	Hosts      *Hosts               `json:"hosts"`
	Turns      map[string]time.Time `json:"turns,omitempty"`
}

// MarshalJSON gives everything that a node keeps across a restart (MSH-029).
func (t *Table) MarshalJSON() ([]byte, error) {
	return json.Marshal(tableFile{t.self, t.mesh, t.own, t.Contacts(), t.former.list, t.candidates, t.hosts, t.turns})
}

// LoadTable reads a stored table. It adds no source and no proof: a contact is as
// live as its last answer.
func LoadTable(b []byte, rnd *rand.Rand) (*Table, error) {
	var f tableFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, netMalformed("the stored contacts cannot be read: %v", err)
	}
	t := NewTable(f.Self, f.Mesh, f.Own, rnd)
	for _, c := range f.Contacts {
		if c != nil && t.contacts[c.ID] == nil {
			t.put(t.listOf(c.Region), c)
		}
	}
	for _, c := range f.Former {
		if c != nil {
			t.former.add(c)
		}
	}
	for _, c := range f.Candidates {
		if c != nil && t.named[c.ID] == nil {
			t.candidates, t.named[c.ID] = append(t.candidates, c), c
			t.paid[c.Payer]++
		}
	}
	if f.Hosts != nil {
		t.hosts = f.Hosts
	}
	if f.Turns != nil {
		t.turns = f.Turns
	}
	return t, nil
}
