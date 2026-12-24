package mesh

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Places of MSH-039, all for records of one type under one key.
const (
	keyPlaces      = 1024
	issuerPlaces   = 16
	networkPlaces  = 16 // from one address group, under a topic
	senderPlaces   = 8  // one address group brings at most this part of the records of a full key
	senderPart     = 4  // one address group fills at most this part of the store
	outsidePart    = 2  // records outside the own region fill at most this part
	urgentReserve  = 16 // a sixteenth of the room is for revocations and withdrawals
	identityPlaces = 1024
	identityBytes  = 4 << 20 // evidence of one identity, of which half can be delegations
)

const directoryMaxListings = 1048576 // ceiling for a directory's current listing set (MSH-039, MSH-041)

// places decides under which keys a record gets a place, and who has to leave. old
// are the records of the same slot that it replaces. The other keys are taken out of
// the record. It is refused with BUSY when it gets no place at all.
func (h *Holder) places(it *item, old []*item, now time.Time) (out []leave, err error) {
	var keys []ListKey
	var under []time.Time
	for i, k := range it.Keys {
		losers, ok := h.placeAt(it, old, k, now)
		if !ok {
			continue
		}
		keys = append(keys, k)
		if len(it.Under) > 0 {
			under = append(under, it.Under[i])
		}
		for _, x := range losers {
			out = append(out, leave{x.Name, k})
		}
	}
	if len(keys) == 0 {
		return nil, wwap.Refuse(wwap.Busy, "no place is free under the keys of this record")
	}
	it.Keys, it.Under = keys, under
	return out, nil
}

// placeAt decides for one key.
func (h *Holder) placeAt(it *item, old []*item, k ListKey, now time.Time) (losers []*item, ok bool) {
	l := h.index.get(k.Key())
	if l == nil {
		return nil, true
	}
	list := l.of(it.Type)
	if len(old) > 0 {
		list = slices.DeleteFunc(slices.Clone(list), func(x *item) bool { return slices.Contains(old, x) })
	}
	if isEvidence(it.Type) {
		return nil, it.Own || len(list) < identityPlaces // a chain with a hole is of no use, so nobody leaves
	}
	// Two records are always taken: one of this node (MSH-017), and the second of a
	// contradiction (MSH-006). Then somebody else leaves.
	must := it.Own || it.Slot != "" && slices.ContainsFunc(list, func(x *item) bool { return x.Slot == it.Slot })
	other := func(x *item) bool { return it.Slot == "" || x.Slot != it.Slot }
	if !must && k.Kind != "id" && countSlots(list, func(x *item) bool { return x.Issuer == it.Issuer && other(x) }) >= issuerPlaces {
		return nil, false
	}
	if k.Kind == "topic" {
		var full bool
		if losers, full = h.crowded(it, list, k, now); full && !must {
			return nil, false
		}
		list = slices.DeleteFunc(slices.Clone(list), func(x *item) bool { return slices.Contains(losers, x) })
	}
	// Exempt directory-held listing sets from MSH-039's 1,024-per-key cap up to 1,048,576,
	// retaining per-issuer, topic group fairness, storage limits, and BUSY.
	keyCap := h.keyPlaces
	if h.Directory && it.Type == "wwap.listing" && k.Kind != "id" {
		if !must && len(old) == 0 {
			if a := h.arrivals["wwap.listing"]; a != nil && len(a.items)-a.dead >= directoryMaxListings {
				return nil, false
			}
		}
		keyCap = directoryMaxListings
	}
	if countSlots(list, other) < keyCap { // MSH-039: a contradiction counts as one
		return losers, true
	}
	if !h.Now && !must && it.From != "" && countSlots(list, func(x *item) bool { return x.From == it.From && other(x) }) >= max(1, keyCap/senderPlaces) {
		return nil, false // a full key gives nobody more for asking often
	}
	x := h.loser(list, it, k, now, must)
	if x == it {
		return nil, false
	}
	if x != nil {
		if x.Slot != "" { // MSH-006: both records of a contradiction leave together
			for _, y := range list {
				if y.Slot == x.Slot {
					losers = append(losers, y)
				}
			}
		} else {
			losers = append(losers, x)
		}
	}
	return losers, true
}

func count(list []*item, f func(*item) bool) int {
	n := 0
	for _, x := range list {
		if f(x) {
			n++
		}
	}
	return n
}

func countSlots(list []*item, f func(*item) bool) int {
	seen := map[string]bool{}
	for _, x := range list {
		name := x.Slot
		if name == "" {
			name = x.Name
		}
		if f(x) && !seen[name] {
			seen[name] = true
		}
	}
	return len(seen)
}

// crowded: under a topic at most 16 records are from one address group. A listing
// counts in the group of each of its nodes that the holder knows, and a contradiction
// counts as one (MSH-039, MSH-006). full says that there is no place for a new record
// in its group. The holder can learn a node, or another address of it, after the
// listings that name it. Then a group has more than 16, and those that are here for
// the shortest time leave.
func (h *Holder) crowded(it *item, list []*item, k ListKey, now time.Time) (losers []*item, full bool) {
	type netSlot struct {
		items  []*item
		groups []string
		since  time.Time
		pos    uint64
		own    bool
	}
	bySlot := map[string]*netSlot{}
	var slots []*netSlot
	for _, x := range list {
		name := x.Slot
		if name == "" {
			name = x.Name
		}
		s := bySlot[name]
		if s == nil {
			s = &netSlot{since: x.since(k), pos: x.Pos}
			bySlot[name] = s
			slots = append(slots, s)
		}
		s.items = append(s.items, x)
		s.own = s.own || x.Own || h.reserved(x, now)
		if t := x.since(k); t.Before(s.since) || t.Equal(s.since) && x.Pos < s.pos {
			s.since, s.pos = t, x.Pos
		}
		for _, g := range h.networks(x, now) {
			if !slices.Contains(s.groups, g) {
				s.groups = append(s.groups, g)
			}
		}
	}
	used, over := map[string]int{}, false
	for _, s := range slots {
		for _, g := range s.groups {
			used[g]++
			over = over || used[g] > networkPlaces
		}
	}
	if over {
		clear(used)
		slices.SortFunc(slots, func(a, b *netSlot) int { return cmp.Or(a.since.Compare(b.since), cmp.Compare(a.pos, b.pos)) })
		for _, s := range slots {
			if !s.own && slices.ContainsFunc(s.groups, func(g string) bool { return used[g] >= networkPlaces }) {
				losers = append(losers, s.items...)
				continue
			}
			for _, g := range s.groups {
				used[g]++
			}
		}
	}
	return losers, slices.ContainsFunc(h.networks(it, now), func(g string) bool { return used[g] >= networkPlaces })
}

// networks gives the address groups of a node record or of the nodes of a listing.
// It is empty when the holder has no verified record of any of these nodes. The
// result is remembered until a node record changes, and for one minute at most.
func (h *Holder) networks(it *item, now time.Time) []string {
	if it.nets == nil || it.netsOf != h.nodesChanged || now.Sub(it.netsAt).Abs() > time.Minute {
		it.nets, it.netsOf, it.netsAt = h.findNetworks(it, now), h.nodesChanged, now
	}
	return it.nets
}

func (h *Holder) findNetworks(it *item, now time.Time) []string {
	out := []string{}
	add := func(g string) {
		if g != "" && !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	switch it.Type {
	case "wwap.node":
		add(it.Group)
	case "wwap.listing":
		for _, id := range it.Nodes {
			rec := h.newest(id, "wwap.node", now)
			if rec == nil || rec.Gone {
				continue
			}
			if h.Proven != nil {
				if groups := h.Proven(id); len(groups) > 0 {
					for _, g := range groups {
						add(g)
					}
					continue
				}
			}
			add(rec.Group)
		}
	}
	return out
}

// nowhere is the address group of a node record without any address. Otherwise a node
// that names none would be under no limit.
const nowhere = "no address"

// groupOfNode is the address group of the first address in a node record that is an
// IP address, or else that of its first address with a host, or else that of its first
// address. All addresses of a binding without hosts are one group (section 2).
func groupOfNode(r *wwap.Record) string {
	named, other := "", ""
	for _, l := range r.Arr("at") {
		m := l.(map[string]any)
		binding, address := m["binding"].(string), m["address"].(string)
		host, group := HostOf(binding, address), Group(binding, address, netip.Addr{})
		if _, err := netip.ParseAddr(host); err == nil {
			return group
		}
		if host != "" {
			named = cmp.Or(named, group)
		}
		other = cmp.Or(other, group)
	}
	return cmp.Or(named, other, nowhere)
}

const bringerPlaces = 64

func groupsFrom(group string) []string {
	if group == "" {
		return nil
	}
	return []string{group}
}

func (it *item) bringers() []string {
	if len(it.Brought) > 0 {
		return it.Brought
	}
	return groupsFrom(it.From) // files before Brought was recorded
}

func addBringer(groups []string, group string) []string {
	out := slices.Clone(groups)
	if group != "" && !slices.Contains(out, group) && len(out) < bringerPlaces {
		out = append(out, group)
	}
	return out
}

// slotGroup collapses the two items of a contradiction into one slot (MSH-039).
type slotGroup struct {
	rep    *item
	items  []*item
	groups []string
	since  time.Time
	pos    uint64
	stays  bool
}

func (h *Holder) groupSlots(all []*item, k ListKey, it *item, now time.Time, must bool) []*slotGroup {
	byName := map[string]*slotGroup{}
	var out []*slotGroup
	for _, x := range all {
		name := x.Slot
		if name == "" {
			name = x.Name
		}
		s := byName[name]
		if s == nil {
			s = &slotGroup{rep: x, since: x.since(k), pos: x.Pos}
			byName[name] = s
			out = append(out, s)
		}
		s.items = append(s.items, x)
		s.stays = s.stays || x.Own || h.reserved(x, now) || must && x == it
		if x == it {
			s.rep = it
		}
		if t := x.since(k); t.Before(s.since) || t.Equal(s.since) && x.Pos < s.pos {
			s.since, s.pos = t, x.Pos
		}
		for _, group := range x.bringers() {
			if !slices.Contains(s.groups, group) {
				s.groups = append(s.groups, group)
			}
		}
	}
	return out
}

// groupTiers orders slots by the count of their assigned address group, highest
// first. A slot with several groups counts for the one with the fewest (MSH-039).
// Slots without a bringer group count together as "" so locally fetched records
// do not cause newcomers to be rejected immediately.
func groupTiers(slots []*slotGroup) [][]*slotGroup {
	counts := map[string]int{}
	for _, s := range slots {
		if len(s.groups) == 0 {
			counts[""]++
			continue
		}
		for _, g := range s.groups {
			counts[g]++
		}
	}
	assigned := map[string]int{}
	which := make(map[*slotGroup]string, len(slots))
	for _, s := range slots {
		best := ""
		for _, g := range s.groups {
			if best == "" || counts[g] < counts[best] || counts[g] == counts[best] && g < best {
				best = g
			}
		}
		which[s] = best
		assigned[best]++
	}
	byCount := map[int][]*slotGroup{}
	var sizes []int
	for _, s := range slots {
		n := assigned[which[s]]
		if _, ok := byCount[n]; !ok {
			sizes = append(sizes, n)
		}
		byCount[n] = append(byCount[n], s)
	}
	slices.SortFunc(sizes, func(a, b int) int { return cmp.Compare(b, a) })
	tiers := make([][]*slotGroup, len(sizes))
	for i, n := range sizes {
		tiers[i] = byCount[n]
	}
	return tiers
}

// loser says who has no place when a key is full (MSH-039). Listings for whose nodes
// there is no verified record go first. Then the half that is held longest stays,
// and of the others the one with the highest number of a secret draw goes. The draw
// is the same each time, so offering again does not help. Records of this node stay.
// With must, the new record is not the loser. nil says that everybody stays.
func (h *Holder) loser(list []*item, it *item, k ListKey, now time.Time, must bool) *item {
	all := append(slices.Clone(list), it)
	slots := h.groupSlots(all, k, it, now, must)
	pick := func(part []*slotGroup) *item {
		part = slices.Clone(part)
		slices.SortFunc(part, func(a, b *slotGroup) int {
			return cmp.Or(a.since.Compare(b.since), cmp.Compare(a.pos, b.pos))
		})
		if it.Type == "wwap.listing" {
			for i := len(part) - 1; i >= 0; i-- {
				unknown := !slices.ContainsFunc(part[i].items, func(x *item) bool { return len(h.networks(x, now)) > 0 })
				if !part[i].stays && unknown {
					if !must && len(h.networks(it, now)) == 0 {
						return it
					}
					return part[i].rep
				}
			}
		}
		young := slices.DeleteFunc(slices.Clone(part[len(part)/2:]), func(s *slotGroup) bool { return s.stays })
		if len(young) == 0 {
			return nil
		}
		return slices.MaxFunc(young, func(a, b *slotGroup) int { return cmp.Compare(h.draw(a.rep, k), h.draw(b.rep, k)) }).rep
	}
	if h.Now {
		for _, tier := range groupTiers(slots) {
			if x := pick(tier); x != nil {
				return x
			}
		}
	} else if x := pick(slots); x != nil {
		return x
	}
	if must {
		return nil
	}
	return it
}

// since is the instant from which on the slot of a record was listed under a key
// without interruption.
func (it *item) since(k ListKey) time.Time {
	if len(it.Under) > 0 {
		if i := slices.Index(it.Keys, k); i >= 0 {
			return it.Under[i]
		}
	}
	return it.Since
}

// longestFirst gives a list with the record first whose slot stands longest under a key.
func longestFirst(list []*item, k ListKey) []*item {
	type aged struct {
		since time.Time
		it    *item
	}
	all := make([]aged, len(list))
	for i, it := range list {
		all[i] = aged{it.since(k), it}
	}
	slices.SortFunc(all, func(a, b aged) int { return cmp.Or(a.since.Compare(b.since), cmp.Compare(a.it.Pos, b.it.Pos)) })
	out := make([]*item, len(all))
	for i, a := range all {
		out[i] = a.it
	}
	return out
}

func (h *Holder) draw(it *item, k ListKey) uint64 {
	slot := it.Slot
	if slot == "" {
		slot = it.Name
	}
	if h.drawn != nil {
		return h.drawn(slot)
	}
	sum := sha256.Sum256([]byte(h.start.Secret + "\x00" + k.Kind + "\x00" + k.Value + "\x00" + slot))
	return binary.BigEndian.Uint64(sum[:])
}

// room tells whether the store has room for a record or object that takes the place of
// others (MSH-023). What does not grow always has. extra is evidence that comes with it.
// With Now, nil can mean that there is room when guests leave: clear has to follow.
func (h *Holder) room(it *item, gone []*item, extra share, urgent bool) error {
	most, bytes, keys, marks := h.Limits.Records, h.Limits.Bytes, h.Limits.Keys, h.Limits.Marks
	used := share{h.records, h.keys, h.bytes}
	if it.Type == "" {
		most, bytes, used = h.Limits.Objects, h.Limits.ObjectBytes, share{n: h.objects, bytes: h.objectBytes}
	}
	if !urgent { // MSH-023: revocations and withdrawals first
		most, bytes, keys, marks = most-most/urgentReserve, bytes-bytes/urgentReserve, keys-keys/urgentReserve, marks-marks/urgentReserve
	}
	if more := growth(it, gone, nil).plus(extra); !used.fits(more, most, keys, bytes) {
		if !h.mayClear(it, gone) {
			return wwap.Refuse(wwap.Busy, "the store is full")
		}
		if !h.enough(more, gone, urgent) {
			h.lacks(it, more, urgent)
			return wwap.Refuse(wwap.Busy, "the store is full")
		}
	}
	from := h.senders[it.From]
	if it.From != "" && from != nil {
		more := growth(it, gone, func(x *item) bool { return x.From == it.From }).plus(extra)
		if !from.part(it).fits(more, most/senderPart, keys/senderPart, bytes/senderPart) {
			return wwap.Refuse(wwap.Busy, "this address group has its part of the store")
		}
	}
	if it.Slot != "" && h.marks[it.Slot] == nil { // MSH-007: it stays for 90 days, also when the record is gone soon
		if len(h.marks) >= marks || it.From != "" && from != nil && from.marks >= marks/senderPart {
			return wwap.Refuse(wwap.Busy, "too many slots are remembered")
		}
	}
	held := slices.ContainsFunc(gone, func(x *item) bool { return h.Now || !h.duty(x) })
	if it.Type != "" && !isEvidence(it.Type) && !h.duty(it) && !held && h.outside >= most/outsidePart {
		return wwap.Refuse(wwap.Busy, "the room for records outside the region is used")
	}
	return nil
}

// growth is what an item adds when those of gone that count leave.
func growth(it *item, gone []*item, counts func(*item) bool) share {
	s := share{1, len(it.Keys), it.Size}
	for _, x := range gone {
		if counts == nil || counts(x) {
			s.n, s.keys, s.bytes = s.n-1, s.keys-len(x.Keys), s.bytes-x.Size
		}
	}
	return s
}

func (s share) plus(x share) share { return share{s.n + x.n, s.keys + x.keys, s.bytes + x.bytes} }

func (s *share) fits(more share, n, keys int, bytes int64) bool {
	return (more.n <= 0 || s.n+more.n <= n) && (more.keys <= 0 || s.keys+more.keys <= keys) && (more.bytes <= 0 || s.bytes+more.bytes <= bytes)
}

// roomOfOne: the evidence of one identity is read whole for each message about it, so
// it has a limit of its own. Delegations leave room for the records that end them.
func (p *party) roomOfOne(it *item) bool {
	all, delegations := it.Size, int64(0)
	for _, l := range p.evidence() {
		for _, x := range l {
			if all += x.Size; x.Type == "wwap.delegation" {
				delegations += x.Size
			}
		}
	}
	return all <= identityBytes && (it.Type != "wwap.delegation" || delegations+it.Size <= identityBytes/2)
}

// duty: the record belongs to the region of this node, or to its work as a directory.
func (h *Holder) duty(it *item) bool {
	return h.inside(it.Keys) || h.Directory && it.Type == "wwap.listing"
}

// budget counts work in signature checks. It fills again in one minute.
type budget struct {
	left float64
	at   time.Time
}

func (b *budget) fill(most int, now time.Time) {
	b.left = min(float64(most), b.left+float64(most)*max(now.Sub(b.at), 0).Minutes())
	b.at = now // also when the clock was put back
}

const everybody = "\x00all"

// budgets gives the counters that a sender uses: its own and the common one.
func (h *Holder) budgets(group string, now time.Time) []*budget {
	get := func(name string, most int) *budget {
		b := h.checks[name]
		if b == nil {
			if len(h.checks) >= h.Limits.Groups {
				h.forgetBudgets(now)
			}
			b = &budget{left: float64(most), at: now}
			h.checks[name] = b
		}
		b.fill(most, now)
		return b
	}
	all := get(everybody, h.Limits.AllChecks)
	if group == "" { // asked for by this node itself
		return nil
	}
	return []*budget{all, get(group, h.Limits.Checks)}
}

// forgetBudgets drops the counters that are full again, and if none is, all of the
// groups. The common counter stays and still holds.
func (h *Holder) forgetBudgets(now time.Time) {
	before := len(h.checks)
	for name, b := range h.checks {
		if name != everybody && now.Sub(b.at).Abs() >= time.Minute {
			delete(h.checks, name)
		}
	}
	if len(h.checks) == before {
		all := h.checks[everybody]
		clear(h.checks)
		h.checks[everybody] = all
	}
}

// mayCheck is `rate` in the order of MSH-023. A tenth is kept for revocations and
// withdrawals.
func (h *Holder) mayCheck(group string, urgent bool, now time.Time) error {
	for i, b := range h.budgets(group, now) {
		most := []int{h.Limits.AllChecks, h.Limits.Checks}[i]
		if b.left < 1 || !urgent && b.left < float64(most)/10 {
			return wwap.Refuse(wwap.Busy, "too much work for this address group, or for all")
		}
	}
	return nil
}

func (h *Holder) spend(group string, checks int, now time.Time) {
	for _, b := range h.budgets(group, now) {
		b.left -= float64(checks)
	}
}

// Work that is no signature check, in checks of about 0.3 ms.
const (
	bytesOfCheck    = 16 << 10 // bytes of JSON that are read
	evidenceOfCheck = 32       // evidence records that are looked at
	recordsOfCheck  = 1000     // records whose right is looked at again
)
