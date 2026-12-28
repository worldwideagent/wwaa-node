package mesh

import (
	"cmp"
	"encoding/base64"
	"errors"
	"math/rand/v2"
	"slices"
	"strconv"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// item is one thing that a holder has: a record, or an object when Type is "". Its
// bytes stand in the file. These members are saved beside them.
type item struct {
	Name     string      `json:"name"`
	Type     string      `json:"type,omitempty"`
	Size     int64       `json:"size"` // canonical bytes with the signatures
	Pos      uint64      `json:"pos"`  // order of arrival
	Received time.Time   `json:"received"`
	Since    time.Time   `json:"since"`           // the slot is held without interruption since
	Under    []time.Time `json:"under,omitempty"` // and under each of Keys since, empty when that is the same for all
	Offered  time.Time   `json:"offered"`         // last time
	Issued   time.Time   `json:"issued,omitzero"`
	Expires  time.Time   `json:"expires,omitzero"`
	Right    time.Time   `json:"until"` // until when its signer has the right (MSH-007)
	Keys     []ListKey   `json:"keys,omitempty"`
	Issuer   string      `json:"issuer,omitempty"`
	Slot     string      `json:"slot,omitempty"`
	Revision int64       `json:"revision,omitempty"`
	Gone     bool        `json:"withdrawn,omitempty"`
	SignedBy []string    `json:"signed_by,omitempty"` // keys whose signatures count
	Sigs     []string    `json:"sigs,omitempty"`      // keys of all signatures of this copy
	From     string      `json:"from,omitempty"`      // address group that sent it, "" when this node fetched it
	Brought  []string    `json:"brought,omitempty"`   // all groups that brought it, for MSH-039
	Own      bool        `json:"own,omitempty"`
	Seq      int64       `json:"seq,omitempty"`     // identity records: sequence. Delegations and revocations: identity_sequence
	Working  string      `json:"working,omitempty"` // delegation: its key
	Nodes    []string    `json:"nodes,omitempty"`   // listing
	Group    string      `json:"group,omitempty"`   // node record: address group of its own address
	Offer    *offer      `json:"offer,omitempty"`   // listing

	lists    []*listing // the keys of Keys in the index
	spot     int        // place in the list of its party
	at, next span       // place in the present file and in the one that is being written
	dropped  bool
	guest    bool // see guests

	nets   []string // address groups, see networks
	netsOf uint64
	netsAt time.Time
}

// party is what the holder has of one identity.
type party struct {
	identities  []*item // by sequence, a second record of a fork behind the first
	delegations []*item
	revocations []*item
	remembered  []*item // dropped revocations retained only for verification (WIR-021)
	rest        []typeList
	floor       int64 // highest sequence that was ever verified
	ended       bool  // WIR-019
}

func (p *party) empty() bool {
	return len(p.identities)+len(p.delegations)+len(p.revocations)+len(p.remembered)+len(p.rest) == 0
}

func (p *party) hasRemembered(name string) bool {
	return p != nil && slices.ContainsFunc(p.remembered, func(it *item) bool { return it.Name == name })
}

// forgetRemembered removes one remembered revocation and returns when it was first held.
func (h *Holder) forgetRemembered(issuer, name string) time.Time {
	p := h.parties[issuer]
	if p == nil {
		return time.Time{}
	}
	i := slices.IndexFunc(p.remembered, func(it *item) bool { return it.Name == name })
	if i < 0 {
		return time.Time{}
	}
	old := p.remembered[i]
	old.dropped = true
	h.unparse(old)
	h.live -= int64(old.at.line)
	h.remembered--
	p.remembered = slices.Delete(p.remembered, i, i+1)
	return old.Since
}

func (h *Holder) rememberRevocation(it *item) {
	if prev := h.forgetRemembered(it.Issuer, it.Name); !prev.IsZero() && prev.Before(it.Since) {
		it.Since = prev // WIR-023: keep the earliest instant this holder held it
	}
	h.live += int64(it.at.line)
	h.remembered++
	h.party(it.Issuer).remembered = append(h.party(it.Issuer).remembered, it)
}

// Drop takes one record out of the listings while retaining its slot mark. A
// revocation stays as unlisted evidence because WIR-021 makes it durable (MSH-039).
func (h *Holder) Drop(name string) error {
	it := h.items[name]
	if it == nil {
		return nil
	}
	c := &change{Drop: []string{name}}
	var raw []byte
	if it.Type == "wwap.revocation" {
		p := h.parties[it.Issuer]
		if !p.hasRemembered(it.Name) && (h.remembered >= h.Limits.Marks || p != nil && len(p.remembered) >= identityPlaces) {
			return wwap.Refuse(wwap.Busy, "too many dropped revocations are remembered")
		}
		var err error
		if raw, err = h.raw(it); err != nil {
			return err
		}
		kept := *it
		kept.at, kept.next, kept.dropped = span{}, span{}, false
		c.Remember = &kept
	}
	if err := h.commit(c, raw, false); err != nil {
		return err
	}
	return h.log.flush()
}

// evidence gives the three lists of evidence.
func (p *party) evidence() [][]*item { return [][]*item{p.identities, p.delegations, p.revocations} }

// Limits bound everything that a stranger can fill.
type Limits struct {
	Records     int   // records that are held
	Bytes       int64 // their canonical bytes
	Keys        int   // places that these records have under keys, which are in memory
	Marks       int   // slots that are remembered
	Objects     int   // other objects
	ObjectBytes int64
	Checks      int // work for one address group in a minute, in checks of ML-DSA-65
	AllChecks   int // and for all together
	Groups      int // address groups that are counted
	Scan        int // records that one question looks at
}

// DefaultLimits suit a node with a few gigabytes of disk.
func DefaultLimits() Limits {
	return Limits{Records: 250000, Bytes: 4 << 30, Keys: 1000000, Marks: 1000000, Objects: 20000, ObjectBytes: 1 << 30,
		Checks: 2000, AllChecks: 20000, Groups: 4096, Scan: 20000}
}

// Holder keeps public records for others. The caller holds the lock.
type Holder struct {
	Limits Limits
	// Proven gives the address groups in which this node has itself reached another
	// one. Without it the address in the node record counts (MSH-039).
	Proven func(id string) []string
	// Directory: this node has the role `directory` and holds listings of the whole
	// space (MSH-041).
	Directory bool
	// Reserved reports whether name has an active storage promise (such as a
	// directory wwap.held receipt) and must not be evicted before it ends.
	Reserved func(name string, now time.Time) bool
	// Now follows the current mesh.md rules for the holder (set from Config.Final in node.Open).
	Now bool
	// SyncEvery is the longest time between a change and the disk. 0 means one second
	// and a negative value never, for a test with many nodes on one machine.
	SyncEvery time.Duration
	// Damaged counts the lines of the file that could not be read when it was opened,
	// without a torn last one. After such a loss the node acts as MSH-037 says for an
	// older copy of its store.
	Damaged int
	// Panic reports a panic caused by one offered object. The caller logs it.
	Panic func(kind, group string, raw []byte, value any)

	self, mesh string
	pol        wwap.Policy
	rnd        *rand.Rand
	own        *Region
	start      startOf
	log        *journal
	copying    *copying

	items        map[string]*item
	marks        map[string]*Mark
	nonces       map[string]time.Time
	nonceOrder   []nonceEntry   // min-heap by expiry for O(log n) pruning
	issuerNonces map[string]int // active nonces per issuer
	nonceHigh    time.Time      // highest expiry seen while loading
	parties      map[string]*party
	index        *keyIndex
	arrivals     map[string]*arrivals
	senders      map[string]*sender
	checks       map[string]*budget
	parsed       map[*item]*wwap.Record // a few parsed evidence records

	parsedBytes        int64
	records, objects   int
	remembered         int // unlisted revocations held across all parties
	keys               int // places under keys
	outside            int // records without a key in the own region
	guests             guests
	lack               *lack
	bytes, objectBytes int64
	live               int64 // bytes of the lines that still say something
	changed            uint64
	nodesChanged       uint64    // grows with every change of a node record
	last               time.Time // the instant that a caller named last
	due                time.Time // nothing ends before
	looked             time.Time // when due was found
	ahead              *wwap.Record
	loading            bool
	keyPlaces          int                      // of one type under one key
	copyFrom, copyStep int64                    // a smaller file is never written again, and bytes that one change copies at least
	drawn              func(slot string) uint64 // a test gives its own draw
	changing           bool                     // a store change has begun
	begun              int                      // how many changes have begun since the start
}

// sender counts what came from one address group.
type sender struct {
	records, objects share
	marks            int
}

type share struct {
	n, keys int
	bytes   int64
}

func (s *sender) part(it *item) *share {
	if it.Type == "" {
		return &s.objects
	}
	return &s.records
}

// OpenHolder opens the store in dir, or makes one.
func OpenHolder(dir string, self, mesh string, pol wwap.Policy, rnd *rand.Rand) (*Holder, error) {
	h := &Holder{Limits: DefaultLimits(), self: self, mesh: mesh, pol: pol, rnd: rnd, items: map[string]*item{}, marks: map[string]*Mark{},
		nonces: map[string]time.Time{}, issuerNonces: map[string]int{}, parties: map[string]*party{}, index: newKeyIndex(), arrivals: map[string]*arrivals{}, senders: map[string]*sender{},
		checks: map[string]*budget{}, parsed: map[*item]*wwap.Record{}, loading: true, keyPlaces: keyPlaces, copyFrom: 1 << 20, copyStep: 1 << 18}
	j, bad, err := openJournal(dir, func(c *change, s span) { h.apply(c, s, span{}) })
	if err != nil {
		return nil, err
	}
	h.log, h.Damaged = j, bad
	h.loaded()
	if err := h.begin(); err != nil {
		j.close()
		return nil, err
	}
	return h, nil
}

// loaded sorts the lists that were filled in the order of the file.
func (h *Holder) loaded() {
	h.loading = false
	for _, a := range h.arrivals {
		sortByPos(a.items)
	}
	h.index.within(Region{}, func(l *listing) bool {
		for _, t := range l.types {
			sortByPos(t.items)
		}
		return true
	})
}

// skipped positions at each start. Positions that were given out in the last second
// before a crash are not used again, so an old `after` never passes a record over.
const skipped = 1 << 20

func (h *Holder) begin() error {
	if h.start.Order == "" { // a new store, or one that lost its order (MSH-019)
		h.start = startOf{Self: h.self, Mesh: h.mesh, Order: h.randomName(), Secret: h.randomName() + h.randomName()}
		for _, it := range h.items {
			h.start.Next = max(h.start.Next, it.Pos+1)
		}
	} else if h.start.Self != h.self || h.start.Mesh != h.mesh {
		return errors.New("the store belongs to another node or mesh")
	}
	h.start.Next += skipped
	if err := h.commit(&change{Start: &h.start}, nil, false); err != nil {
		return err
	}
	return h.log.flush()
}

func (h *Holder) randomName() string {
	var b [16]byte
	for i := 0; i < len(b); i += 8 {
		n := h.rnd.Uint64()
		for k := range 8 {
			b[i+k] = byte(n >> (8 * k))
		}
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Close brings everything to the disk.
func (h *Holder) Close() error { return h.log.close() }

// SetRegion tells the holder which records are its own duty. Others have only half
// of the room.
func (h *Holder) SetRegion(own *Region) {
	h.own, h.outside, h.guests = own, 0, guests{}
	for _, it := range h.items {
		duty := h.duty(it)
		h.guestComes(it, duty)
		if it.Type != "" && !duty {
			h.outside++
		}
	}
}

// covered: a directory covers every question about listings alone (MSH-041).
func (h *Holder) covered(w *wanted, covers bool) bool {
	return w.region != nil && (covers || h.Directory && (w.filter != nil || len(w.types) == 1 && w.types[0] == "wwap.listing"))
}

func (h *Holder) inside(keys []ListKey) bool {
	return h.own != nil && slices.ContainsFunc(keys, func(k ListKey) bool { return h.own.Contains(OfKey(k.Key())) })
}

// Changed grows with every new record, for the member `wait` of a question.
func (h *Holder) Changed() uint64 { return h.changed }

// Changing reports whether a store change is in progress.
func (h *Holder) Changing() bool { return h.changing }

// ClearChanging clears a completed store change before guarded foreign work.
func (h *Holder) ClearChanging() { h.changing = false }

// Ahead is a verified record of this node itself with a higher revision than it
// knew (MSH-064), or nil.
func (h *Holder) Ahead() *wwap.Record { return h.ahead }

// --- changes ---

// commit writes one change and then lets it take effect.
func (h *Holder) commit(c *change, payload []byte, isObject bool) error {
	was := h.changing
	h.changing = true
	h.begun++
	cur, next, err := h.log.write(c, payload, isObject)
	if err == nil {
		h.apply(c, cur, next)
		if OfferTestHook != nil {
			OfferTestHook("commit", payload, true)
		}
		err = h.copySome(int64(len(payload)))
	}
	h.changing = was
	return err
}

// apply is the one place where the state changes, now and when the file is read.
func (h *Holder) apply(c *change, at, next span) {
	if c.Start != nil {
		h.start = *c.Start
	}
	for _, name := range c.Drop {
		h.remove(h.items[name])
	}
	for _, l := range c.Leave {
		h.leave(h.items[l.Name], l.Key)
	}
	if it := c.Add; it != nil {
		it.at, it.next = at, next
		h.insert(it)
	}
	if it := c.Remember; it != nil {
		it.at, it.next = at, next
		h.rememberRevocation(it)
	}
	for slot, m := range c.Marks {
		h.setMark(slot, m)
	}
	for nonce, until := range c.Nonces {
		h.recordNonce(nonce, until)
	}
	for name, t := range c.Right {
		if it := h.items[name]; it != nil {
			it.Right = t
			h.endsAt(it)
			h.nodeChange(it)
		}
	}
	for name, t := range c.Seen {
		if it := h.items[name]; it != nil {
			it.Offered = t
		}
	}
	for name, group := range c.Brought {
		if it := h.items[name]; it != nil {
			it.Brought = addBringer(it.bringers(), group)
		}
	}
	for id, n := range c.Floor {
		h.party(id).floor = max(h.party(id).floor, n)
	}
	for id := range c.Ended {
		h.party(id).ended = true
	}
}

// setMark puts a mark in the place of the one before, or takes it out when m is nil.
func (h *Holder) setMark(slot string, m *Mark) {
	if was := h.marks[slot]; was != nil {
		h.sender(was.From).marks--
		h.forget(was.From)
		delete(h.marks, slot)
	}
	if m != nil {
		h.sender(m.From).marks++
		h.marks[slot] = m
	}
}

func (h *Holder) nodeChange(it *item) {
	if it.Type == "wwap.node" {
		h.nodesChanged++
	}
}

func (h *Holder) endsAt(it *item) {
	if e := it.end(); e.Before(h.due) {
		h.due = e
	}
}

func (h *Holder) party(id string) *party {
	p := h.parties[id]
	if p == nil {
		was := h.changing
		h.changing = true
		if OfferTestHook != nil {
			OfferTestHook("party", nil, true)
		}
		p = &party{}
		h.parties[id] = p
		h.changing = was
	}
	return p
}

// add puts an item into its list. All but the identity records have no order there.
func (p *party) add(it *item) {
	l := p.list(it.Type)
	if l == nil {
		p.rest = append(p.rest, typeList{name: it.Type})
		l = &p.rest[len(p.rest)-1].items
	}
	it.spot = len(*l)
	if *l = append(*l, it); it.Type == "wwap.identity" {
		slices.SortFunc(*l, bySequence)
		p.floor = max(p.floor, it.Seq)
	}
}

func (p *party) remove(it *item) {
	l := p.list(it.Type)
	if it.Type == "wwap.identity" {
		*l = slices.DeleteFunc(*l, func(x *item) bool { return x == it })
		return
	}
	last := len(*l) - 1
	(*l)[it.spot] = (*l)[last]
	(*l)[it.spot].spot = it.spot
	(*l)[last] = nil
	if *l = (*l)[:last]; last == 0 {
		p.rest = slices.DeleteFunc(p.rest, func(t typeList) bool { return len(t.items) == 0 })
	}
}

// list gives the list for records of one type, or nil when there is none yet.
func (p *party) list(recordType string) *[]*item {
	switch recordType {
	case "wwap.identity":
		return &p.identities
	case "wwap.delegation":
		return &p.delegations
	case "wwap.revocation":
		return &p.revocations
	}
	for i := range p.rest {
		if p.rest[i].name == recordType {
			return &p.rest[i].items
		}
	}
	return nil
}

func bySequence(a, b *item) int {
	return cmp.Or(cmp.Compare(a.Seq, b.Seq), cmp.Compare(a.Pos, b.Pos))
}

func (h *Holder) insert(it *item) {
	h.remove(h.items[it.Name])
	if it.Type == "wwap.revocation" {
		if prev := h.forgetRemembered(it.Issuer, it.Name); !prev.IsZero() && prev.Before(it.Since) {
			it.Since = prev
		}
	}
	h.items[it.Name] = it
	h.start.Next = max(h.start.Next, it.Pos+1)
	h.endsAt(it)
	h.live += int64(it.at.line)
	s := h.sender(it.From).part(it)
	s.n++
	s.bytes += it.Size
	if it.Type == "" {
		h.objects++
		h.objectBytes += it.Size
		return
	}
	h.records++
	h.bytes += it.Size
	h.keys += len(it.Keys)
	s.keys += len(it.Keys)
	h.changed++
	h.nodeChange(it)
	duty := h.duty(it)
	h.guestComes(it, duty)
	if !duty {
		h.outside++
	}
	it.lists = make([]*listing, len(it.Keys))
	for i, k := range it.Keys {
		it.lists[i] = h.index.ensure(k)
		it.lists[i].add(it, h.loading)
	}
	a := h.arrivals[it.Type]
	if a == nil {
		a = &arrivals{}
		h.arrivals[it.Type] = a
	}
	a.items = insertByPos(a.items, it, h.loading)
	h.party(it.Issuer).add(it)
}

func (h *Holder) remove(it *item) {
	if it == nil {
		return
	}
	it.dropped = true
	delete(h.items, it.Name)
	h.unparse(it)
	h.live -= int64(it.at.line)
	s := h.sender(it.From).part(it)
	s.n--
	s.bytes -= it.Size
	s.keys -= len(it.Keys)
	h.forget(it.From)
	if it.Type == "" {
		h.objects--
		h.objectBytes -= it.Size
		return
	}
	h.records--
	h.bytes -= it.Size
	h.keys -= len(it.Keys)
	h.nodeChange(it)
	h.guestGoes(it)
	if !h.duty(it) {
		h.outside--
	}
	for _, l := range it.lists {
		h.unlist(it, l)
	}
	h.arrivals[it.Type].removed()
	p := h.party(it.Issuer)
	if p.remove(it); p.empty() && p.floor == 0 && !p.ended {
		delete(h.parties, it.Issuer)
	}
}

func (h *Holder) unlist(it *item, l *listing) {
	if l.remove(it); len(l.types) == 0 {
		h.index.remove(l)
	}
}

// leave takes a record out of one key. A record without any key is gone.
func (h *Holder) leave(it *item, k ListKey) {
	i := -1
	if it != nil {
		i = slices.Index(it.Keys, k)
	}
	if i < 0 {
		return
	}
	if len(it.Keys) == 1 {
		h.remove(it)
		return
	}
	was := h.duty(it)
	h.guestGoes(it)
	h.unlist(it, it.lists[i])
	it.Keys = slices.Delete(slices.Clone(it.Keys), i, i+1)
	it.lists = slices.Delete(it.lists, i, i+1)
	if len(it.Under) > 0 {
		it.Under = slices.Delete(slices.Clone(it.Under), i, i+1)
	}
	h.keys--
	h.sender(it.From).records.keys--
	is := h.duty(it)
	h.guestComes(it, is)
	if was && !is {
		h.outside++
	}
}

func (h *Holder) sender(group string) *sender {
	s := h.senders[group]
	if s == nil {
		s = &sender{}
		h.senders[group] = s
	}
	return s
}

// forget drops the counters of an address group of which nothing is left.
func (h *Holder) forget(group string) {
	if s := h.senders[group]; s != nil && s.records.n+s.objects.n+s.marks == 0 {
		delete(h.senders, group)
	}
}

// arrivals holds the records of one type in the order of arrival. Removed ones stay
// in the list until they are the half of it.
type arrivals struct {
	items []*item
	dead  int
}

func (a *arrivals) removed() {
	if a.dead++; a.dead*2 > len(a.items) {
		a.items = slices.DeleteFunc(a.items, func(it *item) bool { return it.dropped })
		a.items, a.dead = slices.Clip(a.items), 0
	}
}

// after is the place of the first record with a position above pos.
func (a *arrivals) after(pos uint64) int {
	i, found := slices.BinarySearchFunc(a.items, pos, func(it *item, p uint64) int { return cmp.Compare(it.Pos, p) })
	if found {
		i++
	}
	return i
}

// --- the new file ---

// copying is the work of writing a new file that says the same with less. It goes
// on a little at each change, so no change has to wait for the whole of it.
type copying struct {
	items      []*item
	remembered []*item
	slots      []string
	ids        []string
	nonces     []string
}

const (
	markLine = 400 // about the length of the line of one mark
)

// copySome starts or continues the new file (written: bytes of the last change).
func (h *Holder) copySome(written int64) error {
	if h.log.next == nil {
		h.copying = nil // the disk took no more of the new file, and it was given up
	}
	if h.copying == nil {
		if h.log.cur.size < h.copyFrom || h.log.cur.size < 2*(h.live+int64((len(h.marks)+len(h.parties))*markLine)) {
			return nil
		}
		if err := h.log.begin(&change{Start: &h.start}); err != nil {
			return nil // the old file is complete, so this can wait
		}
		h.copying = h.wholeState()
	}
	for left := max(h.copyStep, 4*written); left > 0; {
		n, err := h.copyOne()
		if err != nil {
			h.log.abandon()
			h.copying = nil
			return nil
		}
		if n == 0 {
			h.copying = nil
			h.exchange()
			return nil
		}
		left -= n
	}
	return nil
}

// exchange puts the new file in the place of the old one, when it has everything.
func (h *Holder) exchange() {
	for _, it := range h.items {
		if it.next.file != h.log.next.no {
			h.log.abandon() // it would lose a record
			return
		}
	}
	for _, p := range h.parties {
		for _, it := range p.remembered {
			if it.next.file != h.log.next.no {
				h.log.abandon() // it would lose a remembered revocation
				return
			}
		}
	}
	if h.log.finish() != nil {
		return
	}
	h.live = 0
	for _, it := range h.items {
		it.at, it.next = it.next, span{}
		h.live += int64(it.at.line)
	}
	for _, p := range h.parties {
		for _, it := range p.remembered {
			it.at, it.next = it.next, span{}
			h.live += int64(it.at.line)
		}
	}
}

// wholeState lists everything there is, each type in the order of arrival.
func (h *Holder) wholeState() *copying {
	c := &copying{items: make([]*item, 0, len(h.items)), slots: make([]string, 0, len(h.marks)), nonces: make([]string, 0, len(h.nonces))}
	for _, a := range h.arrivals {
		c.items = append(c.items, a.items...)
	}
	if h.objects > 0 {
		for _, it := range h.items {
			if it.Type == "" {
				c.items = append(c.items, it)
			}
		}
	}
	for slot := range h.marks {
		c.slots = append(c.slots, slot)
	}
	for nonce, until := range h.nonces {
		if !h.last.After(until) {
			c.nonces = append(c.nonces, nonce)
		}
	}
	for id, p := range h.parties {
		c.remembered = append(c.remembered, p.remembered...)
		if p.floor > 0 || p.ended {
			c.ids = append(c.ids, id)
		}
	}
	return c
}

// copyOne writes the next line of the new file. n is 0 when nothing is left.
func (h *Holder) copyOne() (n int64, err error) {
	c := h.copying
	for len(c.items) > 0 {
		it := c.items[0]
		c.items = c.items[1:]
		if it.dropped || it.next.file == h.log.next.no { // gone, or written there as a change
			continue
		}
		payload, err := h.log.read(it.at)
		if err != nil {
			return 0, err
		}
		it.next, err = h.log.copyLine(&change{Add: it}, payload, it.at.isObject)
		return int64(it.next.line), err
	}
	for len(c.remembered) > 0 {
		it := c.remembered[0]
		c.remembered = c.remembered[1:]
		if it.dropped || it.next.file == h.log.next.no {
			continue
		}
		payload, err := h.log.read(it.at)
		if err != nil {
			return 0, err
		}
		it.next, err = h.log.copyLine(&change{Remember: it}, payload, false)
		return int64(it.next.line), err
	}
	line := &change{Marks: map[string]*Mark{}, Nonces: map[string]time.Time{}, Floor: map[string]int64{}, Ended: map[string]int64{}}
	for ; len(c.slots) > 0 && len(line.Marks) < 256; c.slots = c.slots[1:] {
		if m := h.marks[c.slots[0]]; m != nil {
			line.Marks[c.slots[0]] = m
		}
	}
	for ; len(c.nonces) > 0 && len(line.Nonces) < 256; c.nonces = c.nonces[1:] {
		if until, ok := h.nonces[c.nonces[0]]; ok && !h.last.After(until) {
			line.Nonces[c.nonces[0]] = until
		}
	}
	for ; len(c.ids) > 0 && len(line.Floor) < 256; c.ids = c.ids[1:] {
		if p := h.parties[c.ids[0]]; p != nil {
			line.Floor[c.ids[0]] = p.floor
			if p.ended {
				line.Ended[c.ids[0]] = p.floor
			}
		}
	}
	if len(line.Marks)+len(line.Nonces)+len(line.Floor) == 0 {
		return 0, nil
	}
	s, err := h.log.copyLine(line, nil, false)
	return max(int64(s.line), 1), err
}

// tick remembers the time and brings changes to the disk once a second.
func (h *Holder) tick(now time.Time) {
	h.last = now // also when the clock was wrong and has been put back (MSH-031)
	every := h.SyncEvery
	if every == 0 {
		every = time.Second
	}
	if every > 0 && h.log.dirty && now.Sub(h.log.synced).Abs() >= every {
		h.log.sync(now)
	}
}

// Sync brings the last changes to the disk. The holder does this itself at the first
// call after each second. A program that has nothing to ask it calls Sync.
func (h *Holder) Sync(now time.Time) error { return h.log.sync(now) }

// --- reading ---

// raw gives the bytes of an item: C(record) with its signatures, or the object.
func (h *Holder) raw(it *item) ([]byte, error) {
	b, err := h.log.read(it.at)
	if err != nil || !it.at.isObject {
		return b, err
	}
	return base64.RawURLEncoding.DecodeString(string(b))
}

func (h *Holder) object(it *item) (map[string]any, error) {
	b, err := h.raw(it)
	if err != nil {
		return nil, err
	}
	v, err := wwap.ParseStrict(b)
	if err != nil {
		return nil, err
	}
	return v.(map[string]any), nil
}

const parsedMost = 16 << 20 // bytes of records

// record reads a record that is held. Nobody changes it.
func (h *Holder) record(it *item) (*wwap.Record, error) {
	if r := h.parsed[it]; r != nil {
		return r, nil
	}
	b, err := h.raw(it)
	if err != nil {
		return nil, err
	}
	r, err := wwap.Trusted(b, it.Type, it.Name)
	if err == nil && isEvidence(it.Type) {
		for other := range h.parsed { // any one of them goes
			if h.parsedBytes+it.Size <= parsedMost {
				break
			}
			h.unparse(other)
		}
		h.parsed[it] = r
		h.parsedBytes += it.Size
	}
	return r, err
}

func (h *Holder) unparse(it *item) {
	if h.parsed[it] != nil {
		delete(h.parsed, it)
		h.parsedBytes -= it.Size
	}
}

// returns tells whether the holder gives a record to others now: inside its period,
// and its signer still has the right (MSH-007).
func (it *item) returns(now time.Time) bool {
	return !it.dropped && now.Before(it.Right) && (it.Expires.IsZero() || now.Before(it.Expires))
}

// Has tells whether Get would find an object, without a look at the disk.
func (h *Holder) Has(name string) bool {
	it := h.items[name]
	return it != nil && it.returns(h.last)
}

// RightOf gives the instant until which the signer of a held record has the right (MSH-007).
func (h *Holder) RightOf(name string) time.Time {
	it := h.items[name]
	if it == nil || !it.returns(h.last) {
		return time.Time{}
	}
	return it.Right
}

func (h *Holder) reserved(it *item, now time.Time) bool {
	return h.Reserved != nil && h.Reserved(it.Name, now)
}

// Get gives the exact bytes of one object by its name (MSH-021).
func (h *Holder) Get(name string) ([]byte, bool) {
	it := h.items[name]
	if it == nil || !it.returns(h.last) {
		return nil, false
	}
	b, err := h.raw(it)
	return b, err == nil
}

// Current gives the record of the newest revision that an issuer has of a type, or
// nil when there is none, it is outside its period, or the issuer contradicted
// itself (MSH-006). It can be a withdrawal. Of several slots of one type the one
// with the highest revision counts.
func (h *Holder) Current(slotIssuer, recordType string, now time.Time) *wwap.Record {
	h.tick(now)
	best := h.newest(slotIssuer, recordType, now)
	if best == nil {
		return nil
	}
	r, err := h.record(best)
	if err != nil {
		return nil
	}
	return r
}

func (h *Holder) newest(issuer, recordType string, now time.Time) *item {
	p := h.parties[issuer]
	if p == nil {
		return nil
	}
	l := p.list(recordType)
	if l == nil {
		return nil
	}
	var best *item
	for _, it := range *l {
		if it.returns(now) && !h.marks[it.Slot].Contradicted() && (best == nil || it.Revision > best.Revision) {
			best = it
		}
	}
	return best
}

// MarkOf gives what the holder remembers of a slot, or nil. A mark that has ended
// counts as long as its record is held (MSH-007).
func (h *Holder) MarkOf(slot string, now time.Time) *Mark {
	m := h.marks[slot]
	if m == nil || !now.Before(m.Until) && !slices.ContainsFunc(m.Names, func(n string) bool { return h.items[n] != nil }) {
		return nil
	}
	return m
}

// Records lists what the holder returns to others, in the order of arrival.
func (h *Holder) Records(now time.Time) []Held {
	h.tick(now)
	var all []*item
	for _, it := range h.items {
		if it.Type != "" && it.returns(now) {
			all = append(all, it)
		}
	}
	slices.SortFunc(all, func(a, b *item) int { return cmp.Compare(a.Pos, b.Pos) })
	out := make([]Held, len(all))
	for i, it := range all {
		out[i] = Held{Name: it.Name, Type: it.Type, Keys: slices.Clone(it.Keys), Received: it.Received}
	}
	return out
}

// Inside counts what the own region needs (MSH-038): the records with a key in it. A record without one, whoever
// brought it, is no reason to leave a part of the region. A node without a region has none.
func (h *Holder) Inside(now time.Time) (count int) {
	for _, r := range h.Records(now) {
		if h.inside(r.Keys) {
			count++
		}
	}
	return count
}

// Usage says what is held, by type (MSH-053).
func (h *Holder) Usage() (records map[string]int, bytes, objectBytes, fileBytes int64) {
	records = map[string]int{}
	for t, a := range h.arrivals {
		if n := len(a.items) - a.dead; n > 0 {
			records[t] = n
		}
	}
	return records, h.bytes, h.objectBytes, h.log.cur.size
}

// EvidenceFor gives the identity records, delegations and revocations of these
// identities that the holder has.
func (h *Holder) EvidenceFor(ids ...string) map[string]any {
	out := newEvidence()
	seen := map[string]bool{}
	for _, id := range ids {
		p := h.parties[id]
		if p == nil || seen[id] {
			continue
		}
		seen[id] = true
		for _, l := range p.evidence() {
			for _, it := range l {
				if it.returns(h.last) || it.Type == "wwap.delegation" && p.needsDelegation(it, h.last) {
					h.addEvidence(out, it)
				}
			}
		}
	}
	return out
}

func newEvidence() map[string]any {
	return map[string]any{"identity_records": []any{}, "delegations": []any{}, "revocations": []any{}}
}

var evidenceList = map[string]string{"wwap.identity": "identity_records", "wwap.delegation": "delegations", "wwap.revocation": "revocations"}

func (h *Holder) addEvidence(ev map[string]any, it *item) {
	if m, err := h.object(it); err == nil {
		name := evidenceList[it.Type]
		ev[name] = append(ev[name].([]any), any(m))
	}
}

// --- time ---

const (
	keepOffered    = 90 * day            // a record without expires_at (MSH-039)
	keepRevocation = 400*day + wwap.Skew // the longest delegation, which can begin a little later (WIR-009, WIR-021, WIR-022)
	dropAtOnce     = 256
	lookEvery      = time.Minute
)

// Expire takes out what has ended. The caller does not call it while the clock is in
// doubt (MSH-031). It looks at the records only when one of them can have ended, and
// at most once a minute, because a stranger can send records that end one after the
// other. Nobody gets a record after its end, also when it is still there.
func (h *Holder) Expire(now time.Time) {
	h.tick(now)
	since := now.Sub(h.looked)
	over := h.Now && (h.records > h.Limits.Records || h.keys > h.Limits.Keys || h.bytes > h.Limits.Bytes)
	if since >= 0 && (now.Before(h.due) && !over || since < lookEvery) {
		return
	}
	names, floor := h.ended(now)
	for len(names) > 0 {
		n := min(len(names), dropAtOnce)
		if h.commit(&change{Drop: names[:n], Floor: floor}, nil, false) != nil {
			return // it stays due
		}
		names, floor = names[n:], nil
	}
	if h.Now {
		_ = h.shrink() // Full tells the node when this was not enough
	}
	h.log.flush() // when this fails, the next call writes it
	for slot, m := range h.marks {
		if !now.Before(m.Until) && h.MarkOf(slot, now) == nil {
			h.setMark(slot, nil) // no line is needed, because the file says when a mark ends
		}
	}
	h.pruneNonces(now, 0)
	for id, p := range h.parties {
		for _, it := range slices.Clone(p.remembered) {
			if !now.Before(it.Since.Add(keepRevocation)) {
				h.forgetRemembered(id, it.Name)
			}
		}
		if p.empty() && p.floor == 0 && !p.ended {
			delete(h.parties, id)
		}
	}
	h.forgetFloors()
	h.due, h.looked = h.nextEnd(now), now
}

// forgetFloors keeps a limit on the identities of which only the highest sequence is
// left. They have no end, so a stranger could add to them for ever. Any of them go.
func (h *Holder) forgetFloors() {
	left := -h.Limits.Marks / senderPart
	for _, p := range h.parties {
		if p.empty() {
			left++
		}
	}
	for id, p := range h.parties {
		if left <= 0 {
			return
		}
		if p.empty() {
			delete(h.parties, id)
			left--
		}
	}
}

// needsDelegation tells whether any surviving slotless record of this party was
// signed by the working key of d. MSH-007: an expired delegation is still returned
// as evidence for such records until it is revoked or ended by a newer identity record.
func (p *party) needsDelegation(d *item, now time.Time) bool {
	if !now.Before(d.Right) {
		return false
	}
	for _, t := range p.rest {
		for _, it := range t.items {
			if it.Slot == "" && it.returns(now) && now.Before(it.end()) && slices.Contains(it.SignedBy, d.Working) {
				return true
			}
		}
	}
	return false
}

// ended lists what is over. An identity goes when nobody has offered any of its
// records for 90 days and nothing else of it is held.
func (h *Holder) ended(now time.Time) (names []string, floor map[string]int64) {
	floor = map[string]int64{}
	for id, p := range h.parties {
		before := len(names)
		others := 0
		lists := [][]*item{p.revocations}
		for _, t := range p.rest {
			lists = append(lists, t.items)
		}
		for _, l := range lists {
			others += len(l)
			for _, it := range l {
				if !now.Before(it.end()) {
					names = append(names, it.Name)
				}
			}
		}
		others += len(p.delegations)
		for _, d := range p.delegations {
			if !now.Before(d.end()) && !p.needsDelegation(d, now) {
				names = append(names, d.Name)
			}
		}
		if len(names)-before < others || slices.ContainsFunc(p.identities, func(it *item) bool { return now.Before(it.end()) }) {
			continue
		}
		for _, it := range p.identities {
			names = append(names, it.Name)
		}
		if len(p.identities) > 0 && p.floor > 0 {
			floor[id] = p.floor // WIR-021: never back to an earlier key state
		}
	}
	if h.objects > 0 {
		for _, it := range h.items {
			if it.Type == "" && !now.Before(it.end()) {
				names = append(names, it.Name)
			}
		}
	}
	return names, floor
}

// nextEnd is the next instant at which something can end. An identity whose time has
// come and that is still needed is looked at again after an hour.
func (h *Holder) nextEnd(now time.Time) time.Time {
	next := now.Add(day) // for the marks
	for _, it := range h.items {
		e := it.end()
		if !now.Before(e) {
			e = now.Add(time.Hour)
		}
		if e.Before(next) {
			next = e
		}
	}
	return next
}

// end is the instant at which the holder drops an item: its period is over, its
// signer has lost the right, or nobody has offered it for long.
func (it *item) end() time.Time {
	idle := it.Offered.Add(keepOffered)
	switch {
	case it.Own && !it.Expires.IsZero():
		return it.Expires
	case it.Own:
		return wwap.Forever
	case it.Type == "wwap.revocation":
		return later(idle, it.Since.Add(keepRevocation))
	case !it.Expires.IsZero():
		idle = it.Expires
	}
	if it.Right.Before(idle) {
		return it.Right
	}
	return idle
}

func instantOrZero(r *wwap.Record, name string) time.Time {
	if r.Str(name) == "" {
		return time.Time{}
	}
	return r.Time(name)
}

func sequence(r *wwap.Record, name string) int64 {
	n, err := strconv.ParseInt(r.Str(name), 10, 64)
	if err != nil {
		return 1 << 62
	}
	return n
}
