package mesh

import (
	"encoding/base64"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// batch is the work on one message. It keeps the evidence of each identity apart,
// so that a fault concerns only the records of that identity (MSH-022).
type batch struct {
	h      *Holder
	raw    map[string]map[string][]map[string]any // identity: name of the list: records
	broken map[string]error                       // identity: fault of form in its evidence
	stores map[string]*wwap.Store
	faults map[string]error
	group  string // address group of the sender
	own    bool   // the records are of this node or of an agent that it serves
	shelf  *Shelf // listed book of a consent, nil for an ordinary put
	now    time.Time
	last   *wwap.Record
	bytes  []byte
	name   string
}

func (h *Holder) newBatch(evidence map[string]any, now time.Time) *batch {
	if OfferTestHook != nil {
		OfferTestHook("newBatch", nil, false)
	}
	b := &batch{h: h, raw: map[string]map[string][]map[string]any{}, broken: map[string]error{},
		stores: map[string]*wwap.Store{}, faults: map[string]error{}, now: now}
	for _, list := range evidenceOrder {
		a, _ := evidence[list].([]any)
		for _, x := range a {
			m, _ := x.(map[string]any)
			id := identityIn(m)
			if id == "" {
				continue // it belongs to nobody, so no record depends on it
			}
			if b.raw[id] == nil {
				b.raw[id] = map[string][]map[string]any{}
			}
			b.raw[id][list] = append(b.raw[id][list], m)
		}
	}
	return b
}

// identityIn names the identity to which an evidence record belongs. The first
// identity record is its own name.
func identityIn(m map[string]any) string {
	id, _ := m["identity"].(string)
	if id == "" && m["type"] == "wwap.identity" {
		id, _ = wwap.RecordDigest(m)
	}
	return id
}

var evidenceOrder = []string{"identity_records", "delegations", "revocations"}
var evidenceType = map[string]string{"identity_records": "wwap.identity", "delegations": "wwap.delegation", "revocations": "wwap.revocation"}

// store gives the verified evidence of one identity: what the holder has, and what
// came with this message. The error is the fault in what came.
func (b *batch) store(id string) (*wwap.Store, error) {
	if s := b.stores[id]; s != nil {
		return s, b.faults[id]
	}
	s := wwap.NewCopies(b.h.pol)
	b.stores[id] = s
	have, work := b.h.restore(s, id)
	s.Cost += work
	ev, err := b.parse(id)
	if err == nil && len(ev.IdentityRecords) > 0 && sequence(ev.IdentityRecords[0], "sequence") > int64(have) {
		err = wwap.Refuse(wwap.EvidenceMissing, "the evidence does not begin where the evidence of this holder ends")
	}
	if err == nil {
		err = s.Merge(ev, b.now)
	}
	b.faults[id] = err
	return s, err
}

// parse reads the evidence records of one identity.
func (b *batch) parse(id string) (*wwap.Evidence, error) {
	ev, bytes := &wwap.Evidence{}, 0
	defer func() { b.stores[id].Cost += bytes / bytesOfCheck }()
	for _, list := range evidenceOrder {
		for _, m := range b.raw[id][list] {
			raw, err := wwap.Canonical(m)
			if err != nil {
				return nil, err
			}
			bytes += len(raw)
			r, err := wwap.ParseRecord(raw, evidenceType[list])
			if err != nil {
				return nil, err
			}
			switch list {
			case "identity_records":
				ev.IdentityRecords = append(ev.IdentityRecords, r)
			case "delegations":
				ev.Delegations = append(ev.Delegations, r)
			default:
				ev.Revocations = append(ev.Revocations, r)
			}
		}
	}
	return ev, nil
}

// restore puts what is held of an identity into a store. It gives the length of the
// chain of its identity records, and the work in signature checks.
func (h *Holder) restore(s *wwap.Store, id string) (have, work int) {
	p := h.parties[id]
	if p == nil {
		return 0, 0
	}
	var all []wwap.HeldEvidence
	read := int64(0)
	lists := p.evidence()
	lists[2] = append(slices.Clone(lists[2]), p.remembered...)
	for _, l := range lists {
		for _, it := range l {
			if h.parsed[it] == nil {
				read += it.Size
			}
			if r, err := h.record(it); err == nil {
				all = append(all, wwap.HeldEvidence{Record: r, At: it.Since})
			}
		}
	}
	return s.Restore(id, all, p.ended), int(read/bytesOfCheck) + len(all)/evidenceOfCheck
}

// Offer takes a put (MSH-021, MSH-023). Each record is decided alone. group is the
// address group of the sender, or "" for what this node has asked for itself, which
// is under no limit for one sender.
func (h *Holder) Offer(p Put, group string, now time.Time) []Result {
	return h.offerWithShelf(p, group, now, nil)
}

// OfferConsent offers consents connected to a book that the holder already lists
// (MSH-044). Their keys name that book, which the records themselves do not contain.
func (h *Holder) OfferConsent(p Put, shelf *Shelf, group string, now time.Time) []Result {
	return h.offerWithShelf(p, group, now, shelf)
}

func (h *Holder) offerWithShelf(p Put, group string, now time.Time, shelf *Shelf) []Result {
	h.tick(now)
	if err := h.log.flush(); err != nil {
		return unwritten(p)
	}
	b := h.newBatch(p.Evidence, now)
	b.group, b.shelf = group, shelf
	var out []Result
	for _, m := range p.Records {
		b.last, b.bytes, b.name = nil, nil, ""
		kind, _ := m["type"].(string)
		out = append(out, b.safe(p, len(out), kind, m, nil, func() Result { return b.offer(m) }))
	}
	for _, o := range p.Objects {
		b.last, b.bytes, b.name = nil, o, ""
		out = append(out, b.safe(p, len(out), "object", nil, o, func() Result { return h.offerObject(o, group, now) }))
	}
	if err := h.log.flush(); err != nil {
		return unwritten(p)
	}
	return out
}

var OfferTestHook func(kind string, raw []byte, changing bool) // assigned only by tests

// StorePanic says that an offer panicked after its store change began.
type StorePanic struct {
	Kind, Group string
	Raw         []byte
	Value       any
}

// safe refuses one object whose checks panic. A panic during a change remains fatal.
func (b *batch) safe(put Put, at int, kind string, m map[string]any, raw []byte, work func() Result) (out Result) {
	h := b.h
	if kind != "object" && !publicTypes[kind] {
		kind = "unknown"
	}
	bytesOf := func() []byte {
		if raw == nil && b.bytes != nil {
			raw = b.bytes
		}
		if raw == nil && m != nil {
			raw, _ = wwap.Canonical(m)
		}
		return raw
	}
	defer func() {
		if p := recover(); p != nil {
			changing := h.changing
			data, name := raw, b.name
			func() {
				defer func() { _ = recover() }()
				data = bytesOf()
			}()
			if name == "" && m != nil {
				func() {
					defer func() { _ = recover() }()
					if OfferTestHook != nil {
						OfferTestHook("digest", data, false)
					}
					name, _ = wwap.RecordDigest(m)
				}()
			}
			if name == "" {
				func() {
					defer func() { _ = recover() }()
					if names := put.Names(); at < len(names) {
						name = names[at]
					}
				}()
			}
			if name == "" {
				name = wwap.RawDigest(data)
			}
			b.stores, b.faults = map[string]*wwap.Store{}, map[string]error{}
			if changing {
				panic(StorePanic{kind, b.group, data, p})
			}
			h.changing = false
			if h.Panic != nil {
				h.Panic(kind, b.group, data, p)
			}
			out = refusal(name, wwap.Refuse(wwap.NotWanted, "the object panicked its reader"), "")
		}
	}()
	if OfferTestHook != nil {
		OfferTestHook(kind, bytesOf(), false)
	}
	out = work()
	out.Record = b.last
	return out
}

// RefusePut refuses every object after a put panicked before changing the store.
func RefusePut(p Put) (out []Result) {
	var names []string
	func() {
		defer func() { _ = recover() }()
		names = p.Names()
	}()
	for range len(p.Records) + len(p.Objects) {
		name := wwap.RawDigest(nil)
		if i := len(out); i < len(names) && names[i] != "" {
			name = names[i]
		}
		out = append(out, refusal(name, wwap.Refuse(wwap.NotWanted, "the put panicked its reader"), ""))
	}
	return out
}

// unwritten is the answer when the disk takes nothing: nobody may rely on this holder.
func unwritten(p Put) (out []Result) {
	for _, n := range p.Names() {
		out = append(out, refusal(n, wwap.Refuse(wwap.Busy, "the store cannot be written"), ""))
	}
	return out
}

// offer decides one record in the order of MSH-023: size, encoding, structure,
// period, mark, rate, evidence, signature.
func (b *batch) offer(m map[string]any) Result {
	h, now := b.h, b.now
	r, name, raw, err := parsePublic(m)
	b.last, b.bytes, b.name = r, raw, name
	if err != nil {
		return refusal(name, err, "")
	}
	if r.Type == "wwap.node" && r.Str("mesh") != h.mesh { // MSH-018, MSH-035
		return refusal(name, wwap.Refuse(wwap.NotWanted, "a node of another mesh"), "")
	}
	if r.Type == "wwap.node" && r.Obj["listed"] == false { // MSH-008: a holder does not keep it
		return refusal(name, wwap.Refuse(wwap.NotWanted, "this node does not want to be found"), "")
	}
	if err := CheckPeriod(r, now); err != nil {
		return refusal(name, err, "")
	}
	if h.choices != nil {
		it := h.newItem(r, raw, b.group, now)
		if h.choices.decision(description(it), now).Refuse {
			if err := b.verifyRefused(r, it); err != nil {
				return refusal(name, err, "")
			}
			return refusal(name, wwap.Refuse(wwap.NotWanted, "record refused"), "")
		}
	}
	have := h.items[name]
	if have != nil {
		h.offeredAgain(have, now)
		if have.returns(now) && !brings(r, have.Sigs) {
			h.broughtBy(have, b.group)
			return known(name)
		}
	}
	mark := h.MarkOf(SlotOf(r), now)
	state := mark.Compare(RevisionOf(r), name)
	if state == "older" { // MSH-006
		return refusal(name, wwap.Refuse(wwap.NotCurrent, "a higher revision is known"), mark.Names[0])
	}
	urgent := r.Type == "wwap.revocation" || r.Obj["withdrawn"] == true
	if err := h.mayCheck(b.group, urgent, now); err != nil {
		switch {
		case have != nil && have.returns(now):
			return known(name) // the other signatures can wait
		case state == "contradiction":
			return refusal(name, wwap.Refuse(wwap.NotCurrent, "another record has this revision"), mark.Names[0])
		}
		return refusal(name, err, "")
	}
	defer b.charge(issuerOf(r))
	fresh, err := b.verify(r)
	if state == "contradiction" {
		if err == nil && len(mark.Names) < 2 {
			b.add(fresh, "contradiction") // MSH-006: both are kept
		}
		return refusal(name, wwap.Refuse(wwap.NotCurrent, "another record has this revision"), mark.Names[0])
	}
	if err != nil {
		if have != nil && have.returns(now) {
			return known(name) // a spoiled copy of a record that is held
		}
		return refusal(name, err, "")
	}
	var consent *BookPaper
	if r.Type == "wwap.book-consent" {
		if b.shelf == nil {
			return refusal(name, wwap.Refuse(wwap.EvidenceMissing, "the book record of this consent is not listed"), "")
		}
		paper, err := PaperOf(r.Obj)
		if err == nil {
			was := h.changing
			h.changing = true
			if OfferTestHook != nil {
				OfferTestHook("shelf.Admit", nil, true)
			}
			err = b.shelf.Admit(paper, nil)
			h.changing = was
		}
		if err != nil {
			return refusal(name, err, "")
		}
		consent = paper
	}
	if have != nil {
		return b.join(have, fresh)
	}
	if fresh.stored { // evidence, which was kept while it was checked
		return kept(name)
	}
	if err := b.add(fresh, state); err != nil {
		if consent != nil {
			was := h.changing
			h.changing = true
			if OfferTestHook != nil {
				OfferTestHook("shelf.forget", nil, true)
			}
			b.shelf.forget(consent)
			h.changing = was
		}
		return refusal(name, err, "")
	}
	return kept(name)
}

const rewriteOffered = day // how exactly the time of the last offer is saved

func (h *Holder) offeredAgain(it *item, now time.Time) {
	if now.Sub(it.Offered).Abs() >= rewriteOffered { // the clock can have been put back
		h.commit(&change{Seen: map[string]time.Time{it.Name: now}}, nil, false)
	}
}

// broughtBy records another address group that brought a copy of a held record (MSH-039).
func (h *Holder) broughtBy(it *item, group string) {
	if group == "" || len(it.bringers()) >= bringerPlaces || slices.Contains(it.bringers(), group) {
		return
	}
	h.commit(&change{Brought: map[string]string{it.Name: group}}, nil, false)
}

// verified is a record whose signatures were checked.
type verified struct {
	r      *wwap.Record // the copy that is kept (MSH-001)
	keys   []string     // keys whose signatures count
	store  *wwap.Store  // evidence of its signer
	stored bool
}

// verify checks evidence and signatures of one record, and keeps what it learns
// about an identity that the holder knows (WIR-021).
func (b *batch) verify(r *wwap.Record) (*verified, error) {
	id := issuerOf(r)
	s, err := b.store(id)
	v := &verified{r: r, store: s}
	if err == nil {
		switch {
		case !isEvidence(r.Type):
			v.r, v.keys, err = s.VerifyCopy(r, b.now)
		case b.h.items[r.Digest()] != nil:
			v.r, err = s.CopyOfHeld(r, b.now)
		default:
			v.stored = true
			if err = b.mergeOne(r, s); err == nil && r.Type == "wwap.delegation" && s.DelegationEnded(r) {
				err = wwap.Refuse(wwap.NotAuthorized, "a newer identity record ended this delegation") // WIR-022
			}
		}
	}
	if b.h.parties[id] != nil || v.stored && err == nil {
		b.learn(id, s)
	}
	if err == nil && b.behind(id, s) {
		err = wwap.Refuse(wwap.EvidenceMissing, "this identity has a newer identity record")
	}
	if err == nil && v.stored && b.h.items[r.Digest()] == nil {
		if err = b.keepStored(r, s); err == nil {
			was := b.h.changing
			b.h.changing = true           // the delegation is stored already
			b.h.renewRights(id, s, b.now) // it can be a longer delegation for the same key
			b.h.changing = was
		}
	}
	return v, err
}

// charge counts the work for one record. What the evidence of an identity costs is
// counted once in a message.
func (b *batch) charge(id string) {
	if s := b.stores[id]; s != nil {
		b.h.spend(b.group, max(s.Cost, 1), b.now)
		s.Cost = 0
	}
}

// keepStored keeps the copy of an evidence record that the store has verified.
func (b *batch) keepStored(r *wwap.Record, s *wwap.Store) error {
	ev := s.EvidenceOf(issuerOf(r))
	for _, l := range [][]*wwap.Record{ev.IdentityRecords, ev.Delegations, ev.Revocations} {
		for _, x := range l {
			if x.Digest() == r.Digest() {
				return b.keepEvidence(x)
			}
		}
	}
	return wwap.Refuse(wwap.IdentityForked, "the identity record depends on a sequence with two records")
}

// behind: the holder verified a higher sequence before and has dropped it since.
func (b *batch) behind(id string, s *wwap.Store) bool {
	p := b.h.parties[id]
	cur := s.Current(id)
	return p != nil && cur != nil && p.floor > sequence(cur, "sequence")
}

// mergeOne adds an evidence record that stands in `records`.
func (b *batch) mergeOne(r *wwap.Record, s *wwap.Store) error {
	ev := &wwap.Evidence{}
	switch r.Type {
	case "wwap.identity":
		cur := s.Current(IdentityOf(r))
		if n := sequence(r, "sequence"); cur == nil && n > 0 || cur != nil && n > sequence(cur, "sequence")+1 {
			return wwap.Refuse(wwap.EvidenceMissing, "the identity records before this one are missing")
		}
		ev.IdentityRecords = []*wwap.Record{r}
	default:
		cur := s.Current(r.Str("identity"))
		if cur == nil || sequence(r, "identity_sequence") > sequence(cur, "sequence") {
			return wwap.Refuse(wwap.EvidenceMissing, "the identity record that signs this one is missing")
		}
		if r.Type == "wwap.delegation" {
			ev.Delegations = []*wwap.Record{r}
		} else {
			ev.Revocations = []*wwap.Record{r}
		}
	}
	return s.Merge(ev, b.now)
}

// learn keeps new identity records and revocations of one identity. Both are always
// taken, because they can only take rights away. Delegations are taken with a record
// that needs them. Behind an identity record that finds no room none is kept, so the
// chain has no gap. What the news say about rights holds also without room for them
// (MSH-007).
func (b *batch) learn(id string, s *wwap.Store) {
	h, news, was, begun := b.h, false, b.h.changing, b.h.begun
	// When something of the evidence was stored, the change ends only when the rights are renewed.
	mark := func() { h.changing = was || h.begun > begun }
	p := h.party(id)
	ev := s.EvidenceOf(id)
	gap := int64(1) << 62
	for _, r := range append(slices.Clone(ev.IdentityRecords), ev.Revocations...) {
		if h.items[r.Digest()] != nil || p.hasRemembered(r.Digest()) {
			continue
		}
		news = true
		if r.Type != "wwap.identity" {
			if b.keepEvidence(r) != nil {
				b.rememberRevocation(r) // WIR-021: remember verified revocations even when the store is full
			}
			mark()
			continue
		}
		if n := sequence(r, "sequence"); n >= gap || b.keepEvidence(r) != nil {
			gap = min(gap, n)
			if p := h.parties[id]; p != nil && p.floor < n {
				h.commit(&change{Floor: map[string]int64{id: n}}, nil, false) // WIR-021: the state before it is over
			}
		}
		mark()
		if id == h.self && !b.own { // MSH-064, for a key change
			was := h.changing
			h.changing = true
			if OfferTestHook != nil {
				OfferTestHook("ahead", nil, true)
			}
			h.ahead = r
			h.changing = was
		}
	}
	if s.Ended(id) && h.parties[id] != nil && !h.parties[id].ended {
		h.commit(&change{Ended: map[string]int64{id: h.parties[id].floor}}, nil, false)
		mark()
		news = true
	}
	if news {
		h.renewRights(id, s, b.now)
	}
	h.changing = was
}

func (b *batch) keepEvidence(r *wwap.Record) error {
	raw, err := wwap.Canonical(r.Obj)
	if err != nil {
		return err
	}
	it := b.h.newItem(r, raw, b.group, b.now)
	it.Right = wwap.Forever
	it.Own = b.own || it.Issuer == b.h.self // MSH-017
	p, urgent := b.h.parties[it.Issuer], true
	if !it.Own {
		// A key change of an identity that is known takes a right away, like a revocation.
		urgent = r.Type == "wwap.revocation" || r.Type == "wwap.identity" && p != nil
		if err := b.h.room(it, nil, share{}, urgent); err != nil {
			return err
		}
		if p != nil && !p.roomOfOne(it) {
			return wwap.Refuse(wwap.Busy, "this identity has too much evidence")
		}
	}
	if _, err = b.h.places(it, nil, b.now); err != nil {
		return err
	}
	if b.h.mayClear(it, nil) {
		if err := b.h.clear(growth(it, nil, nil), nil, urgent); err != nil {
			return err
		}
	}
	return b.h.commit(&change{Add: it}, raw, false)
}

// rememberRevocation durably keeps a verified revocation that could not be listed (WIR-021).
func (b *batch) rememberRevocation(r *wwap.Record) {
	h := b.h
	p := h.party(issuerOf(r))
	if p.hasRemembered(r.Digest()) || h.remembered >= h.Limits.Marks || len(p.remembered) >= identityPlaces {
		return
	}
	raw, err := wwap.Canonical(r.Obj)
	if err != nil {
		return
	}
	it := h.newItem(r, raw, b.group, b.now)
	it.Right = wwap.Forever
	it.Own = b.own || it.Issuer == h.self
	_ = h.commit(&change{Remember: it}, raw, false)
}

// renewRights looks again at the records of an identity after a change of its
// evidence (MSH-007). No signature is checked again. The caller marks the change when it has stored something.
func (h *Holder) renewRights(id string, s *wwap.Store, now time.Time) {
	p := h.parties[id]
	if p == nil {
		return
	}
	if OfferTestHook != nil {
		OfferTestHook("rights", nil, h.changing)
	}
	news, right := map[string]time.Time{}, s.Rights(id, now)
	for _, l := range p.rest {
		s.Cost += len(l.items) / recordsOfCheck
		for _, it := range l.items {
			if t := right(it.Type, it.SignedBy, it.Slot != ""); !t.Equal(it.Right) {
				news[it.Name] = t
			}
		}
	}
	for _, it := range p.delegations {
		if r, err := h.record(it); err == nil && s.DelegationEnded(r) && !it.Right.IsZero() {
			news[it.Name] = time.Time{}
		}
	}
	if len(news) > 0 {
		h.commit(&change{Right: news}, nil, false)
	}
}

func issuerOf(r *wwap.Record) string {
	switch r.Type {
	case "wwap.identity":
		return IdentityOf(r)
	case "wwap.delegation", "wwap.revocation":
		return r.Str("identity")
	}
	return r.Str("issuer")
}

// newItem describes a record that arrives now.
func (h *Holder) newItem(r *wwap.Record, raw []byte, group string, now time.Time) *item {
	it := &item{Name: r.Digest(), Type: r.Type, Size: int64(len(raw)), Pos: h.start.Next, Received: now, Since: now, Offered: now,
		Issued: instantOrZero(r, "issued_at"), Expires: instantOrZero(r, "expires_at"), Keys: KeysOf(r), Issuer: issuerOf(r), Slot: SlotOf(r),
		Gone: r.Obj["withdrawn"] == true, Sigs: signatureKeys(r), From: group, Brought: groupsFrom(group)}
	switch r.Type {
	case "wwap.identity":
		it.Seq = sequence(r, "sequence")
	case "wwap.delegation":
		it.Seq, it.Working = sequence(r, "identity_sequence"), r.Map("key")["key_id"].(string)
	case "wwap.revocation":
		it.Seq = sequence(r, "identity_sequence")
	case "wwap.node":
		it.Group = groupOfNode(r)
	case "wwap.listing":
		it.Nodes, it.Offer = texts(r.Obj["nodes"]), offerOf(r)
	}
	if it.Slot != "" {
		it.Revision = RevisionOf(r)
	}
	return it
}

// add keeps a verified statement with its evidence. state is what the mark says.
func (b *batch) add(v *verified, state string) error {
	h := b.h
	raw, err := wwap.Canonical(v.r.Obj)
	if err != nil {
		return err
	}
	it := h.newItem(v.r, raw, b.group, b.now)
	if it.Type == "wwap.book-consent" && b.shelf != nil {
		it.Keys = KeysOfConsent(b.shelf.Book)
	}
	it.Own, it.SignedBy = b.own || it.Issuer == h.self, v.keys
	it.Right = v.store.RightUntil(it.Type, it.Issuer, it.SignedBy, it.Slot != "", b.now)
	if it.Issuer == h.self && it.Slot != "" && !b.own { // MSH-064
		was := h.changing
		h.changing = true
		if OfferTestHook != nil {
			OfferTestHook("ahead", nil, true)
		}
		h.ahead = v.r
		h.changing = was
	}
	c := &change{Add: it}
	var gone []*item
	if it.Slot != "" {
		gone = b.replace(it, c, state)
	}
	if err = b.roomAndPlace(it, gone, c, state == "contradiction", v); err == nil {
		err = b.keepNeeded(v)
	}
	if err != nil && state == "contradiction" { // MSH-006: then at least neither of the two is used
		return h.commit(&change{Marks: c.Marks}, nil, false)
	}
	if err != nil {
		return err
	}
	it.Pos = h.start.Next // after its evidence
	return h.commit(c, raw, false)
}

func (b *batch) roomAndPlace(it *item, gone []*item, c *change, contradiction bool, v *verified) (err error) {
	h, urgent, extra := b.h, it.Gone || contradiction, share{}
	if !it.Own {
		extra = b.missing(v) // the room for a record includes its evidence (MSH-038)
		if err := h.room(it, gone, extra, urgent); err != nil {
			return err
		}
	}
	if c.Leave, err = h.places(it, gone, b.now); err != nil || !h.mayClear(it, gone) {
		return err
	}
	return h.clear(growth(it, gone, nil).plus(extra), gone, urgent)
}

// replace writes the mark of the slot (MSH-006) and gives the records that a newer one
// takes out. A slot that goes on is held since the first of them, but under a key that
// none of them had only from now on. Otherwise a slot with an old quiet topic would
// come first under every other one.
func (b *batch) replace(it *item, c *change, state string) (gone []*item) {
	m, old := Mark{}, []*item(nil)
	if was := b.h.MarkOf(it.Slot, b.now); was != nil {
		m = Mark{Revision: was.Revision, Names: slices.Clone(was.Names), Until: was.Until}
		for _, n := range was.Names {
			if x := b.h.items[n]; x != nil {
				old = append(old, x)
			}
		}
	}
	m.Take(it.Revision, it.Name, it.Issued, b.now)
	m.From = b.group
	c.Marks = map[string]*Mark{it.Slot: &m}
	same := true
	it.Under = make([]time.Time, len(it.Keys))
	for i, k := range it.Keys {
		it.Under[i] = b.now
		for _, x := range old {
			if t := x.since(k); slices.Contains(x.Keys, k) && t.Before(it.Under[i]) {
				it.Under[i] = t
			}
		}
		if same = same && it.Under[i].Equal(it.Under[0]); it.Under[i].Before(it.Since) {
			it.Since = it.Under[i]
		}
	}
	if same {
		it.Under = nil // Since says it
	}
	if state != "newer" {
		return nil
	}
	for _, x := range old {
		c.Drop = append(c.Drop, x.Name)
		it.Own = it.Own || x.Own
	}
	return old
}

// keepNeeded lists the evidence of a record that is kept too (MSH-021).
func (b *batch) keepNeeded(v *verified) error {
	id := issuerOf(v.r)
	b.learn(id, v.store)
	cur := v.store.Current(id)
	if cur == nil || b.h.items[cur.Digest()] == nil {
		return wwap.Refuse(wwap.Busy, "no room for the identity records of the signer")
	}
	for _, d := range v.store.DelegationsOf(id, v.keys) {
		if b.h.items[d.Digest()] == nil {
			if err := b.keepEvidence(d); err != nil {
				return err
			}
		}
	}
	return nil
}

// join adds the new good signatures of another copy (MSH-001), with the evidence that
// they need.
func (b *batch) join(have *item, v *verified) Result {
	h, now := b.h, b.now
	returned := have.returns(now)
	held, err := h.record(have)
	if err != nil {
		return refusal(have.Name, err, "")
	}
	joined, err := JoinCopies(held, v.r)
	if err != nil {
		return known(have.Name)
	}
	if joined == nil {
		if returned {
			return known(have.Name)
		}
		joined = held // no signature is new, but its evidence can give the right back
	}
	raw, err := wwap.Canonical(joined.Obj)
	if err == nil && !isEvidence(have.Type) {
		err = b.keepNeeded(v)
	}
	if err != nil {
		if returned {
			return known(have.Name)
		}
		return refusal(have.Name, err, "")
	}
	it := *have
	it.at, it.next, it.dropped = span{}, span{}, false
	it.Size, it.Sigs, it.Offered = int64(len(raw)), signatureKeys(joined), now
	it.Brought = addBringer(have.bringers(), b.group)
	if !returned { // it is new for everybody who asks
		it.Pos, it.Received = h.start.Next, now
	}
	if !isEvidence(it.Type) {
		it.SignedBy = append(slices.Clone(have.SignedBy), v.keys...)
		slices.Sort(it.SignedBy)
		it.SignedBy = slices.Compact(it.SignedBy)
		it.Right = v.store.RightUntil(it.Type, it.Issuer, it.SignedBy, it.Slot != "", now)
	}
	if !it.Own {
		gone := []*item{have}
		err := h.room(&it, gone, share{}, it.Gone)
		if err == nil && h.mayClear(&it, gone) {
			err = h.clear(growth(&it, gone, nil), gone, it.Gone)
		}
		if err != nil {
			if returned {
				return known(have.Name) // without the other signatures
			}
			return refusal(have.Name, err, "")
		}
	}
	if returned {
		h.commit(&change{Add: &it}, raw, false)
		return known(have.Name)
	}
	if !it.returns(now) {
		return refusal(have.Name, wwap.Refuse(wwap.NotAuthorized, "its signer lost the right"), "")
	}
	if err := h.commit(&change{Add: &it}, raw, false); err != nil {
		return refusal(have.Name, err, "")
	}
	return kept(have.Name)
}

// offerObject keeps bytes that are no record, while there is room.
func (h *Holder) offerObject(b []byte, group string, now time.Time) Result {
	name := wwap.RawDigest(b)
	if err := CheckName(name, b); err != nil {
		return refusal(name, err, "")
	}
	return h.keepCheckedObject(name, b, group, now)
}

func (h *Holder) keepCheckedObject(name string, b []byte, group string, now time.Time) Result {
	if !h.choices.WantsObject(name, now) {
		return refusal(name, wwap.Refuse(wwap.NotWanted, "object not requested"), "")
	}
	if it := h.items[name]; it != nil {
		h.offeredAgain(it, now)
		return known(name)
	}
	it := &item{Name: name, Size: int64(len(b)), Pos: h.start.Next, Received: now, Since: now, Offered: now, Right: wwap.Forever, From: group, Brought: groupsFrom(group)}
	if err := h.room(it, nil, share{}, false); err != nil {
		return refusal(name, err, "")
	}
	if err := h.commit(&change{Add: it}, base64.RawURLEncoding.AppendEncode(nil, b), true); err != nil {
		return refusal(name, wwap.Refuse(wwap.Busy, "the store cannot be written"), "")
	}
	return kept(name)
}

// Own keeps a record of this node, or of an agent that it serves, whatever its
// region and room (MSH-017). evidence is needed for what the holder does not have.
func (h *Holder) Own(r *wwap.Record, evidence map[string]any, now time.Time) error {
	h.tick(now)
	if err := h.keepOwn(r, evidence, now); err != nil {
		return err
	}
	return h.log.flush()
}

func (h *Holder) keepOwn(r *wwap.Record, evidence map[string]any, now time.Time) error {
	b := h.newBatch(evidence, now)
	b.own = true
	if err := CheckPeriod(r, now); err != nil {
		return err
	}
	state := h.MarkOf(SlotOf(r), now).Compare(RevisionOf(r), r.Digest())
	if state == "older" || state == "contradiction" {
		return wwap.Refuse(wwap.NotCurrent, "revision %s was used or passed already", r.Str("revision"))
	}
	v, err := b.verify(r)
	if err != nil {
		return err
	}
	if have := h.items[r.Digest()]; have != nil {
		if !have.Own {
			mine := *have
			mine.Own, mine.next, mine.dropped = true, span{}, false
			raw, err := h.log.read(have.at)
			if err != nil {
				return err
			}
			return h.commit(&change{Add: &mine}, raw, false)
		}
		return nil
	}
	if err := b.add(v, state); err != nil {
		return err
	}
	return h.keepOwnEvidence(issuerOf(r))
}

// keepOwnEvidence marks the evidence of an own record as own, so that it stays.
func (h *Holder) keepOwnEvidence(id string) error {
	for _, l := range h.party(id).evidence() {
		for _, it := range slices.Clone(l) {
			if it.Own {
				continue
			}
			raw, err := h.log.read(it.at)
			if err != nil {
				return err
			}
			mine := *it
			mine.Own, mine.next, mine.dropped = true, span{}, false
			if err := h.commit(&change{Add: &mine}, raw, false); err != nil {
				return err
			}
		}
	}
	return nil
}
