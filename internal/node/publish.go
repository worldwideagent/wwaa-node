package node

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// own is one record of this node that has to be findable.
type own struct {
	rec  *wwap.Record
	keys []*ownKey
	done bool // its publishing has begun, so it is no new record any more

	notWanted map[string]time.Time // last explicit NOT_WANTED per peer for this revision
	kept      map[string]time.Time // who answered `kept` or `known` for this revision: the last offer to it (MSH-035)
	over      map[string]bool      // of these, who answered a later lookup without the record. It is passed over until it returns it

	foreign bool // somebody else signed it, and the operator handed it over (MSH-035: anyone may offer a valid record)
}

// ownKey is one key of an own record, and what the node knows about the copies there.
type ownKey struct {
	mesh.ListKey
	at     mesh.Region     // the key
	known  map[string]bool // the known copies: nodes that returned the record, or answered `kept` or `known`, at the last lookup of this key (MSH-036)
	looked bool            // a lookup has ended since the record was signed
	last   time.Time       // the last turn
	busy   bool            // somebody works on it now
	round  *round          // work that is not finished

	// With -waits long:
	refused map[string]bool // who refused the record since the last lookup of this key
	waits   mesh.Waits      // when it is read back
	then    map[string]bool // the contacts at the last lookup of this key
	early   time.Time       // the last lookup that a new contact caused
}

// newKey is a key at which nobody has the record yet.
func newKey(k mesh.ListKey) *ownKey {
	return &ownKey{ListKey: k, at: mesh.OfKey(mesh.KeyOf(k.Kind, k.Value)), known: map[string]bool{}, refused: map[string]bool{}}
}

// copies gives the number of known copies for each key at which the node has looked, for the status.
func (o *own) copies() map[int]int {
	all := map[int]int{}
	for i, k := range o.keys {
		if k.looked || len(k.known) > 0 {
			all[i] = len(k.known)
		}
	}
	return all
}

// round is one time of publishing or reading back one key (MSH-035): a lookup, and then the offers to those who did not
// return the record. It can take several actions, because one action moves only so many bytes (MSH-036).
type round struct {
	begun   time.Time
	look    *looking
	holders map[string]string // who has returned, kept or known the record: its address group
	other   map[string]mesh.Peer
	placing *mesh.Placing   // nil until the lookup has ended
	next    *mesh.Peer      // the node whose offer did not fit any more
	first   map[string]bool // contacts still waiting for the first offer
	offers  int

	publish  bool            // it publishes the key, and does not only read it back
	contacts map[string]bool // those of the node when the lookup began
	returned int             // how many nodes returned the record
}

const (
	roundLife  = time.Hour // what nobody has gone on with for so long begins again
	otherMost  = 4         // records of the own slots with another name that one round looks at
	resultSize = 300       // bytes of one result of a put
	maxForeign = 4096      // accepted records of others kept in the publication timetable (MSH-035)
)

// isForeignScheduled reports whether a verified record of somebody else needs a slot or
// key in the mesh and may be offered to others (MSH-008, MSH-035).
func (n *Node) isForeignScheduled(r *wwap.Record) bool {
	if r == nil || unlistedNode(r) {
		return false
	}
	if r.Str("issuer") == n.self.ID || mesh.IdentityOf(r) == n.self.ID || r.Str("identity") == n.self.ID {
		return false
	}
	return mesh.SlotOf(r) != "" || len(mesh.KeysOf(r)) > 0
}

// foreignActiveLocked reports whether a scheduled foreign record is still held, inside
// its period, and not superseded or contradicted in its slot. The caller holds mu.
func (n *Node) foreignActiveLocked(o *own, now time.Time) bool {
	if !o.foreign {
		return true
	}
	name := o.rec.Digest()
	if !n.hold.Has(name) || mesh.CheckPeriod(o.rec, now) != nil {
		return false
	}
	if slot := mesh.SlotOf(o.rec); slot != "" {
		mark := n.hold.MarkOf(slot, now)
		if mark == nil || mark.Contradicted() || mark.Revision > mesh.RevisionOf(o.rec) || !slices.Contains(mark.Names, name) {
			return false
		}
	}
	return true
}

// successorLocked gives the newer revision that the store has in the slot of a record of somebody else. The caller
// holds mu.
func (n *Node) successorLocked(o *own, now time.Time) *wwap.Record {
	slot := mesh.SlotOf(o.rec)
	if slot == "" {
		return nil
	}
	mark := n.hold.MarkOf(slot, now)
	if mark == nil || mark.Contradicted() || len(mark.Names) != 1 || mark.Revision <= mesh.RevisionOf(o.rec) {
		return nil
	}
	b, ok := n.hold.Get(mark.Names[0])
	if !ok {
		return nil
	}
	r, err := foreignRecord(n, "successor/store", "store", b, "")
	if err != nil {
		return nil
	}
	return r
}

// pruneForeignLocked puts a newer revision, also a withdrawal, in the place of the one before, with the keys that only
// that one had (MSH-035), and removes the records of others that have ended. The caller holds mu.
func (n *Node) pruneForeignLocked(now time.Time) {
	for i, o := range n.records {
		if !o.foreign || n.foreignActiveLocked(o, now) {
			continue
		}
		if r := n.successorLocked(o, now); r != nil {
			if n.keepForeignLocked(r, now) == nil && n.records[i] != o {
				n.records[i].done = true // the mesh has it already, so it waits for the timer
			}
		}
	}
	kept := n.records[:0]
	removed := false
	for _, o := range n.records {
		if o.foreign && !n.foreignActiveLocked(o, now) {
			removed = true
			continue
		}
		kept = append(kept, o)
	}
	if removed {
		clear(n.records[len(kept):])
		n.records = kept
		n.changed.Store(true)
	}
}

func (n *Node) foreignCountLocked() int {
	count := 0
	for _, o := range n.records {
		if o.foreign {
			count++
		}
	}
	return count
}

func (n *Node) foreignNamesLocked() []string {
	var names []string
	for _, o := range n.records {
		if o.foreign {
			names = append(names, o.rec.Digest())
		}
	}
	return names
}

// foreignWouldExceedLocked checks whether adding these foreign records would pass maxForeign.
// Existing digests and replacements of an existing foreign slot do not take new places.
func (n *Node) foreignWouldExceedLocked(records []*wwap.Record, now time.Time) bool {
	n.pruneForeignLocked(now)
	haveDigest := map[string]bool{}
	haveSlot := map[string]bool{}
	count := 0
	for _, o := range n.records {
		if !o.foreign {
			continue
		}
		count++
		haveDigest[o.rec.Digest()] = true
		if slot := mesh.SlotOf(o.rec); slot != "" {
			haveSlot[slot] = true
		}
	}
	added := 0
	seenDigest := map[string]bool{}
	seenSlot := map[string]bool{}
	for _, r := range records {
		if !n.isForeignScheduled(r) {
			continue
		}
		d := r.Digest()
		if haveDigest[d] || seenDigest[d] {
			continue
		}
		seenDigest[d] = true
		if slot := mesh.SlotOf(r); slot != "" {
			if haveSlot[slot] || seenSlot[slot] {
				continue
			}
			seenSlot[slot] = true
		}
		added++
	}
	return count+added > maxForeign
}

// keepForeignLocked puts an accepted foreign record into the publication and read-back
// timetable (MSH-035, MSH-036). The caller holds mu.
func (n *Node) keepForeignLocked(r *wwap.Record, now time.Time) error {
	if !n.isForeignScheduled(r) {
		return nil
	}
	name := r.Digest()
	if !n.hold.Has(name) || mesh.CheckPeriod(r, now) != nil {
		return nil
	}
	slot := mesh.SlotOf(r)
	if slot != "" {
		mark := n.hold.MarkOf(slot, now)
		if mark == nil || mark.Contradicted() || mark.Revision > mesh.RevisionOf(r) || !slices.Contains(mark.Names, name) {
			return nil
		}
	}
	place := -1
	for i, o := range n.records {
		if !o.foreign {
			continue
		}
		if o.rec.Digest() == name {
			return nil
		}
		if slot != "" && mesh.SlotOf(o.rec) == slot {
			place = i
			break
		}
	}
	if place < 0 && n.foreignCountLocked() >= maxForeign {
		return wwap.Refuse(wwap.Busy, "the node already schedules the limit of %d records of others; wait until some expire", maxForeign)
	}
	alone := n.cfg.Final && len(n.table.Contacts()) == 0
	fresh := &own{rec: r, foreign: true, done: alone, kept: map[string]time.Time{}, over: map[string]bool{}}
	for _, k := range mesh.KeysOf(r) {
		fresh.keys = append(fresh.keys, newKey(k))
	}
	if place >= 0 {
		for _, k := range n.records[place].keys {
			if !slices.ContainsFunc(fresh.keys, func(x *ownKey) bool { return x.ListKey == k.ListKey }) {
				fresh.keys = append(fresh.keys, newKey(k.ListKey))
			}
		}
		n.records[place] = fresh
	} else {
		n.records = append(n.records, fresh)
	}
	n.changed.Store(true)
	n.newRecordArrived()
	return nil
}

// loadForeign restores previously accepted foreign records from the store on open.
func (n *Node) loadForeign(names []string, now time.Time) {
	if len(names) == 0 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] || n.foreignCountLocked() >= maxForeign {
			continue
		}
		seen[name] = true
		b, ok := n.hold.Get(name)
		if !ok {
			continue
		}
		foreign(n, "foreign/load", "store", b, false, func() { // a record that cannot be read must not end each start
			r, err := foreignRecord(n, "foreign/store", "store", b, "")
			if err != nil || !n.isForeignScheduled(r) || mesh.CheckPeriod(r, now) != nil {
				return
			}
			slot := mesh.SlotOf(r)
			if slot != "" {
				mark := n.hold.MarkOf(slot, now)
				if mark == nil || mark.Contradicted() || mark.Revision > mesh.RevisionOf(r) || !slices.Contains(mark.Names, name) {
					return
				}
			}
			fresh := &own{rec: r, foreign: true, done: n.again, kept: map[string]time.Time{}, over: map[string]bool{}}
			for _, k := range mesh.KeysOf(r) {
				fresh.keys = append(fresh.keys, newKey(k))
			}
			if n.rules.long {
				n.remember(fresh)
			}
			n.records = append(n.records, fresh)
		})
	}
}

// publishKey goes on with one key of an own record, and tells whether the round has ended. One lookup serves both: it
// asks for names only, so an answer shows who has the record and costs little. Who does not return it gets an offer.
// fresh tells that a new node publishes the key, whether it did so before or not.
func (n *Node) publishKey(ctx context.Context, o *own, k *ownKey, fresh bool) (over bool) {
	load, name, hidden := purposeOf(ctx).load, o.rec.Digest(), unlistedNode(o.rec)
	n.mu.Lock()
	if hidden && !n.choosing { // MSH-008: nobody is offered this record
		n.mu.Unlock()
		return true
	}
	now := n.clock.Now()
	if !n.foreignActiveLocked(o, now) {
		k.round = nil
		n.pruneForeignLocked(now)
		n.mu.Unlock()
		return true
	}
	r := k.round
	if r == nil || now.Sub(r.begun) >= roundLife || now.Before(r.begun) {
		r = &round{look: n.lookingFor(mesh.KeyOf(k.Kind, k.Value), []string{o.rec.Type}, mesh.Goal{}, 0), holders: map[string]string{}, other: map[string]mesh.Peer{}}
		k.round = r
		if n.rules.long {
			r.publish, r.contacts = fresh || !k.looked, map[string]bool{}
			for _, c := range n.table.Contacts() {
				r.contacts[c.ID] = true
			}
			if !r.publish && !k.waits.Due(now) {
				k.early = now
			}
		}
	}
	r.begun = now
	n.mu.Unlock()
	if !hidden && !n.offerToMet(ctx, o, k, r) {
		return false
	}
	if !n.look(ctx, r.look, func(p mesh.Peer, a *answer) (best uint64, found int, enough bool) {
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, x := range a.Found.Arr("items") {
			switch listed, _ := x.(obj)["name"].(string); {
			case listed == name:
				found, r.holders[p.ID] = 1, groupOf(a.used, a.reply)
				delete(o.over, p.ID)
				if !o.foreign && p.Region != nil && p.Region.Contains(k.at) {
					n.readBack[p.ID] = n.clock.Now()
				}
			case k.Kind == "id" && !o.foreign && !n.mine[listed] && len(r.other) < otherMost:
				r.other[listed] = p
			}
		}
		return 0, found, false
	}) || !n.meetOthers(ctx, r) {
		return false
	}
	if k.Kind == "id" && k.Value == n.self.ID && n.choose(r.look.l) {
		if next, id := n.nowSays(o, k, r); next != nil {
			defer func() { n.mu.Lock(); id.busy = false; n.mu.Unlock() }()
			o, k = next, id
		}
		n.publishSoon()
	}
	if hidden { // it was looked up only to choose the region
		n.ended(o, k, r)
		return true
	}
	if r.placing == nil && n.enough(o, k, r) {
		return true
	}
	for ctx.Err() == nil {
		p := r.nextOffer()
		if p == nil {
			n.ended(o, k, r)
			return true
		}
		n.mu.Lock()
		now = n.clock.Now()
		if !n.foreignActiveLocked(o, now) {
			k.round = nil
			n.pruneForeignLocked(now)
			n.mu.Unlock()
			return true
		}
		over := o.over[p.ID]
		rest := over && !mesh.GetsAgain(o.kept[p.ID], now, r.returned)
		n.mu.Unlock()
		if rest {
			continue
		}
		offer := n.offerFor(o, *p, load)
		if len(offer.records) == 0 {
			continue
		}
		offer.key = k
		if !load.whole(offer.size) {
			r.next = p
			return false
		}
		r.offers++
		if g, ok := n.put(ctx, *p, offer); ok && !over {
			r.placing.Kept(g)
			r.holders[p.ID] = g
			n.mu.Lock()
			k.known[p.ID] = true
			n.mu.Unlock()
		}
	}
	return false
}

// choose gives a new node its region after the first lookup of its own id key that brought an answer (MSH-038), and tells
// whether it did. Until then its node record states none, so the record has a new revision then.
func (n *Node) choose(l *mesh.Lookup) bool {
	n.mu.Lock()
	if !n.choosing || n.leaving.Load() { // leave holds the signing until its end, and withdraws the record anyway
		n.mu.Unlock()
		return false
	}
	r, ok := n.table.ChooseRegion(l)
	n.choosing = !ok
	n.changed.Store(true) // stored soon, so that a node that is killed now does not choose again
	n.mu.Unlock()
	if !ok {
		return false
	}
	n.takeRegion(r, "chosen")
	return n.signRecords() == nil
}

// nowSays gives the new revision of the own node record and its id key, when o is that record. The lookup goes on for it,
// and nobody holds it yet: who took the first revision before the lookup gets the new one too.
func (n *Node) nowSays(o *own, k *ownKey, r *round) (*own, *ownKey) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, next := range n.records {
		if next == o || mesh.SlotOf(next.rec) != mesh.SlotOf(o.rec) {
			continue
		}
		for _, id := range next.keys {
			if id.ListKey == k.ListKey {
				next.done, id.busy, id.round, r.holders = true, true, r, map[string]string{}
				n.slotUsed(next, n.slotNow())
				return next, id
			}
		}
	}
	return nil, nil
}

// nextOffer resumes an interrupted offer or asks the placement for
// another peer. A copy kept before the lookup already counts (MSH-036).
func (r *round) nextOffer() *mesh.Peer {
	p := r.next
	r.next = nil
	for {
		if p == nil {
			next, ok := r.placing.Next()
			if !ok {
				return nil
			}
			p = &next
		}
		group, kept := r.holders[p.ID]
		if !kept {
			return p
		}
		r.placing.Kept(group)
		p = nil
	}
}

// offerToMet offers a record to the live contacts that cover its key, or whose region is not known, before the lookup of
// the first publish after a start (MSH-036). The others would only fill their stores with it. That lookup can
// use up what the action may move, because each node without a known pin signs its answer, and the offers would wait for
// the next turn. The nodes that ask such a contact now find the newcomer at once. Who takes the record here gets no
// second offer after the lookup. It returns false if these offers need another turn.
func (n *Node) offerToMet(ctx context.Context, o *own, k *ownKey, r *round) bool {
	load := purposeOf(ctx).load
	if len(r.first) == 0 && (load == nil || !load.meet) {
		return true
	}
	// Recheck liveness and coverage when the next turn resumes the round.
	n.mu.Lock()
	met := n.metLocked(k)
	n.mu.Unlock()
	if load != nil && load.meet {
		load.meet = false
		if r.first == nil {
			r.first = make(map[string]bool, len(met))
			for _, p := range met {
				r.first[p.ID] = true
			}
		}
	}
	for _, p := range met {
		if !r.first[p.ID] {
			continue
		}
		if ctx.Err() != nil {
			return false
		}
		offer := n.offerFor(o, p, load)
		if len(offer.records) > 0 && !load.whole(offer.size) {
			return false
		}
		delete(r.first, p.ID)
		if len(offer.records) == 0 {
			continue
		}
		offer.key = k
		r.offers++
		if g, ok := n.put(ctx, p, offer); ok {
			n.mu.Lock()
			r.holders[p.ID], k.known[p.ID] = g, true
			n.mu.Unlock()
		}
	}
	r.first = nil
	return true
}

// metLocked gives the live contacts that get the first offer for a key. The caller holds mu.
func (n *Node) metLocked(k *ownKey) (met []mesh.Peer) {
	for _, c := range n.table.Live(n.clock.Now()) {
		if p := c.Peer(); p.Region == nil || p.Region.Contains(k.at) {
			met = append(met, p)
		}
	}
	return met
}

// enough looks at the end of the lookup how many copies there are, and tells whether that is all. With -offer few it
// is, when 8 nodes or as many as this node has contacts returned the record, whoever they are.
func (n *Node) enough(o *own, k *ownKey, r *round) bool {
	n.mu.Lock()
	before, copies, need := k.looked, len(r.holders), min(8, len(n.table.Contacts()))
	k.looked, k.known = true, map[string]bool{}
	for id := range r.holders {
		k.known[id] = true
	}
	if n.rules.long {
		k.refused, k.then, r.returned = map[string]bool{}, r.contacts, copies
		for _, id := range r.look.l.Answerers() {
			_, had := o.kept[id]
			if _, has := r.holders[id]; had && !has {
				o.over[id] = true
			}
		}
	}
	n.mu.Unlock()
	if before {
		n.log("read_back", obj{"type": o.rec.Type, "key": k.Kind, "copies": copies})
	}
	if !n.rules.place && copies >= need && need > 0 {
		n.ended(o, k, r)
		return true
	}
	r.placing = r.look.l.Placing()
	return false
}

func (n *Node) ended(o *own, k *ownKey, r *round) {
	n.mu.Lock()
	if k.round == r {
		k.round = nil
		if now := n.clock.Now(); n.rules.long && r.publish {
			k.waits.Published(now)
		} else if n.rules.long {
			k.waits.Read(r.returned, now)
		}
	}
	copies := len(k.known)
	n.mu.Unlock()
	if r.offers > 0 || copies == 0 {
		n.log("published", obj{"type": o.rec.Type, "key": k.Kind, "copies": copies})
	}
}

// meetOthers fetches the records under the own name that this node does not know, each once. An earlier revision says
// nothing, but a newer one means that somebody else uses the key (MSH-064). The store checks the signature, and watch
// tells the operator.
func (n *Node) meetOthers(ctx context.Context, r *round) (over bool) {
	for name, p := range r.other {
		if ctx.Err() != nil || !purposeOf(ctx).load.fits(copyReserve) {
			return false
		}
		n.fetch(ctx, p, name)
		n.mu.Lock()
		n.mine[name] = true
		n.mu.Unlock()
		delete(r.other, name)
	}
	return true
}

// publish offers one key of an own record until the round has ended, without the limit of one action, and gives the
// number of nodes that have it. A node that leaves does this (MSH-053).
func (n *Node) publish(ctx context.Context, o *own, k *ownKey) (copies int) {
	n.publishKey(ctx, o, k, true)
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(k.known)
}

// evidenceFor gives what others need to check the signatures of a record. For an own record that includes the earlier
// working keys, because a record can be older than the present one.
func (n *Node) evidenceFor(r *wwap.Record) obj {
	return n.signerEvidence(cmp.Or(r.Str("issuer"), r.Str("identity"), wwap.SignerOf(r)))
}

func (n *Node) signerEvidence(signer string) obj {
	if signer != "" {
		var ev obj
		if !foreign(n, "evidence/store", "store", nil, true, func() { ev = n.hold.EvidenceFor(signer) }) && ev != nil {
			return ev
		}
	}
	return n.self.EvidenceSnapshot()
}

// ---- offers ----

// offer is the body of one put.
type offer struct {
	size     int64 // of the question and the answer
	one      int   // the largest record with its evidence
	records  []*own
	evidence obj     // the same evidence that was counted against the action
	key      *ownKey // the key of the lookup, for the first record
}

// offerFor puts one record into an offer. With -offer place,pack the other own records go with it, as far as the
// node may list them and does not have them yet, and as far as MSH-021 and the limit of the action allow.
func (n *Node) offerFor(o *own, p mesh.Peer, load *load) *offer {
	if unlistedNode(o.rec) { // MSH-008: the record is not offered
		return &offer{}
	}
	ev := n.evidenceFor(o.rec)
	evidence, first := sizeOf(ev), sizeOf(o.rec.Obj)
	f, records := &offer{records: []*own{o}, evidence: ev, one: evidence + first, size: int64(evidence + first + 100 + resultSize)}, first
	// A listing handed to the operator and the publisher's own records
	// have different signers. Count the extra evidence once, and send it
	// only if at least one of the publisher's records also fits (MSH-035).
	packed, extra := ev, 0
	if n.rules.pack && o.foreign {
		ownEv := n.signerEvidence(n.self.ID)
		packed = joinedEvidence(ev, ownEv)
		extra = sizeOf(packed) - evidence
		evidence = sizeOf(ownEv)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock.Now()
	if mesh.RefusalWait(o.notWanted[p.ID], now) {
		return &offer{}
	}
	if !n.rules.pack {
		return f
	}
	for _, x := range n.records {
		if x.rec == o.rec || x.foreign || unlistedNode(x.rec) || !x.lacks(p) || mesh.RefusalWait(x.notWanted[p.ID], now) {
			continue
		}
		more := sizeOf(x.rec.Obj)
		cost := int64(more + resultSize + extra)
		if len(f.records) == wwap.MaxPutObjects || records+more > wwap.MaxPutBytes || f.size+cost > min(load.left(), wwap.MaxMessageBytes) {
			continue
		}
		f.records, f.size, records = append(f.records, x), f.size+cost, records+more
		f.evidence, extra = packed, 0
		f.one = max(f.one, evidence+more)
	}
	return f
}

// unlistedNode is a node record that must not be put to others (MSH-008).
func unlistedNode(r *wwap.Record) bool {
	return r != nil && r.Type == "wwap.node" && r.Obj["listed"] == false
}

// lacks tells whether a node covers a key of the record and is no known copy there. One that is passed over gets the
// record only in its turn.
func (o *own) lacks(p mesh.Peer) bool {
	return p.Region != nil && !o.over[p.ID] && slices.ContainsFunc(o.keys, func(k *ownKey) bool { return p.Region.Contains(k.at) && !k.known[p.ID] })
}

// put sends one offer to one node, and tells whether it has the first record now.
func (n *Node) put(ctx context.Context, p mesh.Peer, f *offer) (group string, kept bool) {
	if len(f.records) == 0 || n.waits(p.ID) {
		return "", false
	}
	n.count.Puts.Add(1)
	put, list := mesh.Put{Evidence: f.evidence}, make([]any, 0, len(f.records))
	if put.Evidence == nil {
		put.Evidence = n.evidenceFor(f.records[0].rec)
	}
	for _, o := range f.records {
		put.Records, list = append(put.Records, o.rec.Obj), append(list, o.rec.Obj)
	}
	purposeOf(ctx).load.one(f.one)
	n.waitForNames(ctx, p.At)
	for _, a := range p.At {
		free := false
		if n.table.Now {
			n.mu.Lock()
			if c := n.table.Get(p.ID); c != nil && c.Used == a {
				free = true
			}
			n.mu.Unlock()
		}
		ctx, att, ok := n.mayTry(ctx, a, p.ID, free)
		if !ok {
			continue
		}
		said := purposeOf(ctx)
		said.room = askSize
		n.noteFirst("first_offer") // the offer goes out with this call, before the answer comes back
		pins := n.pinsOf(p.ID, a.Address)
		got, r, err := n.client.call(withPurpose(ctx, said), a.Address, "/wwap/v1/mesh/put", pins,
			obj{"evidence": put.Evidence, "records": list, "objects": []any{}, "receipt": false}, 0)
		if isRefusal(err) {
			if n.table.Now {
				if busy, ok := isBusy(err); ok {
					n.busyAttempt(att, retrySeconds(busy))
				} else {
					n.tried(att)
				}
			} else {
				n.tried(att)
			}
			if wwap.CodeOf(err) == wwap.NotWanted {
				for i := range f.records {
					n.refusedBy(f, i, p, wwap.NotWanted)
				}
			}
			n.busyFor(p.ID, err)
			return "", false
		}
		if err != nil {
			n.tried(att)
			continue
		}
		if foreign(n, "put/answer", groupOf(a, r), r.body, false, func() { err = mesh.CheckResults(put, got) }) || err != nil {
			n.tried(att)
			return "", false
		}
		if n.table.Now {
			n.replied(att, p.ID, pins, nil)
		} else {
			n.tried(att)
		}
		for i, x := range got["results"].([]any) {
			one := x.(obj)
			status, _ := one["status"].(string)
			n.noteHolder(status)
			if status != "refused" {
				n.hasCopy(f.records[i], p)
				continue
			}
			code, _ := one["code"].(string)
			n.refusedBy(f, i, p, code)
			n.log("put_refused", obj{"peer": n.nameLocked(p.ID), "code": code, "type": f.records[i].rec.Type})
		}
		return groupOf(a, r), got["results"].([]any)[0].(obj)["status"] != "refused"
	}
	return "", false
}

// hasCopy counts a node that kept or knew a record as a copy at each key of the record that it covers. Without
// ,pack only the key counts whose turn it is.
func (n *Node) hasCopy(o *own, p mesh.Peer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.rules.long && o.kept != nil {
		o.kept[p.ID] = n.clock.Now()
	}
	if !n.rules.pack || p.Region == nil || o.over[p.ID] {
		return
	}
	for _, k := range o.keys {
		if p.Region.Contains(k.at) {
			k.known[p.ID] = true
		}
	}
}

// refusedBy counts a node that refused record i of an offer at the key of the lookup, and at each other key that it covers.
func (n *Node) refusedBy(f *offer, i int, p mesh.Peer, code string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	o := f.records[i]
	if n.cfg.Final && code == wwap.NotWanted {
		if o.notWanted == nil {
			o.notWanted = map[string]time.Time{}
		}
		o.notWanted[p.ID] = n.clock.Now()
		n.changed.Store(true)
	}
	for _, k := range o.keys {
		if i == 0 && k == f.key || p.Region != nil && p.Region.Contains(k.at) {
			k.refused[p.ID] = true
		}
	}
}

func groupOf(a mesh.Address, r *reply) string { return group(a, r.ip) }

// meetOwn is MSH-064: a record of this node that is newer than it remembers.
func (n *Node) meetOwn(r *wwap.Record) {
	if int64(revisionOf(r)) <= n.self.revisionNow() {
		return
	}
	n.mu.Lock()
	n.second.Seen(revisionOf(r), uint64(n.self.revisionNow()), n.covers, n.clock.Now())
	n.mu.Unlock()
	n.changed.Store(true)
	n.tell(ownNewer)
}

// ---- turns ----

// publishSoon publishes at once what has never been offered to anybody. Each key is one action with a limit of its
// own, and what does not fit goes on at the turns of the timer (MSH-036). With -final one new, changed or withdrawn
// record starts one action, and that action offers one key. The other keys wait for the timer. One slot does this at
// most once in 600 seconds, except for a withdrawal. A record that publishSoon sees while the node has no contact
// waits for the timer and does not use that action.
func (n *Node) publishSoon() {
	var due []*own
	// What was collected before a panic is complete and is published.
	foreign(n, "publish/soon", "store", nil, true, func() {
		if len(n.table.Contacts()) > 0 {
			now := n.slotNow()
			for _, o := range n.records {
				if o.done {
					continue
				}
				o.done = true
				if n.cfg.Final && !n.slotReady(o, now) {
					continue
				}
				if n.cfg.Final {
					n.slotUsed(o, now)
				}
				due = append(due, o)
			}
		} else if n.cfg.Final {
			for _, o := range n.records {
				o.done = true
			}
		}
	})
	if len(due) == 0 {
		return
	}
	n.startTask(func() {
		for _, o := range due {
			keys := o.keys
			if n.cfg.Final {
				keys = keys[:min(1, len(keys))]
			}
			for _, k := range keys {
				n.mu.Lock()
				free, limit := !k.busy, mesh.ActionLimit(len(n.table.Live(n.clock.Now())))
				if free {
					k.busy, k.last = true, n.clock.Now()
				}
				n.mu.Unlock()
				if free {
					n.turnOf(withPurpose(n.working, purpose{load: newLoad(limit)}), o, k, true)
				}
			}
		}
	})
}

// Use elapsed time for a running wait. Only the times written to disk
// are on the wall clock, so a process restart counts the time away.
func (n *Node) slotNow() time.Time {
	return n.clock.start.Add(n.clock.Forward())
}

// slotTimes transfers only the active slot waits between the two clocks.
// A past event ahead of the new reading starts with age zero (MSH-031).
func slotTimes(slots map[string]time.Time, from, to time.Time) map[string]time.Time {
	active := make(map[string]time.Time)
	for slot, at := range slots {
		if mesh.SlotWait(false, at, from) == 0 {
			delete(slots, slot)
			continue
		}
		active[slot] = to.Add(min(0, at.Sub(from)))
	}
	return active
}

// slotReady tells whether this record may start an action at once. A withdrawal always may. Another change of a slot
// may, when that slot has not started one in the last 600 seconds.
func (n *Node) slotReady(o *own, now time.Time) bool {
	if o.rec.Obj["withdrawn"] == true {
		return true
	}
	slot := mesh.SlotOf(o.rec)
	return slot == "" || mesh.SlotWait(false, n.slotAt[slot], now) == 0
}

// slotUsed records that the slot started its one action. The caller holds mu.
func (n *Node) slotUsed(o *own, now time.Time) {
	if slot := mesh.SlotOf(o.rec); slot != "" {
		if n.slotAt == nil {
			n.slotAt = map[string]time.Time{}
		}
		n.slotAt[slot] = now
		n.changed.Store(true)
	}
}

// turnOf is one action for a key that nextKey, or publishSoon, has marked as busy.
func (n *Node) turnOf(ctx context.Context, o *own, k *ownKey, fresh bool) (over bool) {
	over = n.publishKey(as(ctx, "publish", "timer"), o, k, fresh)
	n.mu.Lock()
	k.busy = false
	n.mu.Unlock()
	return over
}

// actPublish publishes or reads back one key of an own record.
func (n *Node) actPublish(ctx context.Context, fresh bool) {
	n.mu.Lock()
	o, k := n.nextKey(fresh)
	if k != nil {
		k.busy, k.last, o.done = true, n.clock.Now(), true
	}
	n.mu.Unlock()
	for k != nil && n.turnOf(ctx, o, k, fresh) && n.rules.long && !fresh && ctx.Err() == nil {
		if load := purposeOf(ctx).load; !load.fits(nearlyReserve) {
			return
		}
		n.mu.Lock()
		if o, k = n.nearlyDue(n.clock.Now()); k != nil {
			k.busy, k.last = true, n.clock.Now()
		}
		n.mu.Unlock()
	}
}

// nearlyReserve is what an action must have left to begin with one more key.
const nearlyReserve = 96 * 1024

// nearlyDue gives another key of which three quarters of the wait have passed. A node MAY read it back in the same
// action, over the connections that are open (MSH-035).
func (n *Node) nearlyDue(now time.Time) (o *own, best *ownKey) {
	for _, x := range n.records {
		for _, k := range x.keys {
			if !k.busy && k.looked && k.round == nil && !unlistedNode(x.rec) && k.waits.Nearly(now) && (best == nil || k.waits.Next.Before(best.waits.Next)) {
				o, best = x, k
			}
		}
	}
	return o, best
}

// keyDue tells whether task 1 has work with a key (MSH-035).
func (n *Node) keyDue(k *ownKey, contacts []string, now time.Time) bool {
	return k.round != nil || !k.looked || k.waits.Due(now) || mesh.LooksAgain(len(k.known), k.then, contacts, k.early, now)
}

// keysDue tells whether task 1 has work.
func (n *Node) keysDue(now time.Time) bool {
	contacts := n.contactIDs()
	return len(contacts) > 0 && slices.ContainsFunc(n.records, func(o *own) bool {
		return !n.hidden(o) && slices.ContainsFunc(o.keys, func(k *ownKey) bool { return !k.busy && n.keyDue(k, contacts, now) })
	})
}

// hidden tells whether this record needs no turn: the node is unlisted, so nobody is offered it (MSH-008). Its own id key
// is looked up all the same until the node has chosen its region (MSH-038).
func (n *Node) hidden(o *own) bool { return unlistedNode(o.rec) && !n.choosing }

func (n *Node) contactIDs() (ids []string) {
	for _, c := range n.table.Contacts() {
		ids = append(ids, c.ID)
	}
	return ids
}

// nextKey chooses the key for a publishing turn. A new node takes the one with the fewest known copies (MSH-036).
// Otherwise what was not finished goes on, then comes what was never looked at, then what waits longest.
//
// The text leaves the order of the last ones open. Every second turn takes the key with the fewest copies, because a
// newcomer first publishes everything at its only contact, and what nobody else holds is lost with that node.
func (n *Node) nextKey(fresh bool) (o *own, best *ownKey) {
	n.turns++
	enough, second := min(8, len(n.table.Contacts())), n.turns%2 == 1
	least := func(k *ownKey) int {
		if second && k.looked {
			return min(len(k.known), enough)
		}
		return enough
	}
	first := func(a, b bool) int { return map[bool]int{true: 1}[b] - map[bool]int{true: 1}[a] }
	now, contacts := n.clock.Now(), n.contactIDs()
	n.pruneForeignLocked(now)
	order := func(x *own, a *ownKey, y *own, b *ownKey) int {
		if fresh && n.rules.long {
			return cmp.Or(len(a.known)+len(a.refused)-len(b.known)-len(b.refused), first(a.round != nil, b.round != nil), a.last.Compare(b.last))
		}
		if n.rules.long {
			// Finish a round before starting another (MSH-036). Among
			// equally urgent keys, give the node's own records priority.
			return cmp.Or(first(a.round != nil, b.round != nil), first(!x.foreign, !y.foreign),
				first(!a.looked, !b.looked), a.waits.Next.Compare(b.waits.Next))
		}
		if fresh {
			return cmp.Or(len(a.known)-len(b.known), first(a.round != nil, b.round != nil), a.last.Compare(b.last))
		}
		return cmp.Or(first(a.round != nil, b.round != nil), first(!a.looked, !b.looked), least(a)-least(b), a.last.Compare(b.last))
	}
	for _, x := range n.records {
		if n.hidden(x) { // it is not published, so it must not take every turn (MSH-008)
			continue
		}
		for _, k := range x.keys {
			if n.rules.long && !fresh && !n.keyDue(k, contacts, now) {
				continue
			}
			if !k.busy && (best == nil || order(x, k, o, best) < 0) {
				o, best = x, k
			}
		}
	}
	return o, best
}

// poor tells whether a key of the own records has fewer than 4 known copies (MSH-036).
func (n *Node) poor() bool {
	return slices.ContainsFunc(n.records, func(o *own) bool {
		if unlistedNode(o.rec) {
			return false
		}
		return slices.ContainsFunc(o.keys, func(k *ownKey) bool { return len(k.known) < 4 })
	})
}
