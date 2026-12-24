package node

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// own is one record of this node that has to be findable.
type own struct {
	rec  *wwap.Record
	keys []*ownKey
	done bool // its publishing has begun, so it is no new record any more

	kept     map[string]time.Time // who answered `kept` or `known` for this revision: the last offer to it (MSH-035)
	over     map[string]bool      // of these, who answered a later lookup without the record. It is passed over until it returns it
	declined map[string]bool      // who refused this revision at any of its keys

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

	again time.Time // nobody but busy nodes was there: no publishing before this instant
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
	placing *mesh.Placing // nil until the lookup has ended
	next    *mesh.Peer    // the node whose offer did not fit any more
	offers  int

	first     *firstOfferState // offers before the lookup, and their two barriers
	offered   map[string]bool  // contacts that already got a first offer of this revision
	continued bool             // its one continuation before all other tasks was used

	publish  bool            // it publishes the key, and does not only read it back
	contacts map[string]bool // those of the node when the lookup began
	returned int             // how many nodes returned the record
}

const (
	firstOffers = 8 // so many take a new revision before its lookup
)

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
	r, newRound := k.round, false
	if r == nil || now.Sub(r.begun) >= roundLife || now.Before(r.begun) {
		newRound = true
		if !now.Before(k.again) {
			k.again = time.Time{}
		}
		r = &round{look: n.lookingFor(mesh.KeyOf(k.Kind, k.Value), []string{o.rec.Type}, mesh.Goal{}, 0), holders: map[string]string{}, other: map[string]mesh.Peer{}, offered: map[string]bool{}}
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
	meet := load != nil && load.meet
	if meet {
		load.meet = false
	}
	first := r.first == nil && !o.foreign && !hidden && (newRound && !k.looked || meet)
	n.mu.Unlock()
	if first {
		r.first = n.offerFirst(ctx, o, k, r)
	}
	if r.first != nil && !waitFirst(ctx, r.first.ready) {
		return false
	}
	if first && n.replaced(o) { // while they were open, a newer revision or a withdrawal took its place
		n.mu.Lock()
		k.round = nil
		n.mu.Unlock()
		return true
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
	if r.first != nil && !waitFirst(ctx, r.first.done) {
		return false
	}
	if n.onlyBusy(k, r) {
		return true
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
		p := r.next
		if r.next = nil; p == nil {
			q, ok := r.placing.Next()
			if !ok {
				n.ended(o, k, r)
				return true
			}
			p = &q
		}
		if g, ok := r.holders[p.ID]; ok {
			r.placing.Kept(g)
			continue
		}
		if r.offered[p.ID] { // a first offer, including a refusal, is not repeated after the lookup
			continue
		}
		n.mu.Lock()
		now = n.clock.Now()
		if n.replacedLocked(o) {
			k.round = nil
			n.mu.Unlock()
			return true
		}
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
		offer.key = k
		if !load.whole(offer.size) {
			r.next = p
			return false
		}
		r.offers++
		if g, ok := n.put(ctx, *p, offer); ok && !over {
			r.placing.Kept(g)
			n.mu.Lock()
			r.holders[p.ID], k.known[p.ID] = g, true // the first offers of another key read both
			n.mu.Unlock()
		}
	}
	return false
}

// onlyBusy tells whether a contact answered BUSY to its first offer and the lookup had no answer at all. Without the
// offer the lookup would have asked that contact first. So the key does not count as published: it stays due, and its
// turn comes again when that contact may be asked again (MSH-028).
func (n *Node) onlyBusy(k *ownKey, r *round) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if k.looked || k.again.IsZero() || len(r.holders) > 0 || len(r.look.l.Answerers()) > 0 {
		return false
	}
	k.round = nil
	return true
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
				next.done, id.busy, id.round, r.holders, r.offered = true, true, r, map[string]string{}, map[string]bool{}
				k.round = nil
				n.slotUsed(next, n.clock.Now())
				return next, id
			}
		}
	}
	return nil, nil
}

// firstOfferState tells when the lookup may begin, and when all first offers have ended, so that the others can get
// theirs.
type firstOfferState struct {
	ready, done chan struct{}
}

func waitFirst(ctx context.Context, ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return false
	}
}

// offerFirst offers a new revision to the contacts that answered within the last 24 hours, before its lookup (MSH-036).
// Those who ask such a contact find it at once, also when many nodes have just vanished. The offers end with the action
// and with the node.
func (n *Node) offerFirst(ctx context.Context, o *own, k *ownKey, r *round) *firstOfferState {
	state := &firstOfferState{ready: make(chan struct{}), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(n.ctx, cancel)
	n.mu.Lock()
	met, had := n.metLocked(k), 0
	for _, p := range met {
		if n.hasLocked(o, r, p.ID) {
			had++
		}
	}
	n.mu.Unlock()
	if !n.startTask(func() {
		defer stop()
		defer cancel()
		n.runFirstOffers(ctx, o, k, r, met, had, state)
	}) {
		stop()
		cancel()
		close(state.ready)
		close(state.done)
	}
	return state
}

// firstOffer is one that is open.
type firstOffer struct {
	at   time.Time
	slow bool // it counts no more among the 8
	room *reserve
}

type firstOfferEnd struct {
	id   string
	kept bool
}

// runFirstOffers goes through the contacts in met until 8 of them have the revision. had is how many have it already.
func (n *Node) runFirstOffers(ctx context.Context, o *own, k *ownKey, r *round, met []mesh.Peer, had int, state *firstOfferState) {
	defer close(state.done)
	begin := sync.OnceFunc(func() { close(state.ready) }) // the lookup waits no longer than one slow answer
	defer begin()
	ends := make(chan firstOfferEnd, len(met))
	open, active, kept, patience := map[string]*firstOffer{}, 0, had, n.firstWait
	quiet := func(f *firstOffer) {
		if !f.slow {
			f.slow, active = true, active-1
		}
	}
	started := time.Now()
	for {
		for active+kept < firstOffers && len(met) > 0 && ctx.Err() == nil {
			share := int64(min(firstOffers-active-kept, len(met))) // so that one offer with many records leaves room for the others
			p := met[0]
			room, full := n.startFirstOffer(ctx, o, k, r, p, share, ends)
			if full && len(open) > 0 {
				break // an open one can still give its room back, when nobody is there
			}
			if met = met[1:]; room != nil {
				open[p.ID], active = &firstOffer{at: time.Now(), room: room}, active+1
			}
		}
		now := time.Now()
		if active == 0 || now.Sub(started) >= patience {
			begin()
		}
		if len(open) == 0 {
			return
		}
		var late <-chan time.Time
		if active > 0 {
			next := now.Add(patience)
			for _, f := range open {
				if at := f.at.Add(patience); !f.slow && at.Before(next) {
					next = at
				}
			}
			if at := started.Add(patience); at.After(now) && at.Before(next) {
				next = at
			}
			late = time.After(time.Until(next))
		}
		select {
		case e := <-ends:
			quiet(open[e.id])
			delete(open, e.id)
			if e.kept {
				kept++
			}
		case <-late:
			for _, f := range open {
				if time.Since(f.at) >= patience {
					quiet(f)
					f.room.free()
				}
			}
		}
	}
}

// startFirstOffer sends one first offer and gives its room, or nil when the node gets none: it has the revision or
// refused it, or the offer does not fit into the action now. The last one is full.
func (n *Node) startFirstOffer(ctx context.Context, o *own, k *ownKey, r *round, p mesh.Peer, share int64, ends chan<- firstOfferEnd) (room *reserve, full bool) {
	n.mu.Lock()
	out := n.firstOfferExcludedLocked(o, r, p.ID)
	n.mu.Unlock()
	if out {
		return nil, false
	}
	purpose := purposeOf(ctx)
	f := n.offerWithin(o, p, (purpose.load.left()-askSize)/share)
	f.key = k
	if purpose.kept = purpose.load.keep(f.size); purpose.kept == nil {
		return nil, true
	}
	purpose.kept.answer = int64(len(f.records)) * resultSize
	n.mu.Lock()
	r.offered[p.ID], r.offers = true, r.offers+1
	n.mu.Unlock()
	if !n.startTask(func() {
		group, kept := n.put(withPurpose(ctx, purpose), p, f)
		purpose.kept.end()
		n.mu.Lock()
		if kept {
			r.holders[p.ID], k.known[p.ID] = group, true
		} else if !o.declined[p.ID] { // it did not answer the offer, so it may get one after the lookup
			delete(r.offered, p.ID)
			if again := n.busyUntil(p.ID); f.busy && (k.again.IsZero() || again.Before(k.again)) {
				k.again = again
			}
		}
		n.mu.Unlock()
		ends <- firstOfferEnd{p.ID, kept}
	}) {
		purpose.kept.end()
		return nil, false
	}
	return purpose.kept, false
}

// busyUntil gives the time from which a node that answered BUSY may be asked again. It is now, never zero, when that
// node has asked this one since. The caller holds mu.
func (n *Node) busyUntil(id string) time.Time {
	now := n.clock.Now()
	if s := n.silent[id]; s != nil && s.next.After(now) {
		return s.next
	}
	return now
}

// firstOfferExcludedLocked tells whether a contact may not get this revision early. The caller holds mu.
func (n *Node) firstOfferExcludedLocked(o *own, r *round, id string) bool {
	now := n.clock.Now()
	if c := n.table.Get(id); c == nil || !c.Recent(now) || !c.Due(now) {
		return true
	}
	if n.replacedLocked(o) {
		return true
	}
	if _, kept := o.kept[id]; kept || o.declined[id] {
		return true
	}
	return n.hasLocked(o, r, id) || slices.ContainsFunc(o.keys, func(k *ownKey) bool { return k.refused[id] })
}

func (n *Node) replaced(o *own) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.replacedLocked(o)
}

// replacedLocked tells whether a newer revision or a withdrawal has taken the place of this one. The caller holds mu.
func (n *Node) replacedLocked(o *own) bool {
	return !slices.ContainsFunc(n.records, func(x *own) bool { return x.rec == o.rec })
}

// hasLocked tells whether a contact has this revision, as far as this node knows. The caller holds mu.
func (n *Node) hasLocked(o *own, r *round, id string) bool {
	if _, kept := o.kept[id]; kept && !o.over[id] {
		return true
	}
	if _, had := r.holders[id]; had {
		return true
	}
	return slices.ContainsFunc(o.keys, func(k *ownKey) bool {
		had := false
		if k.round != nil {
			_, had = k.round.holders[id]
		}
		return had || k.known[id]
	})
}

// metLocked gives the eligible contacts in the order in which they were heard from, last first. The caller holds mu.
func (n *Node) metLocked(k *ownKey) (met []mesh.Peer) {
	now := n.clock.Now()
	contacts := n.table.Contacts()
	slices.SortStableFunc(contacts, func(a, b *mesh.Contact) int { return b.Answered.Compare(a.Answered) })
	for _, c := range contacts {
		if p := c.Peer(); c.Recent(now) && c.Due(now) && (p.Region == nil || p.Region.Contains(k.at)) {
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
	k.looked, k.known, k.again = true, map[string]bool{}, time.Time{}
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
	if signer := cmp.Or(r.Str("issuer"), r.Str("identity"), wwap.SignerOf(r)); signer != "" {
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
	size    int64 // of the question and the answer
	one     int   // the largest record with its evidence
	records []*own
	key     *ownKey // the key of the lookup, for the first record
	busy    bool    // the answer was BUSY
}

// offerFor puts one own record into an offer. With -offer place,pack the other own records go with it, as far as the
// node may list them and does not have them yet, and as far as MSH-021 and the limit of the action allow.
func (n *Node) offerFor(o *own, p mesh.Peer, load *load) *offer {
	return n.offerWithin(o, p, load.left())
}

// offerWithin is offerFor with so much room for the other own records.
func (n *Node) offerWithin(o *own, p mesh.Peer, room int64) *offer {
	if unlistedNode(o.rec) { // MSH-008: the record is not offered
		return &offer{}
	}
	evidence, first := sizeOf(n.evidenceFor(o.rec)), sizeOf(o.rec.Obj)
	f, records := &offer{records: []*own{o}, one: evidence + first, size: int64(evidence + first + 100 + resultSize)}, first
	if !n.rules.pack || o.foreign {
		return f
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, x := range n.records {
		if x.rec == o.rec || x.foreign || unlistedNode(x.rec) || !x.lacks(p) {
			continue
		}
		more := sizeOf(x.rec.Obj)
		if len(f.records) == wwap.MaxPutObjects || records+more > wwap.MaxPutBytes || f.size+int64(more+resultSize) > min(room, wwap.MaxMessageBytes) {
			continue
		}
		f.records, f.size, records = append(f.records, x), f.size+int64(more+resultSize), records+more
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
	put, list := mesh.Put{Evidence: n.evidenceFor(f.records[0].rec)}, make([]any, 0, len(f.records))
	for _, o := range f.records {
		put.Records, list = append(put.Records, o.rec.Obj), append(list, o.rec.Obj)
	}
	purposeOf(ctx).load.one(f.one)
	n.waitForNames(ctx, p.At)
	for i, a := range p.At {
		free := false
		n.mu.Lock()
		if c := n.table.Get(p.ID); n.table.Now && c != nil && c.Used == a {
			free = true
		}
		old := i > 0 && purposeOf(ctx).kept != nil && n.replacedLocked(f.records[0])
		n.mu.Unlock()
		if old { // a first offer, and the first address took its time
			return "", false
		}
		ctx, att, ok := n.mayTry(ctx, a, p.ID, free)
		if !ok {
			continue
		}
		said := purposeOf(ctx)
		said.room = askSize
		if said.kept != nil {
			said.room = max(said.kept.answer, 1) // a longer answer ends at the limit
		}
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
			_, f.busy = isBusy(err)
			n.busyFor(p.ID, err)
			return "", false
		}
		if err != nil {
			n.tried(att)
			if errors.Is(err, errLimit) { // no room for this offer any more, whatever the address
				return "", false
			}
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
			n.refusedBy(f, i, p)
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
	if o.kept != nil {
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
func (n *Node) refusedBy(f *offer, i int, p mesh.Peer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	o := f.records[i]
	if o.declined == nil {
		o.declined = map[string]bool{}
	}
	o.declined[p.ID] = true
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
			now := n.clock.Now()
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
	}
}

// turnOf is one action for a key that nextKey, or publishSoon, has marked as busy. Its first offers end with it. When it
// is full before the lookup of a new revision has ended, the next action goes on with this key, once in each round.
func (n *Node) turnOf(ctx context.Context, o *own, k *ownKey, fresh bool) (over bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	over = n.publishKey(as(ctx, "publish", "timer"), o, k, fresh)
	n.mu.Lock()
	k.busy = false
	if r := k.round; !over && ctx.Err() == nil && r != nil && r.first != nil && !k.looked && !r.continued && n.continueKey == nil {
		r.continued, n.continueKey = true, k
	}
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
	if n.keyWaits(k, now) {
		return false
	}
	return k.round != nil || !k.looked || k.waits.Due(now) || mesh.LooksAgain(len(k.known), k.then, contacts, k.early, now)
}

// keyWaits tells whether a key waits for a contact that answered BUSY to its first offer (onlyBusy). It waits no longer
// when that contact has asked this node, or when another one may be asked. The caller holds mu.
func (n *Node) keyWaits(k *ownKey, now time.Time) bool {
	return !k.looked && now.Before(k.again) && !slices.ContainsFunc(n.table.Contacts(), func(c *mesh.Contact) bool {
		s := n.silent[c.ID]
		return c.Due(now) && (s == nil || !now.Before(s.next))
	})
}

// goesOn tells whether the next action goes on with an interrupted key. The caller holds mu.
func (n *Node) goesOn() bool {
	k := n.continueKey
	if k != nil && (k.busy || !slices.ContainsFunc(n.records, func(o *own) bool { return slices.Contains(o.keys, k) })) {
		n.continueKey = nil // it was replaced, or somebody is at it
	}
	return n.continueKey != nil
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
	if n.continueKey != nil {
		k := n.continueKey
		n.continueKey = nil
		for _, x := range n.records {
			for _, candidate := range x.keys {
				if candidate == k && !candidate.busy {
					return x, candidate
				}
			}
		}
	}
	order := func(a, b *ownKey) int {
		if fresh && n.rules.long {
			return cmp.Or(len(a.known)+len(a.refused)-len(b.known)-len(b.refused), first(a.round != nil, b.round != nil), a.last.Compare(b.last))
		}
		if n.rules.long {
			return cmp.Or(first(a.round != nil, b.round != nil), first(!a.looked, !b.looked), a.waits.Next.Compare(b.waits.Next))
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
			if n.keyWaits(k, now) || n.rules.long && !fresh && !n.keyDue(k, contacts, now) {
				continue
			}
			// The records of this node come first, so that thousands of others do not hold them up.
			if !k.busy && (best == nil || n.rules.long && !fresh && x.foreign != o.foreign && o.foreign ||
				(!n.rules.long || fresh || x.foreign == o.foreign) && order(k, best) < 0) {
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
