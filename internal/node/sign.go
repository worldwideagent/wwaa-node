package node

import (
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Everything that this node signs while it runs goes through maySign: own records here, answers in server.go.

// newAddress is the time between two changes of the address in the own record (MSH-035).
const newAddress = 600 * time.Second

// maySign tells why the node must not sign now (MSH-031, MSH-064), or nil. The caller holds mu.
func (n *Node) maySign() error {
	if !n.guard.MaySign() {
		return wwap.Refuse(wwap.NotCurrent, "the operator has to confirm the time first")
	}
	if !n.second.MaySign() {
		return wwap.Refuse(wwap.NotCurrent, "somebody has signed a newer record of this node")
	}
	if n.self != nil && n.self.delegationEnded(n.clock.Now()) {
		return wwap.Refuse(wwap.NotCurrent, "the working key delegation has ended; use renew with identity.key")
	}
	return nil
}

// blockedLocked is the reason that the operator has to see while the node must not sign, or "".
func (n *Node) blockedLocked() string {
	if n.guard.Blocked == "" && !n.second.MaySign() {
		return ownNewer
	}
	return n.guard.Blocked
}

const ownNewer = "OWN_RECORD_NEWER"

// signRecords signs what is new in the own node record and in the listing with the lab name, and what is old enough
// for the next revision. While the node must not sign, it goes on with the records that it has.
func (n *Node) signRecords() (err error) {
	n.signing.Lock()
	defer n.signing.Unlock()
	if n.leaving.Load() {
		return nil
	}
	n.mu.Lock()
	now := n.clock.Now()
	may := n.maySign()
	if !n.cfg.Real && n.stated != n.listen && may == nil && n.mayMove(now) {
		if n.stated != "" {
			n.moved = now
		}
		n.stated = n.listen
		n.changed.Store(true)
	}
	at := n.ownLocators()
	var region any = n.table.Own().String()
	if n.choosing { // a new node has no region yet. /0 would count in the reference bits of others
		region = nil
	}
	list := []obj{{"type": "wwap.node", "mesh": n.cfg.Mesh, "at": at, "region": region, "listed": !n.cfg.Unlisted, "roles": []any{}, "profiles": []any{},
		"log_days": int64(0), "place": nil, "withdrawn": false}}
	if !n.cfg.Real && !n.gone[labListing] {
		list = append(list, n.listing(labListing, labTopic+n.cfg.Name, n.cfg.Name))
	}
	for i := 3; !n.cfg.Real && i <= n.cfg.Keys; i++ {
		if id := fmt.Sprint("k", i); !n.gone[id] {
			list = append(list, n.listing(id, "/"+id+"/"+n.cfg.Name, n.cfg.Name))
		}
	}
	n.renew = now.Add(wwap.SlotLife)
	n.mu.Unlock()
	unsigned, again := false, time.Time{}
	defer func() {
		if err != nil && may == nil { // a full disk, for example. Not at once, or it would sign the whole time
			again = now.Add(newAddress)
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		switch {
		case unsigned: // the record says something old, so it is due as soon as the node may sign, whatever the clock says until then
			n.renew = time.Time{}
		case !again.IsZero() && again.Before(n.renew):
			n.renew = again
		}
	}()
	for _, o := range list {
		// Only a start joins the mesh again. A command on a node that has left signs nothing new.
		if o["type"] == "wwap.node" && n.cfg.Real && !n.running.Load() {
			if cur := n.current(o, now); cur != nil && cur.Obj["withdrawn"] == true {
				continue
			}
		}
		// A public record is withdrawn before the unlisted one, and that revision is what gets published (MSH-008).
		// The next revision of the slot waits 600 seconds (MSH-035).
		hold := false
		if o["type"] == "wwap.node" && o["listed"] == false {
			if cur := n.current(o, now); cur != nil && cur.Obj["listed"] != false {
				switch {
				case cur.Obj["withdrawn"] == true && now.Sub(cur.Time("issued_at")) < newAddress:
					hold, again = true, cur.Time("issued_at").Add(newAddress)
				case cur.Obj["withdrawn"] == true && n.unheard(cur): // others may still show the public record
					hold, again = true, now.Add(newAddress)
				case cur.Obj["withdrawn"] == true:
				case may != nil:
					hold = true
				default:
					if err := n.withdrawPublicNode(now); err != nil {
						return err
					}
					hold, again = true, now.Add(newAddress)
				}
			}
		}
		r, fresh := n.current(o, now), false
		same := r != nil && says(r, o)
		unsigned = unsigned || may != nil && !same
		if may == nil && !hold && (!same || !now.Before(n.renewAt(r)) || !n.self.signs(r)) {
			fresh = true
			if r, err = n.signSlot(o, !same); err != nil {
				return err
			}
		}
		if r == nil || r.Obj["withdrawn"] == true {
			continue
		}
		if err := n.keepOwn(r, fresh); err != nil {
			return err
		}
	}
	return may
}

// unheard tells whether this run publishes an own record of which it knows no copy at another node yet.
func (n *Node) unheard(r *wwap.Record) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, o := range n.records {
		if !o.foreign && o.rec.Digest() == r.Digest() {
			return !slices.ContainsFunc(o.keys, func(k *ownKey) bool { return len(k.known) > 0 })
		}
	}
	return false
}

// withdrawPublicNode signs the withdrawal of the public node record. listed stays true (MSH-008).
func (n *Node) withdrawPublicNode(now time.Time) error {
	cur := n.current(obj{"type": "wwap.node"}, now)
	if cur == nil || cur.Obj["withdrawn"] == true || cur.Obj["listed"] == false {
		return nil
	}
	o := maps.Clone(cur.Obj)
	withdrawNode(o)
	r, err := n.signSlot(o, true)
	if err != nil {
		return err
	}
	return n.keepOwn(r, true)
}

// mayMove tells whether a new address may be published now. An instant ahead of the clock counts as now.
func (n *Node) mayMove(now time.Time) bool {
	return n.stated == "" || n.moved.IsZero() || now.Sub(n.moved) >= newAddress
}

// signDue tells whether signRecords has something to do without any other reason.
func (n *Node) signDue() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if now := n.clock.Now(); n.moved.After(now) {
		n.moved = now
	}
	now := n.clock.Now()
	return n.maySign() == nil && (!now.Before(n.renew) || !n.cfg.Real && n.stated != n.listen && n.mayMove(now))
}

const labListing = "lab"

func (n *Node) ownLocators() []any {
	if n.cfg.Real {
		at := []any{}
		for _, address := range n.cfg.Addresses {
			at = append(at, obj{"binding": "https", "address": address, "pins": []any{n.self.Pin}})
		}
		return at
	}
	at := []any{obj{"binding": "https", "address": httpsAddress(n.stated), "pins": []any{n.self.Pin}}}
	if n.cfg.NoPins {
		at[0].(obj)["pins"] = []any{}
	}
	if n.cfg.OwnName { // a switch of the lab: the same place under its name
		_, port := splitPort(n.stated)
		at = append([]any{obj{"binding": "https", "address": httpsAddress(n.cfg.Name + "." + n.cfg.Domain + ":" + port), "pins": []any{n.self.Pin}}}, at...)
	}
	return at
}

func (n *Node) listing(id, topic, title string) obj {
	return obj{"type": "wwap.listing", "listing_id": id, "topics": []any{topic}, "kind": "answer", "title": title,
		"summary": "", "nodes": []any{n.self.ID}, "manifest": nil, "price": nil, "payment": []any{}, "availability": "open", "languages": []any{},
		"places": []any{}, "evidence": []any{}, "facts": obj{}, "withdrawn": false}
}

// signSlot signs the next revision of a record.
func (n *Node) signSlot(o obj, changed bool) (*wwap.Record, error) {
	n.mu.Lock()
	now, err := n.clock.Now(), n.maySign()
	n.mu.Unlock()
	if err != nil {
		return nil, err
	}
	r, err := n.self.Slot(o, now)
	if err != nil {
		return nil, err
	}
	n.log("signed", obj{"type": r.Type, "revision": r.Str("revision")})
	n.signedRecord(r, changed)
	return r, nil
}

// renewalLife ends when the record or the signing delegation expires,
// whichever comes first (MSH-007, MSH-035).
func (n *Node) renewalLife(r *wwap.Record) time.Duration {
	until := r.Time("expires_at")
	if end, ok := n.self.delegationExpiry(); ok && end.Before(until) && n.self.signs(r) {
		until = end
	}
	return max(0, until.Sub(r.Time("issued_at")))
}

// renewAt is a random instant between a quarter and a half of the life of a record (MSH-035). It is drawn from the
// secret of the node and the name of the record, so a restart does not draw again and nobody else can foresee it.
func (n *Node) renewAt(r *wwap.Record) time.Time {
	from := r.Time("issued_at")
	quarter := n.renewalLife(r) / 4
	part := float64(binary.BigEndian.Uint64(derive(n.self.drawing(), "renew "+r.Digest(), 8))>>11) / (1 << 53)
	return from.Add(quarter + time.Duration(part*float64(quarter)))
}

// current gives the newest own record in the slot of o, or nil.
func (n *Node) current(o obj, now time.Time) (best *wwap.Record) {
	o["issuer"] = n.self.ID
	n.mu.Lock()
	defer n.mu.Unlock()
	mark := n.hold.MarkOf(mesh.SlotOf(&wwap.Record{Type: o["type"].(string), Obj: o}), now)
	if mark == nil {
		return nil
	}
	for _, name := range mark.Names {
		if b, ok := n.hold.Get(name); ok {
			if r, err := foreignRecord(n, "own/store", "store", b, ""); err == nil {
				return r
			}
		}
	}
	return nil
}

// says tells whether a record has the same members as o.
func says(r *wwap.Record, o obj) bool {
	for k, v := range o {
		if !wwap.Equal(r.Obj[k], v) {
			return false
		}
	}
	return true
}

// loadHeldOwn restores an existing non-withdrawn own node record from the store without signing.
func (n *Node) loadHeldOwn(now time.Time) {
	cur := n.current(obj{"type": "wwap.node"}, now)
	if cur == nil || cur.Obj["withdrawn"] == true {
		return
	}
	_ = n.keepOwn(cur, false)
}

// keepOwn puts an own record into the store and into the list of what has to be findable. The keys that only the
// earlier revision had get the new one too (MSH-035). signed is false for a record from before the start.
func (n *Node) keepOwn(r *wwap.Record, signed bool) (err error) {
	if foreign(n, "own/keep", "own", nil, true, func() { err = n.keepOwnLocked(r, signed) }) {
		err = fmt.Errorf("keeping the own record panicked")
	}
	return err
}

func (n *Node) keepOwnLocked(r *wwap.Record, signed bool) error {
	if at := n.renewAt(r); at.Before(n.renew) && r.Obj["withdrawn"] != true { // a withdrawal is not renewed: the text says nothing
		n.renew = at
	}
	n.mine[r.Digest()] = true
	// With -again timer an old record waits for its turn. With -final a record signed while the node has no contact
	// also waits, and that does not use the one action of its slot (MSH-035).
	alone := n.cfg.Final && signed && len(n.table.Contacts()) == 0
	fresh, place := &own{rec: r, done: n.again && !signed || alone, kept: map[string]time.Time{}, over: map[string]bool{}}, -1
	for _, k := range mesh.KeysOf(r) {
		fresh.keys = append(fresh.keys, newKey(k))
	}
	for i, o := range n.records {
		if o.foreign || mesh.SlotOf(o.rec) != mesh.SlotOf(r) {
			continue
		}
		if o.rec.Digest() == r.Digest() {
			return nil
		}
		for _, k := range o.keys {
			if !slices.ContainsFunc(fresh.keys, func(x *ownKey) bool { return x.ListKey == k.ListKey }) {
				fresh.keys = append(fresh.keys, newKey(k.ListKey))
			}
		}
		place = i
	}
	_, heldAlready := n.hold.Get(r.Digest())
	if signed || !heldAlready {
		if err := n.hold.Own(r, n.self.EvidenceSnapshot(), n.clock.Now()); err != nil {
			return err
		}
	}
	if n.rules.long {
		n.remember(fresh)
	}
	if r.Obj["withdrawn"] == true {
		n.outside.withdrawn(r)
	}
	if n.newRecordArrived(); place >= 0 {
		n.records[place] = fresh
	} else {
		n.records = append(n.records, fresh)
	}
	return nil
}

// withdraw signs the withdrawal of a listing and publishes it. A listing of this node keeps all its members and so
// its topics (MSH-010). Another one need not exist: the scenarios only measure how fast a withdrawal spreads.
func (n *Node) withdraw(listing string) (revision string, err error) {
	n.signing.Lock()
	defer n.signing.Unlock()
	o := n.listing(listing, labTopic+"withdrawn", listing)
	if old := n.current(o, n.clock.Now()); old != nil {
		if old.Obj["withdrawn"] == true {
			return old.Str("revision"), nil
		}
		o = maps.Clone(old.Obj)
	}
	o["withdrawn"] = true
	r, err := n.signSlot(o, true)
	if err != nil {
		return "", err
	}
	if err := n.keepOwn(r, true); err != nil {
		return "", err
	}
	n.mu.Lock()
	n.gone[listing] = true
	n.mu.Unlock()
	n.changed.Store(true)
	n.log("withdrawn", obj{"id": n.self.ID, "listing": listing, "revision": r.Str("revision")})
	n.publishSoon()
	return r.Str("revision"), nil
}

// confirmClock is the operator who confirms the time that the node shows (MSH-031). What could not be signed until
// now is signed and published.
func (n *Node) confirmClock() error {
	n.mu.Lock()
	n.guard.Look(n.clock.Now(), n.clock.Forward())
	n.guard.Confirm()
	n.table.ClockConfirmed(n.clock.Now())
	left := n.blockedLocked()
	n.mu.Unlock()
	n.changed.Store(true)
	if err := n.save(); err != nil {
		return err
	}
	n.log("confirmed", obj{"what": "clock"})
	n.tell(left)
	if err := n.signRecords(); err != nil {
		return err
	}
	n.publishSoon()
	return nil
}
