package node

import (
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// places runs a change of the contacts and writes who got a place by it and who lost one (MSH-032). why is
// "proven", "failed" or "region", and id the node that was proven or did not answer. The caller holds mu.
func (n *Node) places(why, id string, now time.Time, change func()) {
	before := n.table.Contacts()
	change()
	kept := map[string]bool{}
	for _, c := range before {
		if kept[c.ID] = n.table.Get(c.ID) != nil; !kept[c.ID] {
			n.place(c, "lost", map[bool]string{true: "replaced", false: why}[why == "proven" && c.ID != id], id, now)
		}
	}
	for _, c := range n.table.Contacts() {
		if _, had := kept[c.ID]; !had {
			n.place(c, "got", why, id, now)
		}
	}
}

// place writes one contact that got or lost its place. fails counts the failed questions in a row (at most 10 are
// remembered), and first_fail_ms is the time since the first of them. A contact that was replaced names the one
// that has its place now.
func (n *Node) place(c *mesh.Contact, change, why, id string, now time.Time) {
	var first int64
	if len(c.Fails) > 0 {
		first = now.Sub(c.Fails[0]).Milliseconds()
	}
	more := obj{"peer": n.name(c.ID), "id": c.ID, "change": change, "why": why, "fails": len(c.Fails), "first_fail_ms": first,
		"known": wwap.FormatInstant(c.Known), "group": c.Group}
	if why == "replaced" {
		more["for"] = id
	}
	n.log("place", more)
}

// heldRecord is one line of the control question /held.
type heldRecord struct {
	Type      string            `json:"type"`
	Issuer    string            `json:"issuer"`
	Slot      string            `json:"slot"`     // listing_id and the like, "" when the issuer has one slot of this type, or none
	Revision  string            `json:"revision"` // "" when the type has none
	Digest    string            `json:"digest"`
	Withdrawn bool              `json:"withdrawn"`
	Signature string            `json:"signature,omitempty"` // with verify=1: "ok" or the code of the refusal, checked now with the evidence of the store
	Given     map[string]string `json:"given,omitempty"`     // revision of this slot: when it was last in an answer, since the start
}

// held lists all records of the store. verify checks their signatures once more.
func (n *Node) held(verify bool) []heldRecord {
	n.mu.Lock()
	now := n.clock.Now()
	list := n.hold.Records(now)
	n.mu.Unlock()
	v := &verifier{n: n, now: now, known: map[string]*wwap.Store{}, wrong: map[string]string{}}
	out := make([]heldRecord, 0, len(list))
	for _, h := range list {
		var b []byte
		var ok bool
		// One by one, because a full store takes a while.
		if foreign(n, "held/get", "store", []byte(h.Name), true, func() { b, ok = n.hold.Get(h.Name) }) || !ok {
			continue
		}
		if r, err := foreignRecord(n, "held/store", "store", b, ""); err == nil {
			issuer := r.Str("issuer")
			if issuer == "" {
				issuer = identityIn(r.Obj)
			}
			row := heldRecord{Type: r.Type, Issuer: issuer, Slot: slotName(r), Revision: r.Str("revision"), Digest: h.Name, Withdrawn: r.Obj["withdrawn"] == true}
			if slot := mesh.SlotOf(r); slot != "" {
				row.Given = n.outside.givenOf(slot)
			}
			if verify && foreign(n, "held/verify", "store", b, false, func() { row.Signature = v.check(r) }) {
				continue
			}
			out = append(out, row)
		}
	}
	return out
}

// slotName is what a slot has beside the type and the issuer.
func slotName(r *wwap.Record) string {
	return strings.TrimPrefix(strings.TrimPrefix(mesh.SlotOf(r), r.Type+" "+r.Str("issuer")), " ")
}

// noteFirst writes first_contact, first_offer or first_kept once for this start.
// ms is the wall milliseconds since Open. A lookup's own ms is how long that lookup took.
func (n *Node) noteFirst(ev string) {
	n.mu.Lock()
	if n.noted[ev] {
		n.mu.Unlock()
		return
	}
	if n.noted == nil {
		n.noted = map[string]bool{}
	}
	n.noted[ev] = true
	ms := time.Since(n.began).Milliseconds()
	n.mu.Unlock()
	n.log(ev, obj{"ms": ms})
}

// noteLiveContact writes first_contact when this start already has a live contact, including one restored
// from the state file. A contact that becomes live later is written from up.
func (n *Node) noteLiveContact() {
	n.mu.Lock()
	live := len(n.table.Live(n.clock.Now())) > 0
	n.mu.Unlock()
	if live {
		n.noteFirst("first_contact")
	}
}

// noteHolder writes first_kept when a holder answers kept or known to an offer.
func (n *Node) noteHolder(status string) {
	if status == "kept" || status == "known" {
		n.noteFirst("first_kept")
	}
}

// lookedUp writes how a lookup ended. left counts the nodes that were named, that this node could have asked, and
// that the lookup gave up without asking. It is 0 when the lookup was complete, had asked 64 nodes, or was stopped
// by the one who wanted the result.
func (n *Node) lookedUp(p purpose, target mesh.Region, l *mesh.Lookup, end string, found bool, silent int, waiting map[string]bool, took time.Duration) {
	nodes, groups, asked, _ := l.Result()
	words, left := "", 0
	if !found {
		words = notFound(l)
	}
	if end == mesh.EndNobody {
		left = len(waiting)
	}
	n.log("lookup", obj{"key": target.First(64).String(), "why": p.why, "by": p.by, "asked": asked, "silent": silent, "left": left, "groups": groups,
		"nodes": nodes, "leave_out": l.LeaveOut(), "found": found, "end": end, "ms": took.Milliseconds(), "words": words})
}

// signedRecord writes one own signature. changed is false when the record says the same as the one before.
func (n *Node) signedRecord(r *wwap.Record, changed bool) {
	n.count.Signed.Add(1)
	more := obj{"type": r.Type, "revision": nil, "changed": changed}
	if rev := r.Str("revision"); rev != "" {
		more["revision"], more["slot"] = rev, slotName(r)
	}
	if at, _ := locators(r); len(at) > 0 {
		more["addr"] = trimScheme(at[len(at)-1].Address)
	}
	n.log("renewed", more)
}
