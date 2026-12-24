package mesh

import (
	"cmp"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Making room in a full store (MSH-037, MSH-038). It needs Now. Guests are records of
// others without a key in the own region, no evidence. When something that this node
// has to keep finds no room, they leave, the one first that nobody has offered for
// longest, and no more of them than are needed. A new guest is refused instead.

// guests is what they fill together, and the order in which they leave.
type guests struct {
	share
	order []guest // nil: to be sorted again
}

type guest struct {
	it      *item
	offered time.Time // when it was put into the order
}

// guestComes marks and counts an item of the store that is a guest.
func (h *Holder) guestComes(it *item, duty bool) {
	if it.guest = it.Type != "" && !it.Own && !isEvidence(it.Type) && !duty; it.guest {
		h.guests.share = h.guests.plus(share{1, len(it.Keys), it.Size})
	}
}

func (h *Holder) guestGoes(it *item) {
	if it.guest {
		h.guests.share = h.guests.plus(share{-1, -len(it.Keys), -it.Size})
	}
}

// mayClear: guests leave for a record or evidence with a key in the region, and for the
// next revision of anything that is held. Refused, the node would go on returning the
// revision before, also after a withdrawal. What is its own is kept without this.
func (h *Holder) mayClear(it *item, gone []*item) bool {
	return h.Now && it.Type != "" && !it.Own && (len(gone) > 0 || h.duty(it))
}

// recordLimits are the limits of the whole store for records.
func (h *Holder) recordLimits(urgent bool) (n, keys int, bytes int64) {
	n, keys, bytes = h.Limits.Records, h.Limits.Keys, h.Limits.Bytes
	if !urgent { // MSH-023: revocations and withdrawals first
		n, keys, bytes = n-n/urgentReserve, keys-keys/urgentReserve, bytes-bytes/urgentReserve
	}
	return n, keys, bytes
}

// enough tells whether `more` has room when every guest leaves. more counts already that
// those of gone do.
func (h *Holder) enough(more share, gone []*item, urgent bool) bool {
	left := share{h.records - h.guests.n, h.keys - h.guests.keys, h.bytes - h.guests.bytes}
	for _, x := range gone {
		if x.guest {
			left = left.plus(share{1, len(x.Keys), x.Size})
		}
	}
	n, keys, bytes := h.recordLimits(urgent)
	return left.fits(more, n, keys, bytes)
}

// clear lets guests leave until `more` has room. Without need, or when all of them are
// not enough, nobody leaves. Otherwise one record that is too large would empty the store.
func (h *Holder) clear(more share, gone []*item, urgent bool) error {
	n, keys, bytes := h.recordLimits(urgent)
	used := share{h.records, h.keys, h.bytes}
	if !used.fits(more, n, keys, bytes) && !h.enough(more, gone, urgent) {
		return wwap.Refuse(wwap.Busy, "the store is full")
	}
	return h.guestsLeave(gone, func(used share) bool { return used.fits(more, n, keys, bytes) })
}

// shrink brings a store that is over its limits back below them, as after the operator
// has lowered them. When all guests are not enough, they leave as well, the records of
// the region stay, and the region counts as too large for the store (MSH-037).
func (h *Holder) shrink() error {
	most := h.Limits
	err := h.guestsLeave(nil, func(used share) bool {
		return used.n <= most.Records && used.keys <= most.Keys && used.bytes <= most.Bytes
	})
	if err != nil && h.lack == nil {
		h.lack = &lack{share{1, 1, 1}, true}
	}
	return err
}

// guestsLeave drops one guest after the other, none of gone, until there is room.
func (h *Holder) guestsLeave(gone []*item, room func(used share) bool) (err error) {
	used, stay := share{h.records, h.keys, h.bytes}, map[*item]bool{}
	for _, x := range gone {
		stay[x] = true
	}
	var names []string
	for !room(used) {
		x := h.nextGuest(stay)
		if x == nil {
			err = wwap.Refuse(wwap.Busy, "the store is full")
			break
		}
		stay[x] = true
		used = used.plus(share{-1, -len(x.Keys), -x.Size})
		names = append(names, x.Name)
	}
	for part := range slices.Chunk(names, dropAtOnce) {
		if err := h.commit(&change{Drop: part}, nil, false); err != nil {
			return err
		}
	}
	return err
}

// nextGuest takes the next one out of the order, none of stay. One that was offered again
// since the order was made waits for the next order.
func (h *Holder) nextGuest(stay map[*item]bool) *item {
	for sorted := false; ; sorted = true {
		for len(h.guests.order) > 0 {
			g := h.guests.order[0]
			h.guests.order = h.guests.order[1:]
			if !g.it.dropped && g.it.guest && g.it.Offered.Equal(g.offered) && !stay[g.it] && !h.reserved(g.it, h.last) {
				return g.it
			}
		}
		if sorted {
			return nil
		}
		h.guests.order = make([]guest, 0, h.guests.n)
		for _, it := range h.items {
			if it.guest {
				h.guests.order = append(h.guests.order, guest{it, it.Offered})
			}
		}
		slices.SortFunc(h.guests.order, func(a, b guest) int {
			return cmp.Or(a.offered.Compare(b.offered), cmp.Compare(a.it.Pos, b.it.Pos))
		})
	}
}

// missing is what keepNeeded will add for a record: the evidence that is not held yet.
func (b *batch) missing(v *verified) (s share) {
	id := issuerOf(v.r)
	ev := v.store.EvidenceOf(id)
	for _, l := range [][]*wwap.Record{ev.IdentityRecords, ev.Revocations, v.store.DelegationsOf(id, v.keys)} {
		for _, r := range l {
			if b.h.items[r.Digest()] != nil {
				continue
			}
			if raw, err := wwap.Canonical(r.Obj); err == nil {
				s.n, s.keys, s.bytes = s.n+1, s.keys+len(KeysOf(r)), s.bytes+int64(len(raw))
			}
		}
	}
	return s
}

// lack is a record of the region that found no room although every guest could leave.
type lack struct {
	more   share
	urgent bool
}

// Full tells whether the region does not fit into the store (MSH-037). It ends when the
// largest record that was refused since would have room.
func (h *Holder) Full() bool {
	if h.lack != nil && h.enough(h.lack.more, nil, h.lack.urgent) {
		h.lack = nil
	}
	return h.lack != nil
}

func (h *Holder) lacks(it *item, more share, urgent bool) {
	if !h.duty(it) {
		return
	}
	if h.lack == nil {
		h.lack = &lack{more, urgent}
		return
	}
	m := &h.lack.more
	m.n, m.keys, m.bytes = max(m.n, more.n), max(m.keys, more.keys), max(m.bytes, more.bytes)
	h.lack.urgent = h.lack.urgent && urgent
}
