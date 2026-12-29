package mesh

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const extFilter = "filter/1"

// filterOf gives the value of filter/1 in a question, or nil.
func filterOf(q *wwap.Record) any { return q.Map("extensions")[extFilter] }

// fingerprint is the last part of `next` (MSH-019). It does not depend on who asks.
func fingerprint(q *wwap.Record) (string, error) {
	types := q.Obj["types"]
	b, err := wwap.Canonical([]any{q.Obj["mesh"], q.Obj["region"], types, filterOf(q)})
	if err != nil {
		return "", err
	}
	_, hex, _ := strings.Cut(wwap.RawDigest(b), ":")
	return hex[:16], nil
}

// place is a position in the order of arrival, as in `after` and `next`.
type place struct {
	order string
	pos   uint64
	mark  string
}

func (p place) String() string {
	return p.order + "." + strconv.FormatUint(p.pos, 10) + "." + p.mark
}

// startAt is the position after which an answer begins. A name or a last part that
// does not fit means the beginning (MSH-019).
func (h *Holder) startAt(after, mark string) uint64 {
	parts := strings.Split(after, ".")
	if len(parts) != 3 || parts[0] != h.start.Order || parts[2] != mark {
		return 0
	}
	pos, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || pos >= h.start.Next { // a position that was never given out
		return 0
	}
	return pos
}

// wanted is a wwap.find in a form that is quick to apply.
type wanted struct {
	region *Region
	types  []string
	filter *Filter
	limit  int
}

// questionOf reads the members of a question that has passed its checks of form.
func questionOf(q *wwap.Record) (w wanted, err error) {
	w.types, w.limit = texts(q.Obj["types"]), int(q.Int("limit"))
	if s := q.Str("region"); s != "" {
		r, err := ParseRegion(s)
		if err != nil {
			return w, err
		}
		w.region = &r
	}
	w.filter, err = NewFilter(filterOf(q))
	return w, err
}

func (w *wanted) wants(it *item) bool {
	if len(w.types) > 0 && !slices.Contains(w.types, it.Type) {
		return false
	}
	return w.filter == nil || it.Offer != nil && w.filter.match(it.Issuer, it.Offer)
}

// Find answers a question from what is held (MSH-018, MSH-019, MSH-022). The caller
// has checked the signature of a signed question, and signs the answer when that is
// wanted. asker is the identity that signed the question, or "". near and covers
// come from the contacts.
func (h *Holder) Find(q *wwap.Record, asker string, near []Peer, covers bool, now time.Time) (found map[string]any, with []map[string]any, evidence map[string]any, err error) {
	found, with, evidence, err = h.find(q, asker, near, covers, now, true)
	// A future issued_at can extend the replay window, never the 300
	// seconds from receipt allowed for an objection (MSH-068).
	if err == nil && asker != "" && h.reportTimes != nil {
		h.reportTimes[asker+"\x00"+q.Str("nonce")] = now
	}
	return
}

// FindAgain runs a question that Find already checked and recorded, after a wait (MSH-018).
func (h *Holder) FindAgain(q *wwap.Record, asker string, near []Peer, covers bool, now time.Time) (found map[string]any, with []map[string]any, evidence map[string]any, err error) {
	return h.find(q, asker, near, covers, now, false)
}

func (h *Holder) find(q *wwap.Record, asker string, near []Peer, covers bool, now time.Time, checkFresh bool) (found map[string]any, with []map[string]any, evidence map[string]any, err error) {
	h.tick(now)
	if q.Str("mesh") != h.mesh {
		return nil, nil, nil, wwap.Refuse(wwap.NotWanted, "this node belongs to another mesh")
	}
	if a := q.Str("audience"); a != "" && a != h.self {
		return nil, nil, nil, wwap.Refuse(wwap.BindingMismatch, "the question is for another node")
	}
	if asker != q.Str("issuer") {
		return nil, nil, nil, wwap.Refuse(wwap.NotAuthorized, "the question is not signed by its issuer")
	}
	if checkFresh {
		if err := h.freshQuestion(q, now); err != nil {
			return nil, nil, nil, err
		}
	}
	w, err := questionOf(q)
	if err != nil {
		return nil, nil, nil, err
	}
	mark, err := fingerprint(q)
	if err != nil {
		return nil, nil, nil, err
	}
	var items []*item
	next, more := place{h.start.Order, h.start.Next - 1, mark}, false
	if w.region != nil {
		items, next.pos, more = h.search(&w, h.startAt(q.Str("after"), mark), now)
	}
	with, evidence = h.enclose(items, q.Int("bytes"), q.Obj["sign"] == true)
	list := make([]any, len(items))
	for i, it := range items {
		list[i] = map[string]any{"name": it.Name, "type": it.Type, "size": strconv.FormatInt(it.Size, 10)}
	}
	var region any
	if h.own != nil {
		region = h.own.String()
	}
	found = map[string]any{
		"type": "wwap.found", "version": int64(1), "issuer": h.self, "query": q.Digest(), "as_of": wwap.FormatInstant(now),
		"region": region, "covers": h.covered(&w, covers), "items": list, "next": next.String(), "more": more, "near": nearJSON(near),
	}
	if left := h.leftOut(&w, now); left != nil {
		found["extensions"] = map[string]any{wwap.ExtLeftOut: left}
	}
	return found, with, evidence, nil
}

const (
	noncePlaces       = 100000
	issuerNoncePlaces = 1024 // prevents one caller from filling all nonce places (MSH-023)
)

type nonceEntry struct {
	key   string
	until time.Time
}

func nonceIssuer(key string) string {
	issuer, _, _ := strings.Cut(key, "\x00")
	return issuer
}

// recordNonce stores a nonce in memory and keeps its expiry heap bounded.
func (h *Holder) recordNonce(key string, until time.Time) {
	if until.After(h.nonceHigh) {
		h.nonceHigh = until
	}
	if h.loading {
		cutoff := h.nonceHigh.Add(-3 * wwap.Skew)
		if until.Before(cutoff) {
			return // already past its window when later lines were written
		}
		h.pruneNonces(cutoff, 64)
	}
	if old, ok := h.nonces[key]; ok {
		if !until.After(old) {
			return
		}
		h.nonces[key] = until
		h.pushNonce(nonceEntry{key, until})
		if len(h.nonceOrder) > 2*noncePlaces {
			h.rebuildNonceHeap()
		}
		return
	}
	if h.loading && len(h.nonces) >= noncePlaces {
		h.evictOldestNonce()
	}
	h.nonces[key] = until
	h.issuerNonces[nonceIssuer(key)]++
	h.pushNonce(nonceEntry{key, until})
	if len(h.nonceOrder) > 2*noncePlaces {
		h.rebuildNonceHeap()
	}
}

func (h *Holder) evictOldestNonce() {
	for len(h.nonceOrder) > 0 {
		e := h.popNonce()
		if cur, ok := h.nonces[e.key]; ok && cur.Equal(e.until) {
			delete(h.nonces, e.key)
			delete(h.reportTimes, e.key)
			iss := nonceIssuer(e.key)
			if h.issuerNonces[iss]--; h.issuerNonces[iss] <= 0 {
				delete(h.issuerNonces, iss)
			}
			return
		}
	}
}

// pruneNonces removes entries whose expiry is before cutoff. limit 0 drains all.
func (h *Holder) pruneNonces(cutoff time.Time, limit int) {
	for popped := 0; len(h.nonceOrder) > 0 && cutoff.After(h.nonceOrder[0].until); popped++ {
		if limit > 0 && popped >= limit {
			return
		}
		was := h.changing
		h.changing = true
		e := h.popNonce()
		if cur, ok := h.nonces[e.key]; ok && cur.Equal(e.until) {
			delete(h.nonces, e.key)
			delete(h.reportTimes, e.key)
			iss := nonceIssuer(e.key)
			if h.issuerNonces[iss]--; h.issuerNonces[iss] <= 0 {
				delete(h.issuerNonces, iss)
			}
		}
		h.changing = was
	}
}

func (h *Holder) pushNonce(e nonceEntry) {
	h.nonceOrder = append(h.nonceOrder, e)
	for i := len(h.nonceOrder) - 1; i > 0; {
		p := (i - 1) / 2
		if !h.nonceOrder[i].until.Before(h.nonceOrder[p].until) {
			break
		}
		h.nonceOrder[i], h.nonceOrder[p] = h.nonceOrder[p], h.nonceOrder[i]
		i = p
	}
}

func (h *Holder) popNonce() nonceEntry {
	top := h.nonceOrder[0]
	last := len(h.nonceOrder) - 1
	h.nonceOrder[0] = h.nonceOrder[last]
	h.nonceOrder[last] = nonceEntry{}
	h.nonceOrder = h.nonceOrder[:last]
	for i := 0; ; {
		l := 2*i + 1
		if l >= len(h.nonceOrder) {
			break
		}
		if r := l + 1; r < len(h.nonceOrder) && h.nonceOrder[r].until.Before(h.nonceOrder[l].until) {
			l = r
		}
		if !h.nonceOrder[l].until.Before(h.nonceOrder[i].until) {
			break
		}
		h.nonceOrder[i], h.nonceOrder[l] = h.nonceOrder[l], h.nonceOrder[i]
		i = l
	}
	return top
}

func (h *Holder) rebuildNonceHeap() {
	h.nonceOrder = make([]nonceEntry, 0, len(h.nonces))
	for k, u := range h.nonces {
		h.pushNonce(nonceEntry{k, u})
	}
}

// freshQuestion applies WIR-038 through MSH-018 after the caller verified the
// signature. Anonymous questions have no time or nonce check.
func (h *Holder) freshQuestion(q *wwap.Record, now time.Time) error {
	issuer := q.Str("issuer")
	if issuer == "" {
		return nil
	}
	issued := q.Time("issued_at")
	if d := now.Sub(issued); d > wwap.Skew || d < -wwap.Skew {
		return &wwap.Error{Code: wwap.NotCurrent, Msg: "the question is more than 300 seconds from the clock of the receiver", ProviderTime: now}
	}
	h.pruneNonces(now, 64)
	nonce := issuer + "\x00" + q.Str("nonce")
	if until, seen := h.nonces[nonce]; seen && !now.After(until) {
		return &wwap.Error{Code: wwap.NotCurrent, Msg: "the nonce was already used", ProviderTime: now}
	}
	if len(h.nonces) >= noncePlaces || h.issuerNonces[issuer] >= issuerNoncePlaces {
		h.pruneNonces(now, 0)
		if len(h.nonces) >= noncePlaces || h.issuerNonces[issuer] >= issuerNoncePlaces {
			return wwap.Refuse(wwap.Busy, "too many signed questions are remembered")
		}
	}
	// Keep the nonce for at least 300 s after receipt, and 300 s after issued_at when
	// issued_at is ahead of now (WIR-038).
	until := later(now, issued).Add(wwap.Skew)
	if err := h.commit(&change{Nonces: map[string]time.Time{nonce: until}}, nil, false); err != nil {
		return wwap.Refuse(wwap.Busy, "the question cannot be recorded")
	}
	if err := h.log.flush(); err != nil {
		return wwap.Refuse(wwap.Busy, "the question cannot be recorded")
	}
	return nil
}

// Limits of `near` (MSH-019). A node record can have more addresses.
const (
	nearMost      = 16
	nearAddresses = 4
)

func nearJSON(near []Peer) []any {
	out := make([]any, 0, len(near))
	for _, p := range near {
		if len(out) == nearMost {
			break
		}
		if len(p.At) == 0 {
			continue // nobody can ask it
		}
		at := make([]any, min(len(p.At), nearAddresses))
		for i := range at {
			at[i] = map[string]any{"binding": p.At[i].Binding, "address": p.At[i].Address}
		}
		var region any
		if p.Region != nil {
			region = p.Region.String()
		}
		out = append(out, map[string]any{"id": p.ID, "at": at, "region": region})
	}
	return out
}

// search looks for records after a position. It stops at the limit of the question,
// or when it has looked at Limits.Scan records, and then more is true.
func (h *Holder) search(w *wanted, after uint64, now time.Time) (items []*item, next uint64, more bool) {
	next = h.start.Next - 1
	looked, last := 0, after
	h.each(w, after, func(it *item) bool {
		if looked >= h.Limits.Scan {
			more = true
			return false
		}
		looked++
		if w.wants(it) && it.returns(now) {
			if len(items) == w.limit {
				more = true
				return false
			}
			items = append(items, it)
		}
		last = it.Pos
		return true
	})
	if more {
		next = last
	}
	return items, next, more
}

const narrowKeys = 4096

// each calls f for the records with a key in the region and after a position, in the
// order of arrival. A region with few records is sorted. For a region with many it
// goes through all records, of which then a good part lies in the region.
func (h *Holder) each(w *wanted, after uint64, f func(*item) bool) {
	if few, ok := h.gather(w, after); ok {
		for _, it := range few {
			if !f(it) {
				return
			}
		}
		return
	}
	var lists [][]*item
	for t, a := range h.arrivals {
		if w.filter != nil && t != "wwap.listing" || len(w.types) > 0 && !slices.Contains(w.types, t) {
			continue
		}
		if l := a.items[a.after(after):]; len(l) > 0 {
			lists = append(lists, l)
		}
	}
	for len(lists) > 0 {
		first := 0
		for i := range lists {
			if lists[i][0].Pos < lists[first][0].Pos {
				first = i
			}
		}
		it := lists[first][0]
		if lists[first] = lists[first][1:]; len(lists[first]) == 0 {
			lists = slices.Delete(lists, first, first+1)
		}
		if !it.dropped && it.within(*w.region) && !f(it) {
			return
		}
	}
}

func (it *item) within(r Region) bool {
	return r.Bits == 0 || slices.ContainsFunc(it.lists, func(l *listing) bool { return r.Contains(OfKey(l.key)) })
}

// gather collects the records of a region when they are few.
func (h *Holder) gather(w *wanted, after uint64) (out []*item, ok bool) {
	keys, single := 0, 0
	ok = true
	h.index.within(*w.region, func(l *listing) bool {
		if keys++; keys > narrowKeys || len(out) > h.Limits.Scan {
			ok = false
			return false
		}
		for _, t := range l.types {
			if len(w.types) > 0 && !slices.Contains(w.types, t.name) {
				continue
			}
			i, found := slices.BinarySearchFunc(t.items, after, func(it *item, p uint64) int { return cmp.Compare(it.Pos, p) })
			if found {
				i++
			}
			if i < len(t.items) {
				single++
				out = append(out, t.items[i:]...)
			}
		}
		return true
	})
	if ok && single > 1 {
		sortByPos(out)
		out = slices.Compact(out) // one record can stand under two keys of the region
	}
	return out, ok
}

// enclose gives the records in the order of the items, up to the first that does not
// fit, and the evidence that they need, each once (MSH-022). The evidence of a
// signed answer still goes along when it also serves one of the records.
func (h *Holder) enclose(items []*item, room int64, signed bool) (with []map[string]any, evidence map[string]any) {
	evidence, with = newEvidence(), []map[string]any{}
	sent := map[*item]bool{}
	for _, it := range items {
		need := []*item{}
		size := it.Size
		for _, e := range h.needed(it) {
			if !sent[e] {
				need = append(need, e)
				if !signed || e.Issuer != h.self {
					size += e.Size
				}
			}
		}
		if size > room {
			break
		}
		m, err := h.object(it)
		if err != nil {
			break
		}
		room -= size
		with = append(with, m)
		for _, e := range need {
			sent[e] = true
			h.addEvidence(evidence, e)
		}
	}
	return with, evidence
}

// needed lists the evidence of one record: the identity records of its signer and
// the delegations of the keys that signed it. For a record without a slot, an expired
// delegation that was not revoked or ended stays needed as evidence (MSH-007).
func (h *Holder) needed(it *item) []*item {
	p := h.parties[it.Issuer]
	if p == nil {
		return nil
	}
	out := slices.DeleteFunc(slices.Clone(p.identities), func(e *item) bool { return e == it })
	if isEvidence(it.Type) {
		return out
	}
	for _, d := range p.delegations {
		if slices.Contains(it.SignedBy, d.Working) && (d.returns(h.last) || it.Slot == "" && h.last.Before(d.Right)) {
			out = append(out, d)
		}
	}
	return out
}
