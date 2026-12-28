package main

import (
	"fmt"
	"maps"
	"slices"
	"time"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

// WIR-021 through WIR-023. These exercises supply previously verified
// records of one identity. A name in keeps stands for a delegation digest.
type memory struct {
	sequence, overflow string
	fresh, lost, idle  time.Time
	changes            map[string][]string
	delegations        map[string]memoryDelegation
	revocations        map[string]memoryRevocation
}

type memoryDelegation struct {
	seq     string
	expires time.Time
}

type memoryRevocation struct {
	seq string
	ids []string
}

func newMemory() memory {
	return memory{changes: map[string][]string{}, delegations: map[string]memoryDelegation{}, revocations: map[string]memoryRevocation{}}
}

func memories(_ env, c M) any {
	m := newMemory()
	capacity := memoryCount(c, "room")
	return steps(c, func(st M) any {
		now := at(st["at"])
		switch st["do"] {
		case "receive":
			m.receive(st, now, capacity)
			m.idle = now
		case "use":
			m.idle = now // even an unsuccessful attempt is business
			return m.use(st, now)
		case "lose":
			m.lost = now
		case "tidy":
			m.prune(now)
		default:
			panic(fmt.Sprintf("memories: unknown step %v", st["do"]))
		}
		if len(m.revocations) > 0 || m.hasLiveDelegation(now) {
			m.idle = time.Time{}
		} else if m.idle.IsZero() {
			m.idle = now
		} else if st["do"] == "tidy" && now.Sub(m.idle) >= 400*24*time.Hour {
			m = newMemory()
		}
		out := M{"sequence": orNull(m.sequence), "time": nil, "revocations": anys(slices.Sorted(maps.Keys(m.revocations)))}
		if !m.fresh.IsZero() {
			out["time"] = w.FormatInstant(m.fresh)
		}
		return out
	})
}

func (m *memory) receive(st M, now time.Time, capacity int64) {
	if m.fresh.IsZero() {
		m.fresh = now
	}
	if v, ok := st["asked_at"]; ok {
		asked := at(v)
		if asked.After(now) {
			panic("memories: asked_at after receipt")
		}
		if asked.After(m.fresh) {
			m.fresh = asked
		}
		if asked.After(m.lost) {
			m.lost = time.Time{}
		}
	}
	if _, ok := st["sequence"]; ok {
		seq := memorySequence(st, "sequence")
		if higherSequence(seq, m.sequence) {
			m.sequence = seq
			m.changes[seq] = strs(memoryList(st, "keeps"))
		}
	} else if _, ok := st["keeps"]; ok {
		panic("memories: keeps without sequence")
	}
	for _, item := range memoryList(st, "delegations") {
		d := item.(M)
		m.delegations[memoryName(d, "delegation_id")] = memoryDelegation{memorySequence(d, "identity_sequence"), at(d["expires_at"])}
	}
	m.prune(now)
	for _, item := range memoryList(st, "revocations") {
		r := item.(M)
		digest := memoryName(r, "digest")
		rev := memoryRevocation{memorySequence(r, "identity_sequence"), strs(memoryList(r, "delegation_ids"))}
		if len(rev.ids) == 0 {
			panic("memories: empty delegation_ids")
		}
		if !m.needed(rev, now) {
			continue
		}
		// One new target needs a slot. Fully covered records take none.
		for _, id := range rev.ids {
			if m.covered(id, rev.seq) {
				continue
			}
			if int64(len(m.revocations)) < capacity {
				m.revocations[digest] = rev
			} else if higherSequence(rev.seq, m.overflow) {
				m.overflow = rev.seq
			}
			break
		}
	}
}

// Keep the changes even for delegations that arrive after rotation.
// Omitting a delegation at any change ends it permanently.
func (m *memory) ended(id, seq string) bool {
	for change, kept := range m.changes {
		if higherSequence(change, seq) && !slices.Contains(kept, id) {
			return true
		}
	}
	return false
}

func (m *memory) hasLiveDelegation(now time.Time) bool {
	for id, d := range m.delegations {
		if now.Before(d.expires) && !m.ended(id, d.seq) {
			return true
		}
	}
	return false
}

func (m *memory) needed(r memoryRevocation, now time.Time) bool {
	for _, id := range r.ids {
		d, ok := m.delegations[id]
		if !ok {
			// Unknown expiry. Only a subsequent key change can end it.
			if !m.ended(id, r.seq) {
				return true
			}
		} else if now.Before(d.expires) && !m.ended(id, d.seq) {
			return true
		}
	}
	return false
}

func (m *memory) prune(now time.Time) {
	for digest, r := range m.revocations {
		if !m.needed(r, now) {
			delete(m.revocations, digest)
		}
	}
}

func (m *memory) covered(id, seq string) bool {
	for _, r := range m.revocations {
		if !higherSequence(seq, r.seq) && slices.Contains(r.ids, id) {
			return true
		}
	}
	return false
}

func (m *memory) use(st M, now time.Time) M {
	recent := memoryCount(st, "recent_seconds")
	spend, ok := st["spend"].(bool)
	if _, present := st["spend"]; present && !ok {
		panic("memories: spend must be boolean")
	}
	id := memoryName(st, "delegation_id")
	d, known := m.delegations[id]
	blocked := !higherSequence(d.seq, m.overflow)
	switch {
	case !known:
		return M{"error": w.SignatureInvalid}
	case m.ended(id, d.seq):
		return M{"error": w.NotAuthorized}
	case !now.Before(d.expires):
		return M{"error": w.NotCurrent}
	case m.covered(id, d.seq) || (blocked && spend):
		return M{"error": w.NotAuthorized}
	case spend && !m.lost.IsZero():
		return M{"error": w.Busy}
	case blocked || !m.lost.IsZero() || now.Unix()-m.fresh.Unix() > recent:
		return M{"report": "as-of", "time": w.FormatInstant(m.fresh)}
	default:
		return M{"report": "current"}
	}
}

// WIR-006 decimals can exceed uint64. The empty sentinel precedes zero.
func higherSequence(a, b string) bool {
	if len(a) != len(b) {
		return len(a) > len(b)
	}
	return a > b
}

func memorySequence(r M, key string) string {
	v := s(r[key])
	if !counterPattern.MatchString(v) {
		panic("memories: invalid " + key)
	}
	return v
}

func memoryName(r M, key string) string {
	v := s(r[key])
	if v == "" {
		panic("memories: missing " + key)
	}
	return v
}

func memoryCount(r M, key string) int64 {
	n, ok := r[key].(int64)
	if !ok || n < 0 {
		panic("memories: invalid " + key)
	}
	return n
}

func memoryList(r M, key string) []any {
	v, present := r[key]
	items, ok := v.([]any)
	if present && !ok {
		panic("memories: expected array for " + key)
	}
	return items
}
