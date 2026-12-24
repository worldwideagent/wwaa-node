package wwap

import (
	"maps"
	"slices"
	"time"
)

// This file has what a holder of public records needs beside WIR-016: copies
// without spoiled signatures (MSH-001), evidence that was verified before, and
// the time until which a signer has its right (MSH-007).

// NewCopies makes a store for one message. It takes out of every record the
// signatures that MSH-001 names, and checks no signature twice.
func NewCopies(p Policy) *Store {
	s := NewStore(p)
	s.copies, s.memo = true, map[string]bool{}
	return s
}

// HeldEvidence is an evidence record that this party has verified before.
type HeldEvidence struct {
	Record *Record
	At     time.Time // when it was held first
}

// Restore puts evidence of one identity into the store without a signature check,
// and gives the length of the chain. Identity records come in order of sequence, and
// the second record of a fork after the first. The chain ends before the first
// sequence that is missing: a record behind a gap must never stand in the place of
// another one, because the right one would then look like a fork. ended is the state
// of WIR-019.
func (s *Store) Restore(name string, records []HeldEvidence, ended bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := &identity{name: name, ended: ended}
	for _, h := range records {
		switch h.Record.Type {
		case "wwap.identity":
			seq := num(h.Record.Str("sequence"))
			if !seq.IsInt64() || seq.Int64() > int64(len(id.chain)) {
				continue // behind a gap
			}
			if n := int(seq.Int64()); n < len(id.chain) {
				if id.fork == nil || n < id.fork.Sequence {
					id.fork = &Fork{name, n, id.chain[n], h.Record}
				}
				continue
			}
			id.chain, id.held = append(id.chain, h.Record), append(id.held, h.At)
		case "wwap.delegation":
			id.delegations = append(id.delegations, h.Record)
		case "wwap.revocation":
			id.revoke(heldRevocation{h.Record, h.At})
		}
	}
	if len(id.chain) > 0 || len(id.revocations) > 0 || ended {
		s.ids[name] = id
	}
	return len(id.chain)
}

// EvidenceOf gives everything that the store holds of one identity: the identity
// records in order, a second record of a fork behind them, the delegations and
// the revocations.
func (s *Store) EvidenceOf(name string) *Evidence {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, e := s.ids[name], &Evidence{}
	if id == nil {
		return e
	}
	e.IdentityRecords = append(e.IdentityRecords, id.chain...)
	if id.fork != nil {
		e.IdentityRecords = append(e.IdentityRecords, id.fork.B)
	}
	e.Delegations = append(e.Delegations, id.delegations...)
	for _, r := range id.revocations {
		e.Revocations = append(e.Revocations, r.rec)
	}
	return e
}

// Ended tells whether an identity went on to keys that this party cannot check.
func (s *Store) Ended(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ids[name] != nil && s.ids[name].ended
}

// keep is MSH-001 for one record: the copy that this store keeps.
func (s *Store) keep(r *Record, keys keySet) (*Record, error) {
	if !s.copies {
		return r, nil
	}
	p, err := SignedBytes(r.label(), r.Obj)
	if err != nil {
		return nil, err
	}
	left, stranger := []any{}, false
	for _, x := range r.Arr("signatures") {
		sig := x.(map[string]any)
		id, suite := sig["key_id"].(string), sig["suite"].(string)
		if _, ok := keys[id]; !ok {
			stranger = true
			continue
		}
		if s.Policy.implements(suite) && s.checkOne(r, sig, keys, p) != nil {
			continue
		}
		left = append(left, x)
	}
	switch {
	case len(left) == len(r.Arr("signatures")):
		return r, nil
	case len(left) == 0 && stranger:
		return nil, fail(EvidenceMissing, "no signature is by a key that the evidence shows")
	case len(left) == 0:
		return nil, fail(SignatureInvalid, "no signature verifies")
	}
	return r.WithSignatures(left), nil
}

// WithSignatures is the same record with other signatures. Its name stays.
func (r *Record) WithSignatures(sigs []any) *Record {
	o := maps.Clone(r.Obj)
	o["signatures"] = sigs
	return &Record{Type: r.Type, Version: r.Version, Obj: o, digest: r.digest}
}

// VerifyCopy checks a statement as a holder does: it takes out what MSH-001 names
// and applies WIR-016 to the rest. It returns the copy that can be kept and the
// keys whose signatures count.
func (s *Store) VerifyCopy(r *Record, now time.Time) (*Record, []string, error) {
	signer := SignerOf(r)
	s.mu.Lock()
	id := s.ids[signer]
	if id == nil || len(id.chain) == 0 {
		s.mu.Unlock()
		if id != nil && id.ended {
			return nil, nil, errEnded
		}
		return nil, nil, fail(EvidenceMissing, "no identity records for the signer") // MSH-023
	}
	_, _, all := id.keysAt(len(id.chain) - 1)
	kept, err := s.keep(r, all)
	s.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	if _, err := s.Verify(kept, signer, now); err != nil {
		return nil, nil, err
	}
	return kept, s.countedKeys(kept, all, now), nil
}

// countedKeys lists the keys of the good signatures in accepted suites.
func (s *Store) countedKeys(r *Record, keys keySet, now time.Time) []string {
	res, err := s.checkSignatures(r, keys, s.Policy, now)
	if err != nil {
		return nil
	}
	return res.goodKeys()
}

// Forever is later than every period.
var Forever = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// Rights tells until when good signatures by these keys make a statement of this
// type valid, with the evidence that the store holds now. The zero time says that
// they do not. MSH-007: a revocation or a newer identity record ends a right, and for
// a record with a slot so does the end of the delegation.
//
// One identity can have many records and many delegations. So the keys are read once,
// and each delegation is looked at once for each purpose.
type Rights func(recordType string, keys []string, slot bool) time.Time

func (s *Store) Rights(signer string, now time.Time) Rights {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.ids[signer]
	if id == nil || id.ended || len(id.chain) == 0 {
		return func(string, []string, bool) time.Time { return time.Time{} }
	}
	seq := len(id.chain) - 1
	idKeys, working, _ := id.keysAt(seq)
	threshold := id.chain[seq].Int("threshold")
	ends := map[need]time.Time{}
	return func(recordType string, keys []string, slot bool) time.Time {
		mine := int64(0)
		for _, k := range keys {
			if _, ok := idKeys[k]; ok {
				mine++
			}
		}
		if mine >= threshold {
			return Forever
		}
		until := time.Time{}
		for _, k := range keys {
			u := need{k, reg().records[recordType].purpose, slot}
			end, ok := ends[u]
			if !ok {
				for _, d := range working[k] {
					if e := id.endOf(d, seq, now, u); e.After(end) {
						end = e
					}
				}
				ends[u] = end
			}
			if end.After(until) {
				until = end
			}
		}
		return until
	}
}

// need is what a working key signs for.
type need struct {
	key, purpose string
	slot         bool
}

// RightUntil is the right of one record.
func (s *Store) RightUntil(recordType, signer string, keys []string, slot bool, now time.Time) time.Time {
	return s.Rights(signer, now)(recordType, keys, slot)
}

// endOf is the end of what a delegation gives at now, or the zero time. A record without
// a slot stays valid after expires_at of the delegation (MSH-007), but never before its
// not_before (WIR-009, WIR-022). A revocation takes effect at the later of effective_at
// and when this receiver first held it (WIR-023).
func (id *identity) endOf(d *Record, seq int, now time.Time, u need) time.Time {
	if d.Time("not_before").After(now.Add(Skew)) {
		return time.Time{}
	}
	end := Forever
	if u.slot {
		if !now.Before(d.Time("expires_at")) {
			return time.Time{}
		}
		end = d.Time("expires_at")
	}
	if id.taken(d, seq, now) != nil || allows(d, u.purpose) != nil {
		return time.Time{}
	}
	for _, rv := range id.against(d) {
		at := rv.rec.Time("effective_at")
		if rv.held.After(at) {
			at = rv.held
		}
		if at.Before(end) {
			end = at
		}
	}
	return end
}

// DelegationEnded tells whether a newer identity record ended a delegation.
func (s *Store) DelegationEnded(d *Record) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.ids[d.Str("identity")]
	if id == nil {
		return false
	}
	for _, r := range id.chain[min(int(num(d.Str("identity_sequence")).Int64())+1, len(id.chain)):] {
		kept, _ := r.Map("extensions")[ExtKeepDelegations].([]any)
		if !containsStr(kept, d.digest) {
			return true
		}
	}
	return false
}

// DelegationsOf lists the delegations whose working keys are among keys.
func (s *Store) DelegationsOf(name string, keys []string) []*Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Record
	if id := s.ids[name]; id != nil {
		for _, d := range id.delegations {
			if slices.Contains(keys, d.Map("key")["key_id"].(string)) {
				out = append(out, d)
			}
		}
	}
	return out
}

// Trusted reads a record that this party has checked before and kept in its own
// store. It checks nothing but the JSON.
func Trusted(raw []byte, recordType, digest string) (*Record, error) {
	v, err := ParseStrict(raw)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok || m["type"] != recordType {
		return nil, fail(Malformed, "no stored %s", recordType)
	}
	ver, _ := m["version"].(int64)
	return &Record{Type: recordType, Version: ver, Obj: m, digest: digest}, nil
}

// CopyOfHeld checks another copy of an evidence record that the store has already,
// and takes out the signatures that MSH-001 names.
func (s *Store) CopyOfHeld(r *Record, now time.Time) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Type != "wwap.identity" {
		_, kept, err := s.checkIdentitySigned(r, now)
		return kept, err
	}
	id := s.ids[nameOf(r)]
	seq := num(r.Str("sequence"))
	if id == nil || len(id.chain) == 0 || !seq.IsInt64() || int(seq.Int64()) > len(id.chain) {
		return nil, fail(EvidenceMissing, "the identity record before this one is missing")
	}
	var prev *Record
	if n := int(seq.Int64()); n > 0 {
		prev = id.chain[n-1]
	}
	return s.identitySignatures(r, prev, nil, now)
}
