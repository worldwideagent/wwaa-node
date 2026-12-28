package main

import (
	"math/big"
	"slices"
	"strings"
	"time"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

func init() {
	draftGroups["core/identities"] = draftIdentities
}

// The exercise describes an ordering (recorded, retired, received), without
// timestamps for retirement. Only their relative order is significant.
func draftIdentities(e env, c M) any {
	now := at("2027-06-01T00:00:00Z")
	policy := w.Policy{Retired: map[string]time.Time{}}
	for _, name := range strs(c["retired"]) {
		policy.Retired[name] = now
	}
	st := w.NewStore(policy)
	for _, label := range append(strs(c["confirmed"]), strs(c["recorded"])...) {
		digest, err := w.RecordDigest(e.recs[label].(M))
		if err != nil {
			return refused(err)
		}
		st.Recorded[digest] = w.Seen{At: now.Add(-time.Second), Sequence: -1}
	}
	var identity string
	for _, field := range []string{"confirmed", "identity_records"} {
		// Keep ordinary chains together. WIR-051 lets a later observation
		// establish that an earlier link existed before suite retirement.
		var batch []*w.Record
		for _, label := range strs(c[field]) {
			obj := e.recs[label].(M)
			r, err := e.rec(label, "wwap.identity")
			if err != nil {
				if err := st.Merge(&w.Evidence{IdentityRecords: batch}, now); err != nil {
					return refused(err)
				}
				batch = nil
				if draftImplements(c, draftTestAlgorithm) {
					r, err = draftRecord(e, label, "wwap.identity")
				}
				if err != nil {
					_, err := draftUnreadable(st, c, obj, err, now)
					return refused(err)
				}
				if err := draftAppend(st, c, r, now); err != nil {
					return refused(err)
				}
				continue
			}
			if identity == "" {
				identity = w.SignerOf(r)
			}
			batch = append(batch, r)
		}
		if err := st.Merge(&w.Evidence{IdentityRecords: batch}, now); err != nil {
			return refused(err)
		}
	}
	if st.ForkOf(identity) != nil {
		return M{"error": w.IdentityForked}
	}
	chain := st.EvidenceOf(identity).IdentityRecords
	if len(chain) == 0 {
		return M{"error": w.BindingMismatch}
	}
	if err := draftRehash(st, c, chain); err != nil {
		return refused(err)
	}
	cur := st.Current(identity)
	ids := []any{}
	for _, key := range cur.Arr("keys") {
		ids = append(ids, key.(M)["key_id"])
	}
	return M{"identity": identity, "sequence": cur.Str("sequence"), "key_ids": ids, "threshold": cur.Int("threshold")}
}

// WIR-052. The verifier must have recorded both the rehash and its first
// successor before retirement. Compare the original signed records by digest.
func draftRehash(st *w.Store, c M, chain []*w.Record) error {
	retired := strs(c["retired"])
	retiredName := slices.Contains(retired, w.DigestName)
	var replacement string
	var witnessed bool
	for i, r := range chain {
		if replacement != "" {
			if !strings.HasPrefix(r.Str("previous"), replacement+":") ||
				(r.Map("next") != nil && !strings.HasPrefix(s(r.Map("next")["keys_digest"]), replacement+":")) {
				return w.Refuse(w.BindingMismatch, "identity link did not use the new algorithm")
			}
		}
		m, ok := r.Map("extensions")[w.ExtRehash].(M)
		if !ok {
			continue
		}
		alg := s(m["algorithm"])
		if !draftImplements(c, alg) {
			continue
		}
		ds := strs(m["digests"])
		if len(ds) != i {
			return w.Refuse(w.BindingMismatch, "rehash length")
		}
		for j, earlier := range chain[:i] {
			if draftDigest(earlier.Obj, alg) != ds[j] {
				return w.Refuse(w.BindingMismatch, "rehash link %d", j)
			}
		}
		replacement = alg
		_, seen := st.Recorded[r.Digest()]
		if seen && !slices.Contains(retired, alg) {
			if i+1 < len(chain) {
				_, seen = st.Recorded[chain[i+1].Digest()]
			}
			witnessed = witnessed || seen
		}
	}
	if retiredName && !witnessed {
		return w.Refuse(w.UnsupportedSuite, "unconfirmed digest transition")
	}
	return nil
}

// draftLink checks the shared envelope before the commitment and signatures.
// Unknown versions require only the stable fields of WIR-019.
func draftLink(prev, r *w.Record, c M) error {
	if prev == nil || !counterPattern.MatchString(r.Str("sequence")) ||
		bi(r.Str("sequence")).Cmp(new(big.Int).Add(bi(prev.Str("sequence")), big.NewInt(1))) != 0 ||
		r.Str("identity") != w.SignerOf(prev) {
		return w.Refuse(w.BindingMismatch, "not the next identity record")
	}
	alg, _, ok := strings.Cut(r.Str("previous"), ":")
	if !ok || (draftImplements(c, alg) && r.Str("previous") != draftDigest(prev.Obj, alg)) {
		return w.Refuse(w.BindingMismatch, "wrong predecessor")
	}
	if r.Version != 1 {
		return nil
	}
	if r.Time("issued_at").Before(prev.Time("issued_at")) {
		return w.Refuse(w.BindingMismatch, "issued before predecessor")
	}
	next := prev.Map("next")
	if next == nil || next["threshold"] != r.Obj["threshold"] {
		return w.Refuse(w.NotAuthorized, "no matching commitment")
	}
	alg, _, _ = strings.Cut(s(next["keys_digest"]), ":")
	if !draftImplements(c, alg) {
		return w.Refuse(w.UnsupportedSuite, "unknown commitment digest")
	}
	keySet := M{"type": "wwap.key-set", "version": int64(1), "keys": r.Arr("keys"), "threshold": r.Int("threshold")}
	if next["keys_digest"] != draftDigest(keySet, alg) {
		return w.Refuse(w.NotAuthorized, "wrong keys")
	}
	return nil
}

// The standard store's link comparison accepts one algorithm. For a second
// algorithm, check the link here and invoke its original two-threshold check
// on the original record, including the original algorithm names.
func draftAppend(st *w.Store, c M, r *w.Record, now time.Time) error {
	name := w.SignerOf(r)
	if err := draftLink(st.Current(name), r, c); err != nil {
		return err
	}
	if r.Time("issued_at").After(now.Add(w.Skew)) {
		return w.Refuse(w.NotCurrent, "future identity")
	}
	if _, err := st.CopyOfHeld(r, now); err != nil {
		return err
	}
	var held []w.HeldEvidence
	for _, item := range append(st.EvidenceOf(name).IdentityRecords, r) {
		held = append(held, w.HeldEvidence{Record: item, At: now})
	}
	st.Restore(name, held, false)
	return nil
}

// An unreadable successor can end the preceding key state but never
// establishes authority for the proposed new keys (WIR-019).
func draftUnreadable(st *w.Store, c, obj M, parseErr error, now time.Time) (bool, error) {
	switch w.CodeOf(parseErr) {
	case w.UnsupportedRecord, w.UnsupportedCritical, w.UnsupportedSuite:
	default:
		return false, parseErr
	}
	version, _ := obj["version"].(int64)
	if obj["type"] != "wwap.identity" || version < 1 || obj["sequence"] == "0" {
		return false, parseErr
	}
	name := s(obj["identity"])
	prev := st.Current(name)
	r := &w.Record{Type: "wwap.identity", Version: version, Obj: obj}
	if err := draftLink(prev, r, c); err != nil {
		return false, err
	}
	if version == 1 {
		// The parser has already checked the keys and signature shapes.
		_, err := st.CopyOfHeld(r, now)
		if err != nil {
			return w.CodeOf(err) == w.UnsupportedSuite, err
		}
	} else {
		// Future versions can change everything except the common envelope.
		// Only keys of the predecessor are meaningful here.
		old := map[string]bool{}
		for _, key := range prev.Arr("keys") {
			old[s(key.(M)["key_id"])] = true
		}
		var sigs []any
		for _, entry := range r.Arr("signatures") {
			sig, _ := entry.(M)
			if old[s(sig["key_id"])] {
				if s(sig["suite"]) == "" || s(sig["value"]) == "" {
					return false, w.Refuse(w.Malformed, "invalid signature envelope")
				}
				sigs = append(sigs, sig)
			}
		}
		if _, err := st.Verify(r.WithSignatures(sigs), name, now); err != nil {
			return false, err
		}
	}
	return true, parseErr
}
