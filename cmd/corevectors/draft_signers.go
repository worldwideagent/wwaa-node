package main

import (
	"strconv"
	"time"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

func init() {
	draftGroups["core/signers"] = draftSigners
}

// WIR-024 concerns the order within one envelope. Repeating a record in
// a later message is fine. Different records at one sequence may prove a fork.
func draftEvidenceOrder(ev *w.Evidence) error {
	seen := map[string]bool{}
	for _, records := range [][]*w.Record{ev.IdentityRecords, ev.Delegations, ev.Revocations} {
		for _, r := range records {
			if seen[r.Digest()] {
				return w.Refuse(w.Malformed, "duplicate evidence record")
			}
			seen[r.Digest()] = true
		}
	}
	last := map[string]string{}
	var current string
	for _, r := range ev.IdentityRecords {
		id, seq := w.SignerOf(r), r.Str("sequence")
		if prior, found := last[id]; found && (id != current || higherSequence(prior, seq)) {
			return w.Refuse(w.Malformed, "out-of-order identity records")
		}
		last[id], current = seq, id
	}
	return nil
}

type draftPending struct {
	sequence string
	code     string
}

// The seen array contains separate prior messages, including rejected ones.
// Discard an invalid change. Remember authenticated endings until the
// corresponding sequence has been checked in full.
func draftChanges(st *w.Store, e env, c M, now time.Time) map[string]draftPending {
	pending := map[string]draftPending{}
	for _, label := range strs(c["seen"]) {
		obj := e.recs[label].(M)
		r, err := e.rec(label, "wwap.identity")
		ended := false
		if err != nil {
			ended, err = draftUnreadable(st, c, obj, err, now)
		} else {
			err = st.Merge(&w.Evidence{IdentityRecords: []*w.Record{r}}, now)
			// For a parsed v1 successor, UNSUPPORTED_SUITE at the
			// thresholds follows an already matched commitment.
			ended = w.CodeOf(err) == w.UnsupportedSuite && r.Str("sequence") != "0"
		}
		if ended {
			pending[s(obj["identity"])] = draftPending{s(obj["sequence"]), w.CodeOf(err)}
		}
	}
	return pending
}

func draftSigners(e env, c M) any {
	now := at(c["at"])
	st := w.NewStore(w.Policy{})
	if h, ok := c["held"].(M); ok {
		held := M{"identity_records": h["identity_records"], "delegations": h["delegations"], "revocations": h["revocations"]}
		if held["identity_records"] == nil {
			held["identity_records"] = c["evidence"].(M)["identity_records"]
		}
		ev, err := e.evidence(held)
		if err != nil {
			return refused(err)
		}
		if err = st.Merge(ev, now); err != nil && w.CodeOf(err) != w.UnsupportedSuite {
			return refused(err)
		}
	}
	pending := draftChanges(st, e, c, now)
	r, err := e.rec(c["record"], s(c["expected_type"]))
	if err != nil {
		return refused(err)
	}
	incoming, _ := c["evidence"].(M)
	if len(incoming) != 3 {
		return M{"error": w.Malformed}
	}
	for _, name := range []string{"identity_records", "delegations", "revocations"} {
		if _, ok := incoming[name].([]any); !ok {
			return M{"error": w.Malformed}
		}
	}
	ev, err := e.evidence(incoming)
	if err != nil {
		return refused(err)
	}
	if err = draftEvidenceOrder(ev); err != nil {
		return refused(err)
	}
	if err = st.Merge(ev, now); err != nil {
		return refused(err)
	}

	// WIR-021 associates the old state with a digest, not the claimed time
	// or the local name of a record. The exercise supplies the sequence.
	if noted, ok := c["noted"].(M); ok {
		seq, err := strconv.Atoi(s(noted["identity_sequence"]))
		if err != nil || seq < 0 {
			return M{"error": w.Malformed}
		}
		digest, err := w.RecordDigest(e.recs[s(noted["record"])].(M))
		if err != nil {
			return refused(err)
		}
		if digest == r.Digest() && seq >= len(st.EvidenceOf(w.SignerOf(r)).IdentityRecords) {
			return M{"error": w.BindingMismatch}
		}
		st.Recorded[digest] = w.Seen{At: now, Sequence: seq}
	}
	if _, noted := st.Recorded[r.Digest()]; !noted {
		signer := w.SignerOf(r)
		if missing, ok := pending[signer]; ok {
			cur := st.Current(signer)
			if cur == nil || higherSequence(missing.sequence, cur.Str("sequence")) {
				return M{"error": missing.code}
			}
		}
	}
	_, err = st.VerifyRecord(r, now)
	return accepted(err)
}
