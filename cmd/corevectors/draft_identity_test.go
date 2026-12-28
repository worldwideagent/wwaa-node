package main

import (
	"bytes"
	"maps"
	"strings"
	"testing"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestDraftDigestIsScopedAndNamed(t *testing.T) {
	obj := M{"type": "wwap.lookup", "version": int64(1), "nonce": "go"}
	c := M{"record": obj, "algorithm": draftTestAlgorithm}
	if got := draftDigests(env{}, c).(M); got["error"] != w.UnsupportedSuite {
		t.Fatal(got)
	}
	c["algorithms"] = []any{w.DigestName, draftTestAlgorithm}
	second := s(draftDigests(env{}, c).(M)["digest"])
	standard := must(w.RecordDigest(obj))
	if !strings.HasPrefix(second, draftTestAlgorithm+":") || strings.TrimPrefix(second, "test-") == standard {
		t.Fatal("algorithm was not included in the digest input")
	}
	obj["signatures"] = []any{}
	if draftDigest(obj, draftTestAlgorithm) != second {
		t.Fatal("signatures changed the name")
	}
	if got := groups["core/digests"](env{}, c).(M); got["digest"] != standard {
		t.Fatal("changed bundled edition")
	}
}

func TestDraftIdentityHistory(t *testing.T) {
	seed := bytes.Repeat([]byte{53}, 16)
	key := w.NewSlhKey("slh-dsa-shake-128f", seed, seed, seed)
	keys := []any{key.KeyObject()}
	next := M{"keys_digest": must(w.KeySetDigest(keys, 1)), "threshold": int64(1)}
	sign := func(record M) M {
		t.Helper()
		if err := w.SignWith(key)(record); err != nil {
			t.Fatal(err)
		}
		return record
	}
	first := sign(M{"type": "wwap.identity", "version": int64(1), "sequence": "0", "identity": nil, "previous": nil,
		"keys": keys, "threshold": int64(1), "next": next, "issued_at": "2026-12-01T00:00:00Z", "nonce": "start"})
	name := must(w.RecordDigest(first))
	change := sign(M{"type": "wwap.identity", "version": int64(1), "sequence": "1", "identity": name, "previous": name,
		"keys": keys, "threshold": int64(1), "next": next, "issued_at": "2026-12-02T00:00:00Z", "nonce": "switch",
		"extensions": M{w.ExtRehash: M{"algorithm": draftTestAlgorithm, "digests": []any{draftDigest(first, draftTestAlgorithm)}}}})
	successor := sign(M{"type": "wwap.identity", "version": int64(1), "sequence": "2", "identity": name,
		"previous": draftDigest(change, draftTestAlgorithm), "keys": keys, "threshold": int64(1), "next": nil,
		"issued_at": "2026-12-03T00:00:00Z", "nonce": "finish"})

	e := env{recs: M{"one": first, "two": change, "copy": maps.Clone(change), "three": successor}}
	c := M{"identity_records": []any{"one", "two", "three"}, "algorithms": []any{w.DigestName, draftTestAlgorithm},
		"retired": []any{w.DigestName}, "recorded": []any{"copy"}}
	if got := draftIdentities(e, c).(M); got["error"] != w.UnsupportedSuite {
		t.Fatal(got)
	}
	c["recorded"] = []any{"copy", "three"}
	if got := draftIdentities(e, c).(M); got["identity"] != name || got["sequence"] != "2" {
		t.Fatal(got)
	}
	// Verify the unchanged bytes through the standard signature verifier.
	successor["nonce"] = "different"
	if got := draftIdentities(e, c).(M); got["error"] != w.SignatureInvalid {
		t.Fatal(got)
	}
	successor["nonce"] = "finish"

	// An unknown version keeps only the stable fields. It needs a good
	// predecessor threshold even though its new keys cannot be interpreted.
	future := sign(M{"type": "wwap.identity", "version": int64(9), "sequence": "1", "identity": name, "previous": name})
	e.recs["future"] = future
	now := at("2026-12-22T10:00:00Z")
	st := w.NewStore(w.Policy{})
	if err := st.Merge(&w.Evidence{IdentityRecords: []*w.Record{e.ok("one", "wwap.identity")}}, now); err != nil {
		t.Fatal(err)
	}
	seen := M{"seen": []any{"future"}}
	if blocked := draftChanges(st, e, seen, now); blocked[name].code != w.UnsupportedRecord {
		t.Fatal(blocked)
	}
	future["previous"] = w.RawDigest(nil)
	if blocked := draftChanges(st, e, seen, now); len(blocked) > 0 {
		t.Fatal(blocked)
	}
}

func TestDraftEvidenceOrder(t *testing.T) {
	record := func(seq, text string) *w.Record {
		return w.Bare("wwap.identity", M{"identity": "name", "sequence": seq, "nonce": text})
	}
	a, b, c := record("9", "a"), record("10", "b"), record("10", "c")
	check := func(records ...*w.Record) string {
		return w.CodeOf(draftEvidenceOrder(&w.Evidence{IdentityRecords: records}))
	}
	if check(a, b, c) != "" || check(b, a) != w.Malformed || check(b, b.WithSignatures([]any{})) != w.Malformed {
		t.Fatal("expected numeric sequence order, fork allowed, repeated digest refused")
	}
}
