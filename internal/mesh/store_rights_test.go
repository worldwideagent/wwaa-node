package mesh

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// TestExpiredDelegationStillReturnedAsEvidenceForSlotlessRecord checks MSH-007 and MSH-022:
// a record without a slot stays valid after its delegation expires, and Find still
// returns the expired delegation in evidence even after Expire and unrelated revocations.
func TestExpiredDelegationStillReturnedAsEvidenceForSlotlessRecord(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	p := newPerson(t, "slotless-ev")
	p.d1["expires_at"] = wwap.FormatInstant(testStart.Add(9 * day))
	signWith(t, p.d1, p.keys[0])
	subj := nameFor("subject-1")
	n := signWith(t, notice(p.id, subj, "note", testStart), p.work)

	wantResult(t, "notice", putOne(h, n, p.evidence(true), testStart), "kept", "")

	after := testStart.Add(10 * day)
	h.Expire(after)

	q, err := wwap.CheckRecord(obj{
		"type": "wwap.find", "version": int64(1), "issuer": nil, "audience": nil,
		"mesh": "public", "region": OfKey(KeyOf("object", subj)).String(),
		"types": []any{"wwap.notice"}, "after": nil, "limit": int64(10),
		"bytes": int64(262144), "wait": int64(0), "sign": false,
		"nonce": "find1", "issued_at": wwap.FormatInstant(after),
	}, "wwap.find")
	if err != nil {
		t.Fatal(err)
	}
	_, with, ev, err := h.Find(q, "", nil, true, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(with) != 1 {
		t.Fatalf("got %d notices after delegation expired, want 1", len(with))
	}
	if dels := ev["delegations"].([]any); len(dels) != 1 {
		t.Fatalf("got %d delegations in evidence for slotless notice, want 1", len(dels))
	}

	rvOther := signWith(t, obj{
		"type": "wwap.revocation", "version": int64(1),
		"identity": p.id, "identity_sequence": "0",
		"delegation_ids": []any{"unrelated-d2"},
		"effective_at":   wwap.FormatInstant(after), "reason": "stolen",
	}, p.keys[0])
	h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{rvOther}}, "", after)
	if _, ok := h.Get(digestOf(t, n)); !ok {
		t.Fatal("unrelated revocation removed still-valid slotless notice")
	}
}

// TestRememberedRevocationSurvivesIdentityDrop checks WIR-021 and MSH-039:
// a dropped revocation still stops its revoked delegation after the identity record
// expires after 90 days idle.
func TestRememberedRevocationSurvivesIdentityDrop(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	p := newPerson(t, "rem-rev")
	p.d1["expires_at"] = wwap.FormatInstant(testStart.Add(300 * day))
	signWith(t, p.d1, p.keys[0])

	rv := p.revoke(t, wwap.FormatInstant(testStart))
	wantResult(t, "rv", putOne(h, rv, p.evidence(false), testStart), "kept", "")
	if err := h.Drop(digestOf(t, rv)); err != nil {
		t.Fatal(err)
	}

	later := testStart.Add(91 * day)
	h.Expire(later)

	l2 := signWith(t, plainListing(p.id, "two", "/ops/cryo", holdNode, later), p.work)
	wantResult(t, "revoked working key", putOne(h, l2, p.evidence(true), later), "refused", wwap.NotAuthorized)
}

// TestDropFlushesJournalDurably checks WIR-021 and MSH-039: a dropped record
// stays dropped after an abrupt restart without Close.
func TestDropFlushesJournalDurably(t *testing.T) {
	dir := t.TempDir()
	open := func() *Holder {
		h, err := OpenHolder(dir, holdNode, "public", wwap.Policy{}, rand.New(rand.NewPCG(1, 2)))
		if err != nil {
			t.Fatal(err)
		}
		h.Now, h.SyncEvery = true, -1
		return h
	}
	h := open()
	defer h.Close()

	p := newPerson(t, "drop-flush")
	rv := p.revoke(t, wwap.FormatInstant(testStart))
	wantResult(t, "rv", putOne(h, rv, p.evidence(false), testStart), "kept", "")
	rvName := digestOf(t, rv)
	if err := h.Drop(rvName); err != nil {
		t.Fatal(err)
	}

	// Reopen directly from disk without calling h.Close().
	h2 := open()
	defer h2.Close()
	if _, ok := h2.Get(rvName); ok {
		t.Fatal("dropped revocation reappeared after crash")
	}
}

// TestReofferedAndRedroppedRevocationNotDuplicated checks MSH-021, MSH-039 and WIR-021:
// re-offering and dropping the same revocation does not duplicate remembered entries,
// and remembered revocations expire after 400 days.
func TestReofferedAndRedroppedRevocationNotDuplicated(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	h.Limits.Marks = 3

	p := newPerson(t, "dup-rem")
	rv := p.revoke(t, wwap.FormatInstant(testStart))
	rvName := digestOf(t, rv)
	for i := range 5 {
		wantResult(t, "reoffer", putOne(h, rv, p.evidence(false), testStart), "kept", "")
		if err := h.Drop(rvName); err != nil {
			t.Fatalf("round %d drop: %v", i, err)
		}
	}
	if h.remembered != 1 {
		t.Fatalf("remembered = %d, want 1", h.remembered)
	}
	h.Expire(testStart.Add(keepRevocation + day))
	if h.remembered != 0 {
		t.Fatalf("remembered after 400 days = %d, want 0", h.remembered)
	}
}

// TestJournalRestartPreservesListingWithRecordAndObjectFacts checks MSH-010, MSH-061 and MSH-037:
// valid listings whose facts include keys named "record" or "object" survive journal restart intact.
func TestJournalRestartPreservesListingWithRecordAndObjectFacts(t *testing.T) {
	dir := t.TempDir()
	open := func() *Holder {
		h, err := OpenHolder(dir, holdNode, "public", wwap.Policy{}, rand.New(rand.NewPCG(1, 2)))
		if err != nil {
			t.Fatal(err)
		}
		h.Now, h.SyncEvery = true, -1
		return h
	}
	h := open()

	p := newPerson(t, "fact-record")
	l1 := plainListing(p.id, "one", "/ops/cryo", holdNode, testStart)
	l1["facts"] = obj{"a": int64(1), "record": int64(1)}
	signWith(t, l1, p.keys[0])
	l2 := plainListing(p.id, "two", "/ops/cryo", holdNode, testStart)
	l2["facts"] = obj{"a": int64(1), "object": "hello"}
	signWith(t, l2, p.keys[0])

	wantResult(t, "l1", putOne(h, l1, p.evidence(false), testStart), "kept", "")
	wantResult(t, "l2", putOne(h, l2, p.evidence(false), testStart), "kept", "")
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}

	h2 := open()
	defer h2.Close()
	if h2.Damaged != 0 {
		t.Fatalf("Damaged = %d after restart, want 0", h2.Damaged)
	}
	if _, ok := h2.Get(digestOf(t, l1)); !ok {
		t.Fatal("listing with fact \"record\" was lost on restart")
	}
	if _, ok := h2.Get(digestOf(t, l2)); !ok {
		t.Fatal("listing with fact \"object\" was lost on restart")
	}
}

// TestLearnDoesNotForgetRevocationWhenStoreFull checks WIR-021: a verified revocation
// received in Put.Evidence while the store is at its record limit is remembered durably.
func TestLearnDoesNotForgetRevocationWhenStoreFull(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	p := newPerson(t, "learn-full")
	l1 := signWith(t, plainListing(p.id, "one", "/ops/cryo", holdNode, testStart), p.work)
	wantResult(t, "l1", h.Offer(Put{Evidence: p.evidence(true), Records: []map[string]any{l1}}, "g1", testStart)[0], "kept", "")

	// Fill record limit (3: identity, d1, l1) so keepEvidence fails with BUSY.
	h.Limits.Records = 3

	rv := p.revoke(t, wwap.FormatInstant(testStart))
	evWithRev := p.evidence(true)
	evWithRev["revocations"] = []any{rv}
	l2 := signWith(t, plainListing(p.id, "two", "/ops/cryo", holdNode, testStart.Add(time.Minute)), p.work)
	wantResult(t, "l2 with rv", h.Offer(Put{Evidence: evWithRev, Records: []map[string]any{l2}}, "g2", testStart.Add(time.Minute))[0], "refused", wwap.NotAuthorized)

	// Free room and re-offer l2 without rv: the holder must still remember rv.
	h.Limits.Records = 100
	wantResult(t, "l2 without rv", h.Offer(Put{Evidence: p.evidence(true), Records: []map[string]any{l2}}, "g2", testStart.Add(2*time.Minute))[0], "refused", wwap.NotAuthorized)
}
