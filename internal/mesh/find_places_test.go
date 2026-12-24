package mesh

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func signedFindFrom(t testing.TB, issuer, audience, nonce string, issued time.Time) *wwap.Record {
	t.Helper()
	q, err := wwap.CheckRecord(obj{
		"type": "wwap.find", "version": int64(1),
		"issuer": issuer, "audience": audience,
		"mesh": "public", "region": "/0", "types": []any{},
		"after": nil, "limit": int64(1), "bytes": int64(0),
		"wait": int64(0), "sign": false,
		"nonce": nonce, "issued_at": wwap.FormatInstant(issued),
		"signatures": carrySignature(),
	}, "wwap.find")
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// TestFindSignedQuestionProviderTimeFlushAndNonceWindow checks MSH-018 and WIR-038:
// NOT_CURRENT carries provider_time, recorded nonces are flushed before Find returns,
// a nonce stays remembered for at least 300 s after receipt, asker must match issuer,
// and Expire prunes expired nonces.
func TestFindSignedQuestionProviderTimeFlushAndNonceWindow(t *testing.T) {
	dir := t.TempDir()
	asker := nameFor("asker")
	open := func() *Holder {
		h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2)))
		if err != nil {
			t.Fatal(err)
		}
		h.Now, h.SyncEvery = true, -1
		return h
	}
	h := open()

	// Out-of-window issued_at returns NOT_CURRENT with provider_time.
	_, _, _, err := h.Find(signedFindFrom(t, asker, holdNode, "old1", testStart.Add(-10*time.Minute)), asker, nil, true, testStart)
	if wwap.CodeOf(err) != wwap.NotCurrent {
		t.Fatalf("got %v, want NOT_CURRENT", err)
	}
	if p := wwap.Problem(err, 0); p["provider_time"] == nil {
		t.Errorf("NOT_CURRENT from Find lacks provider_time: %v", p)
	}

	// Mismatched asker is refused.
	if _, _, _, err := h.Find(signedFindFrom(t, asker, holdNode, "wrong-asker", testStart), "", nil, true, testStart); wwap.CodeOf(err) != wwap.NotAuthorized {
		t.Fatalf("wrong asker: got %v, want NOT_AUTHORIZED", err)
	}

	// Recorded nonce survives a crash without Close.
	q1 := signedFindFrom(t, asker, holdNode, "persist1", testStart)
	if _, _, _, err := h.Find(q1, asker, nil, true, testStart); err != nil {
		t.Fatal(err)
	}
	hCrash := open()
	defer hCrash.Close()
	if _, _, _, err := hCrash.Find(q1, asker, nil, true, testStart.Add(time.Minute)); wwap.CodeOf(err) != wwap.NotCurrent {
		t.Errorf("replayed nonce after crash: got %v, want NOT_CURRENT", err)
	} else if p := wwap.Problem(err, 0); p["provider_time"] == nil {
		t.Errorf("replayed nonce NOT_CURRENT lacks provider_time: %v", p)
	}

	// Nonce from issued_at = now - 299 s is still rejected 2 s later.
	q2 := signedFindFrom(t, asker, holdNode, "window1", testStart.Add(-299*time.Second))
	if _, _, _, err := h.Find(q2, asker, nil, true, testStart); err != nil {
		t.Fatal(err)
	}
	q2Again := signedFindFrom(t, asker, holdNode, "window1", testStart.Add(2*time.Second))
	if _, _, _, err := h.Find(q2Again, asker, nil, true, testStart.Add(2*time.Second)); wwap.CodeOf(err) != wwap.NotCurrent {
		t.Errorf("nonce reused 2 s later was accepted: err=%v", err)
	}

	// Expire prunes expired nonces.
	h.Expire(testStart.Add(15 * time.Minute))
	if len(h.nonces) != 0 || len(h.issuerNonces) != 0 {
		t.Fatalf("Expire left %d nonces and %d issuer counts", len(h.nonces), len(h.issuerNonces))
	}
	_ = h.Close()
}

// TestFindSignedQuestionPerIssuerNonceCap checks MSH-023: one caller cannot fill
// all nonce places and lock out another caller.
func TestFindSignedQuestionPerIssuerNonceCap(t *testing.T) {
	h := openTest(t, countAsChecked)
	flood := nameFor("flood-asker")
	other := nameFor("honest-asker")
	for i := range issuerNoncePlaces {
		q := signedFindFrom(t, flood, holdNode, "n"+strconv.Itoa(i), testStart)
		if _, _, _, err := h.Find(q, flood, nil, true, testStart); err != nil {
			t.Fatalf("nonce %d: %v", i, err)
		}
	}
	qOver := signedFindFrom(t, flood, holdNode, "over", testStart)
	if _, _, _, err := h.Find(qOver, flood, nil, true, testStart); wwap.CodeOf(err) != wwap.Busy {
		t.Fatalf("over per-issuer cap: got %v, want BUSY", err)
	}
	qOther := signedFindFrom(t, other, holdNode, "ok", testStart)
	if _, _, _, err := h.Find(qOther, other, nil, true, testStart); err != nil {
		t.Fatalf("other caller blocked by flood: %v", err)
	}
}

func makeKnownNotice(t *testing.T, h *Holder, label, subj, reason string, at time.Time) obj {
	t.Helper()
	id := nameFor(label)
	if !h.knows(id) {
		know(t, h, id, 0)
	}
	n := notice(id, subj, reason, at)
	n["signatures"] = carrySignature()
	return n
}

// TestFullKeyFairnessDoesNotCapMinorityGroupAtOneEighth checks MSH-039: when a key
// is full with 896 records from g1 and 128 from g2, a 129th from g2 evicts one from g1.
func TestFullKeyFairnessDoesNotCapMinorityGroupAtOneEighth(t *testing.T) {
	h := openWide(t)
	h.Limits.Records = 100000
	h.Limits.Keys = 400000
	h.Limits.Marks = 100000

	subj := nameFor("shared-subject")
	at := testStart
	for i := range 56 { // 56 * 16 = 896 from g1
		for j := range 16 {
			at = at.Add(time.Millisecond)
			n := makeKnownNotice(t, h, fmt.Sprintf("iss-%d", i), subj, fmt.Sprintf("r-%d-%d", i, j), at)
			wantResult(t, "g1", h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{n}}, "g1", at)[0], "kept", "")
		}
	}
	for i := 56; i < 64; i++ { // 8 * 16 = 128 from g2
		for j := range 16 {
			at = at.Add(time.Millisecond)
			n := makeKnownNotice(t, h, fmt.Sprintf("iss-%d", i), subj, fmt.Sprintf("r-%d-%d", i, j), at)
			wantResult(t, "g2", h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{n}}, "g2", at)[0], "kept", "")
		}
	}

	at = at.Add(time.Millisecond)
	objKey := ListKey{Kind: "object", Value: subj}
	n := makeKnownNotice(t, h, "iss-64", subj, "r-64-0", at)
	r := h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{n}}, "g2", at)[0]
	listed := false
	for _, rec := range h.Records(at) {
		if rec.Name == r.Name {
			for _, k := range rec.Keys {
				if k == objKey {
					listed = true
				}
			}
		}
	}
	if !listed {
		t.Fatalf("minority group g2 was denied a place under the full object key (status=%s)", r.Status)
	}
}

// TestFullKeyCountsCopiesFromOtherGroups checks MSH-039: copies offered by another
// address group are recorded so a record brought by several groups counts for the
// group with the fewest.
func TestFullKeyCountsCopiesFromOtherGroups(t *testing.T) {
	h := openWide(t)
	h.Limits.Records = 100000
	h.Limits.Keys = 400000
	h.Limits.Marks = 100000

	subj := nameFor("copy-subject")
	at := testStart
	var g1Recs []obj
	g1Names, g2Names := map[string]bool{}, map[string]bool{}

	for i := range 38 { // 38 * 16 = 608 from g1
		for j := range 16 {
			at = at.Add(time.Millisecond)
			n := makeKnownNotice(t, h, fmt.Sprintf("cp-%d", i), subj, fmt.Sprintf("r-%d-%d", i, j), at)
			r := h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{n}}, "g1", at)[0]
			wantResult(t, "g1", r, "kept", "")
			g1Recs = append(g1Recs, n)
			g1Names[r.Name] = true
		}
	}
	for i := 38; i < 64; i++ { // 26 * 16 = 416 from g2
		for j := range 16 {
			at = at.Add(time.Millisecond)
			n := makeKnownNotice(t, h, fmt.Sprintf("cp-%d", i), subj, fmt.Sprintf("r-%d-%d", i, j), at)
			r := h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{n}}, "g2", at)[0]
			wantResult(t, "g2", r, "kept", "")
			g2Names[r.Name] = true
		}
	}

	// g3..g6 offer copies of 400 of g1's records (100 each), leaving g1 with 208 vs g2's 416.
	for k := range 400 {
		grp := fmt.Sprintf("g%d", 3+k/100)
		at = at.Add(time.Millisecond)
		wantResult(t, "copy", h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{g1Recs[k]}}, grp, at)[0], "known", "")
	}

	at = at.Add(time.Millisecond)
	newRec := makeKnownNotice(t, h, "cp-64", subj, "r-64-0", at)
	wantResult(t, "g7", h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{newRec}}, "g7", at)[0], "kept", "")

	objKey := ListKey{Kind: "object", Value: subj}
	g1Left, g2Left := 0, 0
	for _, r := range h.Records(at) {
		if r.Type != "wwap.notice" {
			continue
		}
		underObj := false
		for _, k := range r.Keys {
			if k == objKey {
				underObj = true
			}
		}
		if !underObj {
			continue
		}
		if g1Names[r.Name] {
			g1Left++
		}
		if g2Names[r.Name] {
			g2Left++
		}
	}
	if g1Left != 608 || g2Left != 415 {
		t.Fatalf("g1Left=%d (want 608), g2Left=%d (want 415)", g1Left, g2Left)
	}
}

// TestContradictionCountsAsOneTowardKeyLimit checks MSH-039 and MSH-006:
// a contradiction counts as one slot toward the 1,024 key limit and both records
// leave together if evicted; locally fetched records do not cause newcomers to be rejected.
func TestContradictionCountsAsOneTowardKeyLimit(t *testing.T) {
	h := openWide(t)
	h.Limits.Records = 100000
	h.Limits.Keys = 400000
	h.Limits.Marks = 100000

	sharedObj := nameFor("shared-book")
	offerHeld := func(issuerIdx int, rev int64, root string, group string, at time.Time) Result {
		id := nameFor("held-" + strconv.Itoa(issuerIdx))
		if !h.knows(id) {
			know(t, h, id, 0)
		}
		r := obj{
			"type": "wwap.held", "version": int64(1), "issuer": id,
			"revision": strconv.FormatInt(rev, 10),
			"of":       obj{"kind": "book", "name": sharedObj},
			"root":     root, "count": "1", "size": nil,
			"from": "0", "to": "1", "state": "held", "withdrawn": false,
			"issued_at":  wwap.FormatInstant(at),
			"expires_at": wwap.FormatInstant(at.Add(90 * day)),
			"signatures": carrySignature(),
		}
		return h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{r}}, group, at)[0]
	}

	at := testStart
	rootA := nameFor("rootA")
	rootB := nameFor("rootB")
	for i := range 1023 {
		at = at.Add(time.Millisecond)
		wantResult(t, "slot", offerHeld(i, testStart.Unix(), rootA, fmt.Sprintf("grp-%d", i%32), at), "kept", "")
	}
	at = at.Add(time.Millisecond)
	wantResult(t, "contradiction", offerHeld(0, testStart.Unix(), rootB, "grp-0", at), "refused", wwap.NotCurrent)

	at = at.Add(time.Millisecond)
	wantResult(t, "slot 1023", offerHeld(1023, testStart.Unix(), rootA, "grp-new", at), "kept", "")
	heldCount := 0
	for _, r := range h.Records(at) {
		if r.Type == "wwap.held" {
			heldCount++
		}
	}
	if heldCount != 1025 {
		t.Fatalf("heldCount = %d, want 1025 (1024 slots + 1 twin)", heldCount)
	}

	// Verify eviction keeps contradictions intact and unattributed records do not block newcomers.
	h2 := openTest(t, countAsChecked)
	h2.keyPlaces = 2
	k := ListKey{Kind: "object", Value: "k"}
	itemAt := func(name, slot string, pos uint64, group string) *item {
		return &item{Name: name, Type: "wwap.held", Slot: slot, Issuer: name, Keys: []ListKey{k}, Pos: pos,
			Since: testStart.Add(time.Duration(pos) * time.Second), Offered: testStart, Right: wwap.Forever,
			From: group, Brought: groupsFrom(group)}
	}
	h2.drawn = func(slot string) uint64 { return map[string]uint64{"s1": 1, "s2": 100, "s3": 2}[slot] }
	h2.insert(itemAt("s1", "s1", 1, ""))
	h2.insert(itemAt("s2a", "s2", 2, ""))
	h2.insert(itemAt("s2b", "s2", 3, ""))
	newcomer := itemAt("s3", "s3", 4, "g1")
	losers, ok := h2.placeAt(newcomer, nil, k, testStart.Add(4*time.Second))
	if !ok {
		t.Fatal("newcomer from g1 was rejected when existing records had no group")
	}
	if len(losers) != 2 || losers[0].Slot != "s2" || losers[1].Slot != "s2" {
		t.Fatalf("contradiction was split on eviction: got %d losers", len(losers))
	}
}
