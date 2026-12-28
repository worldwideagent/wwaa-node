package mesh

import (
	"net/netip"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// TestListedRefused: a holder does not keep a node that does not want to be found,
// a withdrawal still has listed true, and near does not name an unlisted contact (MSH-008).
func TestListedRefused(t *testing.T) {
	h := openWide(t)
	hidden := plainNode(nameFor("hidden"), "https://192.0.2.8:8443", testStart)
	hidden["listed"] = false
	got := h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{formSigned(hidden, "AAAA")}}, "192.0.0.0/16", testStart)
	wantResult(t, "unlisted", got[0], "refused", wwap.NotWanted)

	gone := plainNode(nameFor("gone"), "https://192.0.2.9:8443", testStart)
	gone["withdrawn"], gone["at"], gone["region"], gone["listed"] = true, []any{}, nil, false
	if _, err := wwap.CheckRecord(formSigned(gone, "AAAA"), "wwap.node"); wwap.CodeOf(err) != wwap.BindingMismatch {
		t.Fatalf("a withdrawal with listed false: %v", err)
	}
	gone["listed"] = true
	if _, err := wwap.CheckRecord(formSigned(gone, "AAAA"), "wwap.node"); err != nil {
		t.Fatal(err)
	}

	table, now := NewTable("self", "public", nil, netRnd()), netAt(0)
	show := netProof(netPeer("shown", 1, 1, nil))
	hide := netProof(netPeer("hidden", 2, 1, nil))
	hide.Unlisted = true
	table.Proven(show, now)
	table.Proven(hide, now)
	var ids []string
	for _, p := range table.Near(nil, now) {
		ids = append(ids, p.ID)
	}
	if len(ids) != 1 || ids[0] != "shown" {
		t.Fatalf("near %v", ids)
	}
}

// TestFoundRegion: the answer names the region of the node, and the asker refuses covers
// when that region does not contain the question, except for listings alone (MSH-019).
func TestFoundRegion(t *testing.T) {
	h := openWide(t)
	q := searchFor(t, "/0", []any{"wwap.node"}, 8, testStart)
	found, _, _, err := h.Find(q, "", nil, true, testStart)
	if err != nil {
		t.Fatal(err)
	}
	if found["region"] != "/0" {
		t.Fatalf("region %v", found["region"])
	}
	if _, err := wwap.CheckRecord(found, "wwap.found"); err != nil {
		t.Fatal(err)
	}
	w, err := questionOf(q)
	if err != nil {
		t.Fatal(err)
	}
	f, err := wwap.CheckRecord(found, "wwap.found")
	if err != nil {
		t.Fatal(err)
	}
	if err := fits(q, &w, f, h.self); err != nil {
		t.Fatal(err)
	}
	f.Obj["region"] = "8/4"
	if wwap.CodeOf(fits(q, &w, f, h.self)) != wwap.BindingMismatch {
		t.Fatal("covers with a region that does not contain the question")
	}
	lq := searchFor(t, "8/4", []any{"wwap.listing"}, 8, testStart)
	lw, err := questionOf(lq)
	if err != nil {
		t.Fatal(err)
	}
	f.Obj["query"] = lq.Digest()
	mark, err := fingerprint(lq)
	if err != nil {
		t.Fatal(err)
	}
	f.Obj["next"] = "order.0." + mark
	if err := fits(lq, &lw, f, h.self); err != nil {
		t.Fatalf("listings alone: %v", err)
	}
}

// TestTakeUsesAnswerRegion: after an answer, the region in it replaces the one that was named (MSH-033).
func TestTakeUsesAnswerRegion(t *testing.T) {
	named, err := ParseRegion("8/4")
	if err != nil {
		t.Fatal(err)
	}
	wide, err := ParseRegion("/0")
	if err != nil {
		t.Fatal(err)
	}
	start := func() *Lookup {
		c := Contact{ID: "n1", At: []Address{{"https", "https://192.0.2.1:8443"}}, Region: &named,
			Used: Address{"https", "https://192.0.2.1:8443"}, IP: netip.MustParseAddr("192.0.2.1"), Group: "g"}
		l := NewLookup("self", wide, []Contact{c}, 0, Goal{})
		if _, ok := l.Next(); !ok {
			t.Fatal("no node to ask")
		}
		return l
	}
	l := start()
	l.Take("n1", false, &wide, nil, 0, 0)
	if l.asked["n1"].Region == nil || *l.asked["n1"].Region != wide {
		t.Fatalf("region after the answer: %v", l.asked["n1"].Region)
	}
	l = start()
	l.Take("n1", false, nil, nil, 0, 0)
	if l.asked["n1"].Region != nil {
		t.Fatal("an answer with no region kept the named one")
	}
	l = start()
	l.Answer("n1", false, nil, nil, 0, 0)
	if l.asked["n1"].Region == nil || *l.asked["n1"].Region != named {
		t.Fatal("Answer with no region still means the named one")
	}
}

// TestPutCount: a put counts 1 to 16 objects, and the consents of a book in that put do not count (MSH-021, MSH-044).
func TestPutCount(t *testing.T) {
	book := map[string]any{"type": "wwap.book", "version": int64(1)}
	digest, err := wwap.RecordDigest(book)
	if err != nil {
		t.Fatal(err)
	}
	consent := map[string]any{"type": "wwap.book-consent", "version": int64(1), "book_record": digest}
	card := map[string]any{"type": "wwap.card", "version": int64(1)}
	body := func(records []any, objects []any) map[string]any {
		return map[string]any{"evidence": map[string]any{"identity_records": []any{}, "delegations": []any{}, "revocations": []any{}},
			"records": records, "objects": objects, "receipt": false}
	}
	copies := func(n int, r map[string]any) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = r
		}
		return out
	}
	objs := make([]any, 16)
	for i := range objs {
		objs[i] = "AA"
	}
	if err := CheckBody("put", body(nil, objs)); err != nil {
		t.Fatal(err)
	}
	if wwap.CodeOf(CheckBody("put", body(copies(1, card), objs))) != wwap.Malformed {
		t.Fatal("one record and 16 objects")
	}
	if wwap.CodeOf(CheckBody("put", body(copies(17, card), nil))) != wwap.Malformed {
		t.Fatal("17 records")
	}
	with := append([]any{book}, copies(17, consent)...)
	if err := CheckBody("put", body(with, nil)); err != nil {
		t.Fatal(err)
	}
	if wwap.CodeOf(CheckBody("put", body(with, objs))) != wwap.Malformed {
		t.Fatal("the book, its consents and 16 objects")
	}
	bare := append([]any{card}, copies(16, consent)...)
	if wwap.CodeOf(CheckBody("put", body(bare, nil))) != wwap.Malformed {
		t.Fatal("consents whose book is not in the put")
	}
	// Exactly 80 records of term evidence beside 16 counted objects.
	for _, statement := range []string{"stop", "rescue"} {
		cosign := map[string]any{"type": "wwap.cosign", "version": int64(1), "statement": statement, "subject": digest}
		mixed := append([]any{book}, copies(15, card)...)
		mixed = append(mixed, copies(40, consent)...)
		mixed = append(mixed, copies(40, cosign)...)
		if err := CheckBody("put", body(mixed, nil)); err != nil {
			t.Fatal(err)
		}
		mixed[1] = consent
		if wwap.CodeOf(CheckBody("put", body(mixed, nil))) != wwap.Malformed {
			t.Fatal("81 records of term evidence")
		}
		mixed[1] = card
		cosign["subject"] = wwap.RawDigest([]byte("a different book"))
		if wwap.CodeOf(CheckBody("put", body(mixed, nil))) != wwap.Malformed {
			t.Fatal("statement about an absent book")
		}
		cosign["subject"], cosign["statement"] = digest, "cover"
		if wwap.CodeOf(CheckBody("put", body(mixed, nil))) != wwap.Malformed {
			t.Fatal("unrelated statement")
		}
	}
	recs := []map[string]any{book}
	for range 20 {
		recs = append(recs, consent)
	}
	puts, err := FillPuts(recs, nil, nil)
	if err != nil || len(puts) != 1 || len(puts[0].Records) != 21 {
		t.Fatalf("%d frames, %v", len(puts), err)
	}
	if _, err := PutFrame(Put{Records: recs[:18]}); err != nil {
		t.Fatal(err)
	}
	var ordinary []map[string]any
	for range 17 {
		ordinary = append(ordinary, card)
	}
	if wwap.CodeOf(func() error { _, err := PutFrame(Put{Records: ordinary}); return err }()) != wwap.Malformed {
		t.Fatal("a frame of 17 ordinary records")
	}
	one := map[string]any{"name": wwap.RawDigest([]byte{1}), "status": "kept", "code": nil, "known": nil}
	results := make([]any, 96)
	for i := range results {
		results[i] = one
	}
	reply := map[string]any{"results": results, "held": nil, "evidence": map[string]any{"identity_records": []any{}, "delegations": []any{}, "revocations": []any{}}}
	if err := CheckBody("put-reply", reply); err != nil {
		t.Fatal(err)
	}
	results = append(results, one)
	reply["results"] = results
	if wwap.CodeOf(CheckBody("put-reply", reply)) != wwap.Malformed {
		t.Fatal("97 results")
	}
}
