package main

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestDraftListConfirmsTheSameRevocation(t *testing.T) {
	e := draftInputs(t, "lists")
	list := maps.Clone(e.recs["open-list"].(M))
	e.recs["page"] = list
	c := M{"list": "page", "question": "open-10:02", "identity_sequence": "0", "revocations": []any{"revocation-at-10:01"}}
	revoked := e.recs["revocation-at-10:01"].(M)
	other := draftDigest(revoked, draftTestAlgorithm)
	first := draftDigest(revoked, w.DigestName)
	list["revocations"] = []any{other}
	if got := draftLists(e, c).(M); got["error"] != w.UnsupportedSuite {
		t.Fatalf("the test name was not enabled: %v", got)
	}
	c["algorithms"] = []any{w.DigestName, draftTestAlgorithm}
	for _, test := range []struct {
		names []any
		want  M
	}{
		{[]any{other}, M{"change_applied": true, "ask_after": nil}},
		{[]any{first, other}, M{"change_applied": true, "ask_after": nil}},
		{[]any{draftDigest(e.recs["revocation"].(M), draftTestAlgorithm)}, M{"change_applied": false, "ask_after": nil}},
		{[]any{draftTestAlgorithm + first[len(w.DigestName):]}, M{"change_applied": false, "ask_after": nil}},
		{[]any{other, first}, M{"error": w.Malformed}},
		{[]any{other, other}, M{"error": w.Malformed}},
		{[]any{draftTestAlgorithm + ":123"}, M{"error": w.Malformed}},
	} {
		list["revocations"] = test.names
		before := draftDigest(list, w.DigestName)
		if got := draftLists(e, c); !reflect.DeepEqual(got, test.want) {
			t.Errorf("revocations %v: got %v, want %v", test.names, got, test.want)
		}
		if draftDigest(e.recs["page"].(M), w.DigestName) != before {
			t.Fatal("comparison changed the input page")
		}
	}
}

func TestDraftCorrectionKeepsItsOriginalName(t *testing.T) {
	e := draftInputs(t, "set-aside")
	paid := e.recs["receipt"].(M)
	refund := maps.Clone(e.recs["receipt-2"].(M))
	refund["previous"] = draftDigest(paid, draftTestAlgorithm)
	e.recs["refund"] = refund
	c := M{"quote": "quote", "acceptance": "acceptance", "evidence": []any{"refund", "receipt"}}
	if _, err := draftReplyReader(e, c)("refund", "wwap.receipt"); w.CodeOf(err) != w.UnsupportedSuite {
		t.Fatalf("second name without the vector option: %v", err)
	}
	c["algorithms"] = []any{w.DigestName, draftTestAlgorithm}
	original := draftDigest(refund, w.DigestName)
	r, err := draftReplyReader(e, c)("refund", "wwap.receipt")
	if err != nil || r.Digest() != original || r.Str("previous") != draftDigest(paid, w.DigestName) {
		t.Fatalf("could not match the previous receipt: %v", err)
	}
	if draftDigest(refund, w.DigestName) != original {
		t.Fatal("the input changed")
	}
	want := M{"spent": "1500000", "held": "0", "free": "500000"}
	if got := draftSetAside(e, c); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// Replay the same signed records in every order. The caller must recheck
// corrections against a predecessor that arrives later (WIR-036, WIR-041).
func TestDraftReceiptOrder(t *testing.T) {
	e := draftInputs(t, "set-aside")
	for _, trial := range []struct {
		evidence          []any
		spent, held, free string
		mismatch          bool
	}{
		{[]any{"receipt-open", "receipt"}, "2000000", "0", "0", false},
		{[]any{"receipt-2-falls", "receipt"}, "2000000", "0", "0", true},
		{[]any{"receipt-2-rises", "receipt-nothing"}, "0", "0", "2000000", true},
		{[]any{"receipt", "receipt-2-of-another", "receipt-2"}, "1500000", "0", "500000", true},
		{[]any{"receipt-open", "receipt-half", "operation-refused"}, "0", "2000000", "0", false},
		{[]any{"operation-refused", "receipt", "receipt-open", "receipt-2"}, "0", "2000000", "0", false},
	} {
		want := M{"spent": trial.spent, "held": trial.held, "free": trial.free}
		if trial.mismatch {
			want["errors"] = []any{w.BindingMismatch}
		}
		order := trial.evidence
		var replay func(int)
		replay = func(start int) {
			if start == len(order) {
				got := draftSetAside(e, M{"quote": "quote", "acceptance": "acceptance", "evidence": order})
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%v: got %v, want %v", order, got, want)
				}
				return
			}
			for i := start; i < len(order); i++ {
				order[start], order[i] = order[i], order[start]
				replay(start + 1)
				order[start], order[i] = order[i], order[start]
			}
		}
		replay(0)
	}
}

func TestDraftQuoteNamesTheDeliveredOrder(t *testing.T) {
	order := M{"type": "wwap.order", "version": int64(1), "signatures": []any{},
		"goods": M{"digest": w.RawDigest([]byte("a")), "size": "1"}}
	ext := M{"order_digest": must(w.RecordDigest(order))}
	body := M{
		"record": M{"type": "wwap.quote", "version": int64(1), "signatures": []any{}, "extensions": M{w.ExtOrder: ext}},
		"with":   []any{order}, "objects": []any{"YQ"},
		"evidence": M{"identity_records": []any{}, "delegations": []any{}, "revocations": []any{}},
	}
	c := M{"operation": "quote", "reply": true, "body": body}
	if got := draftBodies(env{}, c).(M); got["body"] != "success" {
		t.Fatalf("matching order: %v", got)
	}
	order["order_id"] = "another"
	if got := draftBodies(env{}, c).(M); got["error"] != w.BindingMismatch {
		t.Fatalf("substituted order with identical goods: %v", got)
	}
	if got := groups["core/bodies"](env{}, c).(M); got["body"] != "success" {
		t.Fatalf("bundled edition changed: %v", got)
	}
}

func TestDraftPerPayeeCap(t *testing.T) {
	pay := func(name, n string) M { return M{"identity": name, "role": "source", "amount": n} }
	q := w.Bare("wwap.quote", M{"terms": M{"payees": []any{pay("a", "8"), pay("b", "3")}}})
	ans := w.Bare("wwap.answer", M{"extensions": M{w.ExtCharge: []any{"6", "2"}}})
	check := func(payees ...any) error {
		return w.CheckReceiptPayees(q, ans, w.Bare("wwap.receipt", M{"answer_digest": ans.Digest(), "payees": payees}))
	}
	// Before receiving the answer, enforce the quote across all rows
	// for the same payee. Receiving the answer lowers the limit.
	quoted := func(parts ...any) error {
		return w.CheckReceiptPayees(q, nil, w.Bare("wwap.receipt", M{"payees": parts}))
	}
	if err := quoted(pay("b", "3"), pay("a", "8")); err != nil {
		t.Fatal(err)
	}
	if err := quoted(pay("a", "4"), pay("b", "2"), pay("a", "5")); w.CodeOf(err) != w.BindingMismatch {
		t.Fatalf("above the quote before the answer: %v", err)
	}
	if err := quoted(pay("c", "0")); w.CodeOf(err) != w.BindingMismatch {
		t.Fatalf("payee outside the quote: %v", err)
	}
	if err := check(pay("b", "2"), pay("a", "6")); err != nil {
		t.Fatal(err)
	}
	if err := check(pay("b", "3"), pay("a", "5")); w.CodeOf(err) != w.BindingMismatch {
		t.Fatalf("same total, extra for b: %v", err)
	}
	if err := check(pay("a", "4"), pay("a", "3")); w.CodeOf(err) != w.BindingMismatch {
		t.Fatalf("split across two rows: %v", err)
	}
}

func TestDraftReceiptGaps(t *testing.T) {
	// With revision 2 missing, the smaller return can only follow the
	// hold. The larger return could follow either first receipt.
	money := func(amount string) M { return M{"asset_id": "test:credit", "exponent": int64(0), "amount": amount} }
	row := func(rev, prev, paid, back, held string) *w.Record {
		return w.Bare("wwap.receipt", M{
			"receipt_id": "r", "revision": rev, "previous": prev,
			"charged": money(paid), "returned": money(back), "still_chargeable": money(held),
		})
	}
	hold := row("1", "", "0", "0", "10")
	charge := row("1", "", "9", "0", "0")
	missing := row("2", charge.Digest(), "9", "1", "0")
	large := row("3", missing.Digest(), "9", "9", "0")
	small := row("3", "unknown", "2", "2", "0")
	fell := row("2", charge.Digest(), "0", "0", "0")
	rose := row("3", fell.Digest(), "9", "9", "0")
	// The falling charge cannot fill a gap. But when named directly it
	// still proves that the next receipt increased the maximum charge.
	for _, test := range []struct {
		records, want, refused []*w.Record
	}{
		{[]*w.Record{charge, large}, []*w.Record{large}, nil},
		{[]*w.Record{charge, fell, large}, []*w.Record{large}, []*w.Record{fell}},
		{[]*w.Record{charge, fell, rose}, []*w.Record{charge}, []*w.Record{fell, rose}},
		{[]*w.Record{rose, fell, charge}, []*w.Record{charge}, []*w.Record{fell, rose}},
		{[]*w.Record{small, charge}, []*w.Record{charge}, []*w.Record{small}},
		{[]*w.Record{hold, charge, large}, []*w.Record{hold, charge, large}, nil},
		{[]*w.Record{small, large, charge, hold}, []*w.Record{charge, small, large}, nil},
		{[]*w.Record{hold, charge, large, small}, []*w.Record{charge, small, large}, nil},
		{[]*w.Record{large, hold, charge, missing}, []*w.Record{large, hold}, nil},
	} {
		latest, bad := newestReceipts(test.records)
		for _, rejected := range test.refused {
			name := rejected.Digest()
			if w.CodeOf(bad[name]) != w.BindingMismatch {
				t.Fatalf("bad link: %v", bad)
			}
			delete(bad, name)
		}
		if len(bad) != 0 || len(latest) != len(test.want) {
			t.Fatalf("got %d latest and %v, want %d", len(latest), bad, len(test.want))
		}
		for _, expected := range test.want {
			if !slices.Contains(latest, expected) {
				t.Errorf("lost line ending at %s", expected.Digest())
			}
		}
	}
}

func TestDraftReceiptBranches(t *testing.T) {
	money := func(n string) M { return M{"asset_id": "test:credit", "exponent": int64(0), "amount": n} }
	payees := []any{M{"identity": "p", "role": "provider", "amount": "10"}}
	q := w.Bare("wwap.quote", M{"issuer": "p", "record_keeper": "p", "rail": "test-credit", "price": money("10"), "terms": M{"payees": payees}})
	a := w.Bare("wwap.acceptance", M{"operation_key": "op", "caller": "c", "max_total": money("10")})
	receipt := func(rev, prev, returned string) *w.Record {
		return w.Bare("wwap.receipt", M{
			"issuer": "p", "provider": "p", "rail": "test-credit", "caller": "c",
			"operation_key": "op", "acceptance_digest": a.Digest(), "receipt_id": "r",
			"revision": rev, "previous": prev, "payees": payees,
			"charged": money("10"), "returned": money(returned), "still_chargeable": money("0"),
		})
	}
	first := receipt("1", "", "0")
	corrected := receipt("2", first.Digest(), "7")
	parallel := receipt("2", "unseen", "3")
	next := receipt("3", parallel.Digest(), "9")
	// Initially the unseen line frees 3. A later correction frees 9
	// on that line, so the newest receipt on the original line (7) wins.
	for _, order := range [][]*w.Record{{first, corrected, parallel}, {parallel, corrected, first}} {
		var receipts, latest []*w.Record
		add := func(r *w.Record) error {
			receipts = append(receipts, r)
			var rejected map[string]error
			latest, rejected = newestReceipts(receipts)
			return rejected[r.Digest()]
		}
		check := func(want string) {
			t.Helper()
			if got := w.NewAccount(q, a).TotalsFor(latest).Free.String(); got != want {
				t.Fatalf("freed %s, want %s", got, want)
			}
		}
		for _, r := range order {
			if err := add(r); err != nil {
				t.Fatal(err)
			}
		}
		check("3")
		if err := add(next); err != nil {
			t.Fatal(err)
		}
		if err := add(parallel); err != nil {
			t.Fatal(err)
		}
		check("7")
		for _, bad := range []*w.Record{receipt("4", next.Digest(), "1"), receipt("5", next.Digest(), "9")} {
			if err := add(bad); w.CodeOf(err) != w.BindingMismatch {
				t.Fatalf("bad correction: %v", err)
			}
			check("7")
		}
	}
}
