package main

import (
	"testing"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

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
		return checkAnswerCharge(q, ans, w.Bare("wwap.receipt", M{"answer_digest": ans.Digest(), "payees": payees}))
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
		lines := receiptLines{byDigest: map[string]*w.Record{}}
		check := func(want string) {
			t.Helper()
			if got := lines.totals(w.NewAccount(q, a)).Free.String(); got != want {
				t.Fatalf("freed %s, want %s", got, want)
			}
		}
		for _, r := range order {
			if err := lines.add(r); err != nil {
				t.Fatal(err)
			}
		}
		check("3")
		if err := lines.add(next); err != nil {
			t.Fatal(err)
		}
		if err := lines.add(parallel); err != nil {
			t.Fatal(err)
		}
		check("7")
		for _, bad := range []*w.Record{receipt("4", next.Digest(), "1"), receipt("5", next.Digest(), "9")} {
			if err := lines.add(bad); w.CodeOf(err) != w.BindingMismatch {
				t.Fatalf("bad correction: %v", err)
			}
			check("7")
		}
	}
}
