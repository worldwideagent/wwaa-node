package main

import (
	w "github.com/worldwideagent/wwaa-node/internal/wwap"
	"maps"
	"os"
	"testing"
)

// New input histories use only the record collection of the bundled
// edition. No case names, generated draft files or stored answers are needed.
func draftInputs(t *testing.T, group string) env {
	t.Helper()
	data, err := os.ReadFile("../../spec/vectors/core/" + group + ".json")
	if err != nil {
		t.Fatal(err)
	}
	records := must(w.ParseStrictDepth(data, 300)).(M)["records"].(M)
	return env{records}
}

func operationTrial(e env, actions ...any) []any {
	accept := M{"do": "accept", "at": "2026-12-22T10:00:30Z", "acceptance": "acceptance"}
	c := M{"quotes": []any{"quote"}, "balance": "10000000", "steps": append([]any{accept}, actions...)}
	return draftOperations(e, c).([]any)
}

func TestDraftRestoreKeepsAnIndependentSnapshot(t *testing.T) {
	e := draftInputs(t, "operations")
	got := operationTrial(e,
		M{"do": "back_up", "at": "2026-12-22T10:00:38Z"},
		M{"do": "finish", "state": "ready", "at": "2026-12-22T10:00:40Z"},
		M{"do": "restore", "at": "2026-12-22T10:00:45Z"},
		M{"do": "lookup", "record": "lookup-10:01", "at": "2026-12-22T10:01:00Z"},
		M{"do": "finish", "state": "ready", "at": "2026-12-22T10:01:05Z"},
		M{"do": "rebuild", "at": "2026-12-22T10:01:10Z"},
		M{"do": "restore", "at": "2026-12-22T10:01:15Z"},
		M{"do": "close", "record": "close", "at": "2026-12-22T10:01:30Z"},
		M{"do": "rebuild", "at": "2026-12-22T10:01:45Z"},
		M{"do": "lookup", "record": "lookup-10:02", "at": "2026-12-22T10:02:00Z"})
	if got[4].(M)["state"] != "accepted" || got[5].(M)["error"] != w.Busy ||
		got[8].(M)["state"] != "accepted" || got[10].(M)["state"] != "ready" {
		t.Fatalf("restore must not repeat work or change the saved copy: %v", got)
	}
}

func TestDraftQuoteMustFollowRestore(t *testing.T) {
	e := draftInputs(t, "operations")
	// Both new quotes were issued at 10:02:00. The first decision is older.
	for _, when := range []string{"10:01:59", "10:02:00", "10:02:01"} {
		t.Run(when, func(t *testing.T) {
			accept := func(name, at string) M {
				return M{"do": "accept", "acceptance": name, "at": "2026-12-22T" + at + "Z"}
			}
			c := M{"quotes": []any{"quote", "quote-new-free", "quote-new"}, "balance": "10000000", "steps": []any{
				accept("acceptance", "10:00:30"),
				M{"do": "restore", "keep": []any{}, "at": "2026-12-22T" + when + "Z"},
				accept("acceptance-new-free", "10:02:23"), accept("acceptance-new", "10:02:24"),
				M{"do": "rebuild", "at": "2026-12-22T10:02:25Z"},
				accept("acceptance-new", "10:02:26"), accept("acceptance", "10:02:27"),
			}}
			got := draftOperations(e, c).([]any)
			if got[0].(M)["state"] != "accepted" || got[6].(M)["state"] != "accepted" {
				t.Fatalf("a recovered decision must still be available: %v", got)
			}
			if when == "10:01:59" {
				if got[2].(M)["state"] != "accepted" || got[3].(M)["error"] != w.Busy || got[5].(M)["state"] != "accepted" {
					t.Fatalf("only the new paid quote must wait for the rebuild: %v", got)
				}
				return
			}
			for _, i := range []int{2, 3, 5} {
				if got[i].(M)["error"] != w.QuoteExpired {
					t.Errorf("step %d with a quote at or before restore: %v", i, got[i])
				}
			}
		})
	}
}

func TestDraftStoredBeforeDeadlineDoesNotChargeTwice(t *testing.T) {
	e := draftInputs(t, "operations")
	got := operationTrial(e,
		M{"do": "store", "at": "2026-12-22T10:10:29Z"},
		M{"do": "store", "at": "2026-12-22T10:10:31Z"},
		M{"do": "finish", "state": "ready", "at": "2026-12-22T10:30:00Z"},
		M{"do": "refund", "amount": "250000", "at": "2026-12-22T10:31:00Z"},
		M{"do": "back_up", "at": "2026-12-22T10:31:10Z"},
		M{"do": "refund", "amount": "500000", "at": "2026-12-22T10:32:00Z"},
		M{"do": "restore", "at": "2026-12-22T10:32:10Z"},
		M{"do": "refund", "amount": "500000", "at": "2026-12-22T10:32:20Z"},
		M{"do": "rebuild", "at": "2026-12-22T10:32:30Z"},
		M{"do": "refund", "amount": "500000", "at": "2026-12-22T10:33:00Z"})
	if got[3].(M)["state"] != "ready" || got[4].(M)["returns"] != "250000" ||
		got[6].(M)["returns"] != "250000" || got[8].(M)["error"] != w.Busy ||
		got[10].(M)["returns"] != "0" {
		t.Fatalf("unexpected cumulative refund: %v", got)
	}
}

func TestDraftReissueBindsFirstStoredAnswer(t *testing.T) {
	e := draftInputs(t, "operations")
	e.recs["receipt"] = draftInputs(t, "replies").recs["receipt"]
	changed := maps.Clone(e.recs["answer"].(M))
	changed["limits"] = []any{"Different scope"}
	e.recs["changed"] = changed
	got := operationTrial(e,
		M{"do": "finish", "state": "ready", "at": "2026-12-22T10:01:02Z", "stored": []any{"operation-ready", "answer", "receipt"}},
		M{"do": "sign_again", "record": "operation-ready", "at": "2026-12-22T10:03:00Z"},
		M{"do": "sign_again", "record": "changed", "at": "2026-12-22T10:03:01Z"},
		M{"do": "sign_again", "record": "answer", "at": "2026-12-22T10:03:02Z"})
	if got[2].(M)["digest"] != e.ok("operation-ready", "wwap.operation").Digest() ||
		got[3].(M)["error"] != w.BindingMismatch || got[4].(M)["digest"] != e.ok("answer", "wwap.answer").Digest() {
		t.Fatalf("changed signed body: %v", got)
	}
}

func TestDraftReissueNeedsAnIssuedRecord(t *testing.T) {
	e := draftInputs(t, "operations")
	got := operationTrial(e,
		M{"do": "finish", "state": "ready", "at": "2026-12-22T10:01:02Z"},
		M{"do": "sign_again", "record": "operation-ready", "at": "2026-12-22T10:03:00Z"})
	if got[2].(M)["error"] != w.BindingMismatch {
		t.Fatalf("candidate supplied its own proof: %v", got)
	}
}

func TestDraftFinishChecksTheAcceptanceNamedByTheAnswer(t *testing.T) {
	e := draftInputs(t, "operations")
	answer := maps.Clone(e.recs["answer"].(M))
	e.recs["alternate"] = answer
	c := M{"quotes": []any{"quote"}, "balance": "10000000", "algorithms": []any{w.DigestName, draftTestAlgorithm},
		"steps": []any{
			M{"do": "accept", "at": "2026-12-22T10:00:30Z", "acceptance": "acceptance"},
			M{"do": "finish", "state": "ready", "at": "2026-12-22T10:01:00Z", "answer": "alternate"},
			M{"do": "lookup", "record": "lookup-10:01", "at": "2026-12-22T10:01:00Z"}}}
	check := func(paper, state string, code any) {
		t.Helper()
		name := draftDigest(e.recs[paper].(M), draftTestAlgorithm)
		answer["acceptance_digest"] = name
		got := draftOperations(e, c).([]any)
		if got[1].(M)["error"] != code || got[2].(M)["state"] != state || answer["acceptance_digest"] != name {
			t.Fatalf("finish with %s, lookup and original reference: %v", paper, got)
		}
	}
	check("acceptance", "ready", nil)
	check("quote", "accepted", w.BindingMismatch)
	delete(c, "algorithms")
	check("acceptance", "accepted", w.UnsupportedSuite)
}

func TestDraftFinishMatchesThePaymentToTheStoredAnswer(t *testing.T) {
	e := draftInputs(t, "replies")
	quote, acceptance := "quote-kept-apart", "acceptance-kept-apart"
	answer := "answer-kept-apart-lower"
	receipt := maps.Clone(e.recs["receipt-by-keeper-lower"].(M))
	original := draftDigest(e.recs[answer].(M), draftTestAlgorithm)
	receipt["answer_digest"] = original
	other, moved := maps.Clone(receipt), maps.Clone(receipt)
	other["answer_digest"] = draftDigest(e.recs["answer"].(M), draftTestAlgorithm)
	rows := receipt["payees"].([]any)
	first, second := maps.Clone(rows[0].(M)), maps.Clone(rows[1].(M))
	first["amount"], second["amount"] = "1699999", "1"
	moved["payees"] = []any{first, second}
	e.recs["different"], e.recs["moved"], e.recs["right"] = other, moved, receipt
	finish := func(name string) M {
		return M{"do": "finish", "state": "ready", "at": "2026-12-22T10:01:03Z", "of": acceptance,
			"answer": answer, "newest": name}
	}
	c := M{"quotes": []any{quote}, "balance": "10000000", "algorithms": []any{w.DigestName, draftTestAlgorithm},
		"steps": []any{M{"do": "accept", "at": "2026-12-22T10:00:30Z", "acceptance": acceptance},
			finish("different"), finish("moved"), finish("right")}}
	got := draftOperations(e, c).([]any)
	if got[1].(M)["error"] != w.BindingMismatch || got[2].(M)["error"] != w.BindingMismatch ||
		got[3].(M)["state"] != "ready" || receipt["answer_digest"] != original {
		t.Fatalf("receipt must pay the right answer and payees without rewriting the original: %v", got)
	}
	// The same receipt can arrive after the seller has already stored
	// its answer and reported unknown. The caller supplies no second copy.
	steps := c["steps"].([]any)
	for _, step := range steps[1:] {
		delete(step.(M), "answer")
	}
	store := func(which string) M {
		return M{"do": "store", "of": acceptance, "answer": which, "at": "2026-12-22T10:01:00Z"}
	}
	c["steps"] = append([]any{steps[0], store("answer"), store(answer),
		M{"do": "finish", "of": acceptance, "state": "unknown", "at": "2026-12-22T10:01:01Z"}}, steps[1:]...)
	got = draftOperations(e, c).([]any)
	if got[1].(M)["error"] != w.BindingMismatch || got[2].(M)["state"] != "accepted" || got[3].(M)["state"] != "unknown" ||
		got[4].(M)["error"] != w.BindingMismatch || got[5].(M)["error"] != w.BindingMismatch || got[6].(M)["state"] != "ready" {
		t.Fatalf("store, wait, verify receipts and finish: %v", got)
	}
}

func TestDraftZeroChargeNeedsTheAnswer(t *testing.T) {
	e := draftInputs(t, "replies")
	acceptance := "acceptance-kept-apart"
	answer := maps.Clone(e.recs["answer-kept-apart-lower"].(M))
	answer["extensions"] = M{"charge/1": []any{"0", "0"}}
	receipt := maps.Clone(e.recs["receipt-by-keeper-lower"].(M))
	receipt["charged"] = maps.Clone(receipt["charged"].(M))
	receipt["charged"].(M)["amount"] = "0"
	receipt["payees"] = []any{}
	receipt["answer_digest"] = nil
	accepted := maps.Clone(receipt)
	accepted["answer_digest"] = draftDigest(answer, draftTestAlgorithm)
	e.recs["zero"], e.recs["released"], e.recs["accepted"] = answer, receipt, accepted
	finish := func(name string) M {
		return M{"do": "finish", "state": "ready", "at": "2026-12-22T10:15:21Z", "of": acceptance, "newest": name}
	}
	c := M{"quotes": []any{"quote-kept-apart"}, "algorithms": []any{w.DigestName, draftTestAlgorithm},
		"steps": []any{
			M{"do": "accept", "at": "2026-12-22T10:00:30Z", "acceptance": acceptance},
			M{"do": "store", "at": "2026-12-22T10:01:00Z", "of": acceptance, "answer": "zero"},
			M{"do": "finish", "at": "2026-12-22T10:01:01Z", "of": acceptance, "state": "unknown"},
			finish("released"), finish("accepted")}}
	got := draftOperations(e, c).([]any)
	if got[2].(M)["state"] != "unknown" || got[3].(M)["error"] != w.BindingMismatch || got[4].(M)["state"] != "ready" {
		t.Fatalf("a release and an accepted answer have the same amounts: %v", got)
	}
}

func TestDraftRecomputedReferenceMustMatch(t *testing.T) {
	e := draftInputs(t, "operations")
	close := maps.Clone(e.recs["close"].(M))
	close["acceptance_digest"] = draftDigest(e.recs["acceptance"].(M), draftTestAlgorithm)
	e.recs["alternate"] = close
	c := M{"quotes": []any{"quote"}, "algorithms": []any{w.DigestName, draftTestAlgorithm},
		"steps": []any{
			M{"do": "accept", "at": "2026-12-22T10:00:30Z", "acceptance": "acceptance"},
			M{"do": "close", "at": "2026-12-22T10:01:30Z", "record": "alternate"}}}
	last := func() M { return draftOperations(e, c).([]any)[1].(M) }
	if last()["state"] != "accepted" {
		t.Fatal(last())
	}
	close["acceptance_digest"] = draftDigest(e.recs["quote"].(M), draftTestAlgorithm)
	if last()["error"] != w.OperationKeyConflict {
		t.Fatal(last())
	}
	delete(c, "algorithms")
	if last()["error"] != w.UnsupportedSuite {
		t.Fatal(last())
	}
}

func TestDraftFirstReissueUsesTheStoredBody(t *testing.T) {
	e := draftInputs(t, "operations")
	e.recs["receipt"] = draftInputs(t, "replies").recs["receipt"]
	alt := maps.Clone(e.recs["operation-ready"].(M))
	alt["operation_id"] = e.recs["receipt"].(M)["receipt_id"]
	e.recs["alt"] = alt
	stored := []any{"receipt", "operation-ready", "answer"}
	got := operationTrial(e,
		M{"do": "finish", "state": "ready", "at": "2026-12-22T10:01:02Z", "stored": stored},
		M{"do": "sign_again", "record": "alt", "at": "2026-12-22T10:02:00Z"},
		M{"do": "sign_again", "record": "operation-ready", "at": "2026-12-22T10:03:01Z"})
	if got[1].(M)["state"] != "ready" || got[2].(M)["error"] != w.BindingMismatch ||
		got[3].(M)["digest"] != e.ok("operation-ready", "wwap.operation").Digest() {
		t.Fatalf("replaced stored operation: %v", got)
	}
	broken := maps.Clone(e.recs["receipt"].(M))
	broken["receipt_id"] = alt["operation_key"]
	e.recs["broken"] = broken
	got = operationTrial(e,
		M{"do": "finish", "state": "ready", "at": "2026-12-22T10:01:02Z", "stored": []any{"broken", "operation-ready", "answer"}},
		M{"do": "finish", "state": "ready", "at": "2026-12-22T10:01:02Z", "stored": stored})
	if got[1].(M)["error"] != w.BindingMismatch || got[2].(M)["state"] != "ready" {
		t.Fatalf("inconsistent records changed the operation: %v", got)
	}
}

func TestDraftKeeperFirstReissueAfterCopy(t *testing.T) {
	e := draftInputs(t, "record-keepers")
	e.recs["receipt"] = draftInputs(t, "set-aside").recs["receipt-by-keeper"]
	alt := maps.Clone(e.recs["receipt"].(M))
	alt["receipt_id"] = alt["operation_key"]
	e.recs["alt"] = alt
	reserve := keeperAction("reserve", "")
	reserve["stored"] = []any{"receipt"}
	second := maps.Clone(reserve)
	second["at"] = "2026-12-22T10:01:01Z"
	quote := "quote-kept-apart"
	c := M{"record_keeper": e.recs[quote].(M)["record_keeper"], "quotes": []any{quote}, "steps": []any{
		reserve, second, keeperAction("copy", ""),
		M{"do": "sign_again", "copy": "other", "at": "2026-12-22T10:02:00Z", "record": "alt"},
		M{"do": "sign_again", "copy": "other", "at": "2026-12-22T10:03:00Z", "record": "receipt"},
	}}
	got := draftGroups["core/record-keepers"](e, c).([]any)
	if got[0].(M)["error"] != w.BindingMismatch || got[1].(M)["state"] != "accepted" ||
		got[3].(M)["error"] != w.BindingMismatch || got[4].(M)["digest"] != e.ok("receipt", "wwap.receipt").Digest() {
		t.Fatalf("receipt changed across copy: %v", got)
	}
}
