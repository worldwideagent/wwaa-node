package main

import (
	"os"
	"testing"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Supply records from the original edition, with new histories and no answer key.
func keeperTrial(t *testing.T, actions ...any) []any {
	t.Helper()
	data, err := os.ReadFile("../../spec/vectors/core/record-keepers.json")
	if err != nil {
		t.Fatal(err)
	}
	group := must(w.ParseStrictDepth(data, 300)).(M)
	recs := group["records"].(M)
	quote := "quote-kept-apart"
	c := M{"record_keeper": recs[quote].(M)["record_keeper"], "quotes": []any{quote}, "steps": actions}
	got := attempt(keepers, env{recs}, c)
	out, ok := got.([]any)
	if !ok || len(out) != len(actions) {
		t.Fatalf("history: %v", got)
	}
	return out
}

func keeperAction(action, copy string) M {
	st := M{"do": action, "at": "2026-12-22T10:01:00Z"}
	if copy != "" {
		st["copy"] = copy
	}
	switch action {
	case "copy":
		st["as"] = "other"
	case "reserve", "charge", "close":
		st["acceptance"] = "acceptance-kept-apart"
	case "lookup":
		st["record"] = "bank-lookup"
		st["at"] = "2026-12-22T10:02:00Z"
	}
	return st
}

func TestKeeperStartsBeforeShowingInterruptedChange(t *testing.T) {
	got := keeperTrial(t, keeperAction("reserve", ""), keeperAction("crash", ""),
		keeperAction("lookup", ""), keeperAction("start", ""), keeperAction("lookup", ""))
	if got[0].(M)["state"] != "accepted" || got[2].(M)["error"] != w.Busy ||
		got[3].(M)["operations"] != int64(1) || !w.Equal(got[0], got[4]) {
		t.Fatalf("interrupted change escaped or was lost: %v", got)
	}
}

func TestKeeperDivergentChangesAtOneNumber(t *testing.T) {
	close := keeperAction("close", "other")
	close["provider_agrees"] = true
	got := keeperTrial(t, keeperAction("reserve", ""), keeperAction("copy", ""),
		keeperAction("charge", ""), keeperAction("crash", ""), close,
		keeperAction("start", ""), keeperAction("lookup", ""), keeperAction("lookup", "other"),
		keeperAction("charge", ""))
	if got[2].(M)["charged"].(M)["amount"] == "0" || got[4].(M)["state"] != "refused" ||
		got[5].(M)["error"] != w.Busy || !w.Equal(got[0], got[6]) || !w.Equal(got[4], got[7]) ||
		got[8].(M)["error"] != w.Busy {
		t.Fatalf("different changes at one number: %v", got)
	}
}

func TestKeeperCopyRemembersLookup(t *testing.T) {
	got := keeperTrial(t, keeperAction("reserve", ""), keeperAction("lookup", ""),
		keeperAction("copy", ""), keeperAction("lookup", "other"))
	if got[1].(M)["state"] != "accepted" || got[3].(M)["error"] != w.NotCurrent {
		t.Fatalf("copied keeper forgot an earlier question: %v", got)
	}
}
