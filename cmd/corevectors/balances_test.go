package main

import (
	"strings"
	"testing"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

const balanceStart = "2030-07-10T01:00:00Z"

func payIn(id, amount string, until any, waits bool) M {
	return M{"at": balanceStart, "do": "paid_in", "waits": waits,
		"payment": M{"digest": id, "amount": amount, "reversible_until": until}}
}

func takeBack(id, payment, amount, at string) M {
	return M{"at": at, "do": "taken_back",
		"paper": M{"name": "outside:rail/" + id, "digest": id, "for": payment, "amount": amount}}
}

func runBalances(t *testing.T, free string, actions ...any) []any {
	t.Helper()
	got := attempt(groups["core/balances"], env{}, M{"free": free, "steps": actions})
	answers, ok := got.([]any)
	if !ok || len(answers) != len(actions) {
		t.Fatalf("expected %d answers, got %v", len(actions), got)
	}
	return answers
}

func TestBalanceReplayDoesNotRestoreSpentOrReturnedFunds(t *testing.T) {
	const huge = "10000000000000000000000000000000000000"
	deposit := payIn("x", huge, nil, false)
	reversal := takeBack("r", "x", "5", balanceStart)
	got := runBalances(t, "3", deposit,
		M{"do": "spend", "at": balanceStart, "amount": huge},
		reversal, deposit, reversal,
		payIn("x", "8", nil, false), takeBack("r", "x", "6", balanceStart),
		M{"do": "tick", "at": balanceStart})
	want := M{"free": "0", "waits": "0", "owes": "2", "lost": "0",
		"listed": []any{M{"digest": "r", "open": "2"}, M{"digest": "x", "open": "0"}}}
	for _, index := range []int{2, 3, 4, 7} {
		if !w.Equal(got[index], want) {
			t.Fatalf("step %d changed the balance: %v", index, got[index])
		}
	}
	for _, index := range []int{5, 6} {
		if !w.Equal(got[index], M{"error": w.OperationKeyConflict}) {
			t.Fatalf("step %d accepted changed content: %v", index, got[index])
		}
	}
}

func TestBalanceWaitingAndReturnLimits(t *testing.T) {
	const end = "2030-07-10T01:00:01Z"
	got := runBalances(t, "1", payIn("p", "7", end, true), payIn("q", "4", end, true),
		M{"do": "spend", "amount": "2", "at": balanceStart},
		takeBack("a", "p", "3", balanceStart), takeBack("b", "p", "6", balanceStart),
		takeBack("c", "q", "4", end))
	if !w.Equal(got[2], M{"error": w.FundsNotAvailable}) ||
		!w.Equal(got[4], M{"free": "1", "waits": "4", "owes": "0", "lost": "2", "listed": []any{M{"digest": "q", "open": "4"}}}) ||
		!w.Equal(got[5], M{"free": "5", "waits": "0", "owes": "0", "lost": "6", "listed": []any{}}) {
		t.Fatalf("return exceeded payment or crossed the deadline: %v", got)
	}
}

func TestBalanceMalformedInputs(t *testing.T) {
	for field, step := range map[string]M{
		"amount":           payIn("p", "01", nil, false),
		"reversible_until": payIn("p", "10", "invalid", false),
		"waits":            {"at": balanceStart, "do": "paid_in", "payment": M{"digest": "p"}},
		"unknown action":   {"at": balanceStart, "do": "typo"},
	} {
		got, _ := attempt(balances, env{}, M{"free": "0", "steps": []any{step}}).(M)
		if !strings.Contains(s(got["panic"]), field) {
			t.Errorf("missing diagnostic for %s: %v", field, got)
		}
	}
}

func TestReturnIssuedBeforeFinalityButReceivedAfterSpending(t *testing.T) {
	const end = "2030-07-10T01:00:01Z"
	paper := takeBack("r", "p", "8", "2030-07-10T01:00:02Z")
	paper["paper"].(M)["issued_at"] = balanceStart
	got := runBalances(t, "0", payIn("p", "10", end, true),
		M{"do": "spend", "amount": "7", "at": end}, paper, paper)
	want := M{"free": "0", "waits": "0", "owes": "5", "lost": "0",
		"listed": []any{M{"digest": "r", "open": "5"}}}
	for i, result := range got[2:] {
		if !w.Equal(result, want) {
			t.Fatalf("delivery %d: got %v, want %v", i+1, result, want)
		}
	}
}

func TestPartialReturnAndReplayOnFinality(t *testing.T) {
	const end = "2030-07-10T01:00:01Z"
	partial := takeBack("first", "p", "4", balanceStart)
	late := takeBack("late", "p", "9", end)
	got := runBalances(t, "2", payIn("p", "10", end, true), partial,
		takeBack("first", "p", "4", end), late, late)
	// The old paper is still a duplicate at the deadline. The remaining
	// six become free. A new late paper is entirely the party's loss.
	for i, lost := range []string{"0", "9", "9"} {
		if !w.Equal(got[i+2], M{"free": "8", "waits": "0", "owes": "0", "lost": lost, "listed": []any{}}) {
			t.Fatalf("step %d: %v", i+2, got[i+2])
		}
	}
}
