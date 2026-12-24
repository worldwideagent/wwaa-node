package wwap

import (
	"math/big"
	"testing"
	"time"
)

func bi(n int64) *big.Int { return big.NewInt(n) }

func testOrder(arb any) *Record {
	sl := func(id, silent string, dead string, rank int64, deps ...any) any {
		if deps == nil {
			deps = []any{}
		}
		return map[string]any{"slice_id": id, "payee": "p" + id, "role": "maker", "amount": "100", "event": "delivered", "event_by": "e", "deadline": dead, "if_silent": silent, "depends_on": deps, "refund_rank": rank}
	}
	return &Record{Type: "wwap.order", Version: 1, digest: "o", Obj: map[string]any{"caller": "c", "issuer": "pa", "arbiter": arb, "decide_within_seconds": int64(60), "if_undecided": "caller",
		"confirm_by": "2027-01-01T00:00:00Z", "price": map[string]any{"amount": "300"}, "slices": []any{
			sl("a", "return", "2027-01-02T00:00:00Z", 5), sl("b", "release", "2027-01-02T00:00:00Z", 1, "a"), sl("c", "release", "2027-01-03T00:00:00Z", 3)}}}
}

func at(s string) time.Time {
	t, err := ParseInstant(s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestHold(t *testing.T) {
	h := NewHoldMachine(testOrder("arb"))
	h.Confirm(at("2026-12-31T23:59:59Z"))
	if h.State != "confirmed" || h.Revision != 2 {
		t.Fatal(h.State, h.Revision)
	}
	h.Tick(at("2027-01-02T00:00:00Z"))
	if h.by["a"].Returned.Cmp(bi(100)) != 0 || h.by["b"].Returned.Cmp(bi(100)) != 0 || h.by["c"].State != "waiting" {
		t.Fatal(h.image())
	}
	if err := h.Dispute("d", "c", []string{"c"}, at("2027-01-02T12:00:00Z")); err != nil || h.by["c"].State != "stopped" {
		t.Fatal(err, h.image())
	}
	h.Tick(at("2027-01-05T00:00:00Z"))
	if h.State != "finished" || h.by["c"].Returned.Cmp(bi(100)) != 0 {
		t.Fatal(h.image())
	}
	h = NewHoldMachine(testOrder(nil))
	h.Close(at("2027-01-01T00:00:01Z"))
	if h.State != "lapsed" {
		t.Fatal(h.State)
	}
	h = NewHoldMachine(testOrder(nil))
	h.Confirm(at("2026-12-31T00:00:00Z"))
	h.Say("b", "met", at("2027-01-01T01:00:00Z"))
	if h.by["b"].State != "waiting" {
		t.Fatal(h.image())
	}
	h.Say("a", "met", at("2027-01-01T02:00:00Z"))
	if h.by["b"].Released.Cmp(bi(100)) != 0 {
		t.Fatal(h.image())
	}
	h.Agree("pc", map[string]*big.Int{"c": bi(40)}, []string{"c"}, at("2027-01-01T03:00:00Z"))
	h.Agree("pa", map[string]*big.Int{"a": bi(30)}, []string{"a"}, at("2027-01-01T03:00:00Z"))
	if h.State != "finished" || h.by["c"].Released.Cmp(bi(60)) != 0 || len(h.Owed) != 1 || h.Owed[0].Amount.Cmp(bi(30)) != 0 {
		t.Fatal(h.image(), h.Owed)
	}
}

func TestShare(t *testing.T) {
	s := Share(bi(100), []*big.Int{bi(1), bi(1), bi(1)})
	if s[0].Int64() != 34 || s[1].Int64() != 33 || s[2].Int64() != 33 {
		t.Fatal(s)
	}
}
