package main

import (
	"fmt"
	"math/big"
	"sort"
	"time"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The WIR-059 exercises model one owner, one asset and no book. Spending
// changes free funds but never reduces the amount the bank may take back.
type deposit struct {
	payment       M
	until         *time.Time
	left, waiting *big.Int
}

func (p *deposit) reversible(now time.Time) bool {
	return p.until == nil || now.Before(*p.until)
}

func (p *deposit) release(free *big.Int) {
	free.Add(free, p.waiting)
	p.waiting.SetInt64(0)
}

type returnDebt struct {
	digest string
	owed   *big.Int
}

type balanceAccount struct {
	now        time.Time
	free, lost *big.Int
	payments   map[string]*deposit
	returns    map[string]M // keyed by the external payment reference
	debts      []returnDebt
}

// Malformed exercise inputs produce a case diagnostic through attempt.
// Protocol refusals are ordinary step answers.
func balanceText(m M, key string) string {
	v := s(m[key])
	if v == "" {
		panic("balances: missing or invalid " + key)
	}
	return v
}

func balanceAmount(m M, key string) *big.Int {
	v := balanceText(m, key)
	if !counterPattern.MatchString(v) || (key == "amount" && v == "0") {
		panic("balances: invalid " + key)
	}
	return bi(v)
}

func balanceTime(m M, key string) time.Time {
	t, err := w.ParseInstant(balanceText(m, key))
	if err != nil {
		panic("balances: invalid " + key)
	}
	return t
}

func balances(_ env, c M) any {
	a := balanceAccount{
		free: balanceAmount(c, "free"), lost: new(big.Int),
		payments: map[string]*deposit{}, returns: map[string]M{},
	}
	if _, ok := c["steps"].([]any); !ok {
		panic("balances: missing steps")
	}
	return steps(c, func(st M) any {
		now := balanceTime(st, "at")
		if now.Before(a.now) {
			panic("balances: step time went backwards")
		}
		a.now = now
		for _, p := range a.payments {
			if !p.reversible(now) {
				p.release(a.free)
			}
		}
		if code := a.apply(st); code != "" {
			return M{"error": code}
		}
		return a.snapshot()
	})
}

func (a *balanceAccount) apply(st M) string {
	switch action := balanceText(st, "do"); action {
	case "paid_in":
		payment, _ := st["payment"].(M)
		id := balanceText(payment, "digest")
		waits, ok := st["waits"].(bool)
		if !ok {
			panic("balances: expected boolean waits")
		}
		if p := a.payments[id]; p != nil {
			if !w.Equal(p.payment, payment) {
				return w.OperationKeyConflict
			}
			return ""
		}
		p := &deposit{payment: payment, left: balanceAmount(payment, "amount")}
		p.waiting = new(big.Int).Set(p.left)
		if until, ok := payment["reversible_until"]; !ok {
			panic("balances: missing reversible_until")
		} else if until != nil {
			end := balanceTime(payment, "reversible_until")
			p.until = &end
		}
		a.payments[id] = p
		if !waits || !p.reversible(a.now) {
			p.release(a.free)
		}
	case "let_use":
		p := a.payments[balanceText(st, "payment")]
		if p == nil {
			return w.BindingMismatch
		}
		p.release(a.free)
	case "spend":
		n := balanceAmount(st, "amount")
		if a.free.Cmp(n) < 0 {
			return w.FundsNotAvailable
		}
		a.free.Sub(a.free, n)
	case "taken_back":
		paper, _ := st["paper"].(M)
		return a.takeBack(paper)
	case "collect":
		// Only an explicit collection uses later funds, oldest debt first.
		for _, d := range a.debts {
			payDown(a.free, d.owed)
		}
	case "tick":
		// Expiring deposits were released at the start of the step.
	default:
		panic(fmt.Sprintf("balances: unknown action %q", action))
	}
	return ""
}

// Reduce both amounts by their minimum.
func payDown(available, due *big.Int) {
	if available.Cmp(due) < 0 {
		due.Sub(due, available)
		available.SetInt64(0)
	} else {
		available.Sub(available, due)
		due.SetInt64(0)
	}
}

func (a *balanceAccount) takeBack(paper M) string {
	name := balanceText(paper, "name")
	if prior := a.returns[name]; prior != nil {
		if !w.Equal(prior, paper) {
			return w.OperationKeyConflict
		}
		return ""
	}
	id := balanceText(paper, "digest")
	due := balanceAmount(paper, "amount")
	p := a.payments[balanceText(paper, "for")]
	if p == nil {
		return w.BindingMismatch
	}
	// Arrival advances the balance. The paper's signed time decides who bears the loss.
	issued := a.now
	if _, ok := paper["issued_at"]; ok {
		issued = balanceTime(paper, "issued_at")
	}
	a.returns[name] = paper
	if !p.reversible(issued) {
		a.lost.Add(a.lost, due)
		return ""
	}
	// Only the unreturned part of an in-time payment is the owner's risk.
	if due.Cmp(p.left) > 0 {
		a.lost.Add(a.lost, new(big.Int).Sub(due, p.left))
		due.Set(p.left)
	}
	p.left.Sub(p.left, due)
	payDown(p.waiting, due)
	payDown(a.free, due)
	if due.Sign() > 0 {
		a.debts = append(a.debts, returnDebt{id, due})
	}
	return ""
}

// WIR-055 still lists a reversible payment when none of it waits.
func (a *balanceAccount) snapshot() M {
	listed := []any{}
	waits, owes := new(big.Int), new(big.Int)
	for id, p := range a.payments {
		waits.Add(waits, p.waiting)
		if p.reversible(a.now) && p.left.Sign() > 0 {
			listed = append(listed, M{"digest": id, "open": p.waiting.String()})
		}
	}
	for _, d := range a.debts {
		if d.owed.Sign() > 0 {
			owes.Add(owes, d.owed)
			listed = append(listed, M{"digest": d.digest, "open": d.owed.String()})
		}
	}
	sort.Slice(listed, func(i, j int) bool {
		return s(listed[i].(M)["digest"]) < s(listed[j].(M)["digest"])
	})
	total := func(n *big.Int) string {
		v := n.String()
		if len(v) > 38 {
			panic("balances: total exceeds 38 digits")
		}
		return v
	}
	return M{"free": total(a.free), "waits": total(waits), "owes": total(owes), "lost": total(a.lost), "listed": listed}
}
