package main

import (
	"math/big"
	"slices"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Instructions for the comparison supply already verified signatures.
// Still check that all companion records concern this acceptance.
func draftReplies(e env, c M) any {
	result := groups["core/replies"](e, c).(M)
	if result["accepted"] != true || (c["answer"] == nil && c["first"] == nil && c["beside"] == nil) {
		return result
	}
	q, a := e.ok(c["quote"], "wwap.quote"), e.ok(c["acceptance"], "wwap.acceptance")
	r := e.ok(c["record"], s(c["expected_type"]))
	if name, ok := c["answer"]; ok {
		if r.Type != "wwap.receipt" {
			return M{"error": w.Malformed}
		}
		ans, err := e.rec(name, "wwap.answer")
		if err == nil {
			err = w.CheckAnswer(q, a, ans, nil)
		}
		if err == nil {
			err = checkAnswerCharge(q, ans, r)
		}
		if err != nil {
			return refused(err)
		}
	}
	// WIR-050. A valid answer alone does not demonstrate delivery.
	if names, ok := c["beside"]; ok {
		if r.Type != "wwap.answer" {
			return M{"error": w.Malformed}
		}
		result["counts"] = false
		for _, name := range strs(names) {
			companion, err := e.rec(name, "")
			if err != nil || companion.Str("answer_digest") != r.Digest() {
				continue
			}
			switch companion.Type {
			case "wwap.operation":
				result["counts"] = companion.Str("state") == "ready" && w.CheckOperation(q, a, companion) == nil
			case "wwap.receipt":
				result["counts"] = w.CheckReceipt(q, a, companion, nil) == nil &&
					companion.Map("charged")["amount"] != "0" && checkAnswerCharge(q, r, companion) == nil
			}
			if result["counts"] == true {
				break
			}
		}
	}
	// WIR-034. The provider's time is independent of keeper pauses.
	if name, ok := c["first"]; ok {
		if r.Type != "wwap.answer" {
			return M{"error": w.Malformed}
		}
		first, err := e.rec(name, "wwap.operation")
		if err == nil {
			err = w.CheckOperation(q, a, first)
		}
		if err != nil {
			return refused(err)
		}
		if first.Str("state") != "accepted" || first.Str("revision") != "1" {
			return M{"error": w.BindingMismatch}
		}
		_, amount, err := w.ChargeOf(q, r)
		if err != nil {
			return refused(err)
		}
		end := w.DeliveryEnd(q, first.Time("recorded_at"))
		result["late_charge"] = amount.Sign() > 0 && !r.Time("issued_at").Before(end)
	}
	return result
}

// WIR-041. Compare the amount for each payee, even if the total looks
// plausible. A receipt can list payees in a different order.
func checkAnswerCharge(q, ans, receipt *w.Record) error {
	if receipt.Str("answer_digest") != ans.Digest() {
		return w.Refuse(w.BindingMismatch, "the receipt names a different answer")
	}
	amounts, _, err := w.ChargeOf(q, ans)
	if err != nil {
		return err
	}
	type payee struct{ identity, role string }
	key := func(p M) payee { return payee{s(p["identity"]), s(p["role"])} }
	remaining := map[payee]*big.Int{}
	for i, p := range q.Map("terms")["payees"].([]any) {
		k := key(p.(M))
		if remaining[k] == nil {
			remaining[k] = new(big.Int)
		}
		remaining[k].Add(remaining[k], bi(amounts[i]))
	}
	for _, item := range receipt.Arr("payees") {
		p := item.(M)
		limit := remaining[key(p)]
		if limit == nil || limit.Sub(limit, bi(p["amount"])).Sign() < 0 {
			return w.Refuse(w.BindingMismatch, "receipt charges more than the answer permits for a payee")
		}
	}
	return nil
}

// WIR-036 and WIR-041. A correction naming an unseen predecessor is
// evidence of a second line when it conflicts with a held predecessor.
// Keep the two lines separate even if the correction arrives first.
type receiptLines struct {
	byDigest map[string]*w.Record
	receipts []*w.Record
	fork     bool
}

func (l *receiptLines) separate(a, b *w.Record) bool {
	if bi(a.Str("revision")).Cmp(bi(b.Str("revision"))) > 0 {
		a, b = b, a
	}
	rev := bi(a.Str("revision"))
	for b != nil {
		diff := new(big.Int).Sub(bi(b.Str("revision")), rev)
		if diff.Sign() == 0 {
			return a.Digest() != b.Digest()
		}
		if diff.Cmp(big.NewInt(1)) == 0 {
			return b.Str("previous") != a.Digest()
		}
		next := l.byDigest[b.Str("previous")]
		if next == nil || bi(next.Str("revision")).Cmp(bi(b.Str("revision"))) >= 0 {
			break
		}
		b = next
	}
	return false
}

func (l *receiptLines) add(r *w.Record, supplied map[string]*w.Record) error {
	if l.byDigest[r.Digest()] != nil {
		return nil
	}
	// When a predecessor is known, it must be the preceding revision.
	// Reject the record making a bad link even if it came first.
	if prev := supplied[r.Str("previous")]; prev != nil {
		step := new(big.Int).Sub(bi(r.Str("revision")), bi(prev.Str("revision")))
		if step.Cmp(big.NewInt(1)) != 0 || r.Str("receipt_id") != prev.Str("receipt_id") {
			return w.Refuse(w.BindingMismatch, "receipt revision does not follow its predecessor")
		}
	}
	fork := l.fork
	for _, held := range l.receipts {
		if r.Str("receipt_id") == held.Str("receipt_id") && l.separate(held, r) {
			fork = true
			continue
		}
		if err := w.CheckNextReceipt(held, r); err != nil {
			return err
		}
	}
	l.byDigest[r.Digest()] = r
	l.receipts = append(l.receipts, r)
	l.fork = fork
	return nil
}

// Reuse the bundled account's refusal and balance rules. After a fork,
// only the newest receipt on each line is eligible. Free the lesser sum.
func (l *receiptLines) totals(ac *w.Account) w.Totals {
	if !l.fork {
		for _, r := range l.receipts {
			if err := ac.ApplyReceipt(r); err != nil {
				panic(err)
			}
		}
		return ac.Totals()
	}
	named := map[string]bool{}
	for _, r := range l.receipts {
		named[r.Str("previous")] = true
	}
	var latest []*w.Record
	for _, r := range l.receipts {
		if !named[r.Digest()] {
			latest = append(latest, r)
		}
	}
	return ac.TotalsFor(latest)
}

func draftSetAside(e env, c M) any {
	q, a := e.ok(c["quote"], "wwap.quote"), e.ok(c["acceptance"], "wwap.acceptance")
	ac := w.NewAccount(q, a)
	answers := map[string]*w.Record{}
	known := map[string]*w.Record{}
	names := strs(c["evidence"])
	faults := make([]error, len(names))
	type received struct {
		pos int
		r   *w.Record
	}
	var receipts []received
	for i, name := range names {
		r, err := e.rec(name, "")
		if err == nil {
			switch r.Type {
			case "wwap.operation":
				err = ac.ApplyOperation(r)
			case "wwap.answer":
				err = w.CheckAnswer(q, a, r, nil)
				if err == nil {
					answers[r.Digest()] = r
				}
			case "wwap.receipt":
				err = w.CheckReceipt(q, a, r, nil)
				if err == nil {
					known[r.Digest()] = r
					receipts = append(receipts, received{i, r})
				}
			}
		}
		faults[i] = err
	}
	// Check corrections in revision order against all the evidence, including
	// an answer or a named predecessor that the caller received later.
	slices.SortStableFunc(receipts, func(a, b received) int {
		return bi(a.r.Str("revision")).Cmp(bi(b.r.Str("revision")))
	})
	lines := receiptLines{byDigest: map[string]*w.Record{}}
	for _, item := range receipts {
		i, r := item.pos, item.r
		if ans := answers[r.Str("answer_digest")]; ans != nil {
			faults[i] = checkAnswerCharge(q, ans, r)
		}
		if faults[i] == nil {
			faults[i] = lines.add(r, known)
		}
	}
	var errors []any
	for _, err := range faults {
		if err != nil {
			errors = append(errors, w.CodeOf(err))
		}
	}
	t := lines.totals(ac)
	out := M{"spent": t.Spent.String(), "held": t.Held.String(), "free": t.Free.String()}
	if len(errors) > 0 {
		out["errors"] = errors
	}
	return out
}
