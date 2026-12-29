package main

import (
	"maps"
	"math/big"
	"slices"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

// WIR-013. Only an exercise explicitly naming the second algorithm can
// use it. Index just the papers supplied in this case. Resolve references
// in a comparison copy, keeping each record's original digest so a later
// correction can still name the exact record that was signed.
func draftReplyReader(e env, c M) func(any, string) (*w.Record, error) {
	if !draftImplements(c, draftTestAlgorithm) {
		return e.rec
	}
	papers := append(strs(c["evidence"]), strs(c["beside"])...)
	papers = append(papers, s(c["acceptance"]), s(c["record"]), s(c["answer"]), s(c["first"]))
	aliases := map[string]string{}
	for _, key := range papers {
		if raw, ok := e.recs[key].(M); ok && key != "" {
			aliases[draftDigest(raw, draftTestAlgorithm)] = draftDigest(raw, w.DigestName)
		}
	}
	return func(name any, typ string) (*w.Record, error) {
		r, err := draftRecord(e, name, typ)
		if err != nil {
			return nil, err
		}
		for _, field := range []string{"acceptance_digest", "answer_digest", "receipt_digest", "previous"} {
			if local, ok := aliases[r.Str(field)]; ok {
				r.Obj[field] = local
			}
		}
		return r, nil
	}
}

// Instructions for the comparison supply already verified signatures.
// Still check that all companion records concern this acceptance.
func draftReplies(e env, c M) any {
	read := draftReplyReader(e, c)
	q, a := e.ok(c["quote"], "wwap.quote"), e.ok(c["acceptance"], "wwap.acceptance")
	r, err := read(c["record"], s(c["expected_type"]))
	if err == nil {
		err = checkReply(q, a, r, c)
	}
	if err != nil {
		return refused(err)
	}
	result := M{"accepted": true}
	if name, ok := c["answer"]; ok {
		if r.Type != "wwap.receipt" {
			return M{"error": w.Malformed}
		}
		ans, err := read(name, "wwap.answer")
		if err == nil {
			err = w.CheckAnswer(q, a, ans, nil)
		}
		if err == nil {
			err = w.CheckReceiptPayees(q, ans, r)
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
			companion, err := read(name, "")
			if err != nil || companion.Str("answer_digest") != r.Digest() {
				continue
			}
			switch companion.Type {
			case "wwap.operation":
				result["counts"] = companion.Str("state") == "ready" && w.CheckOperation(q, a, companion) == nil
			case "wwap.receipt":
				result["counts"] = w.CheckReceipt(q, a, companion, nil) == nil &&
					companion.Map("charged")["amount"] != "0" && w.CheckReceiptPayees(q, r, companion) == nil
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
		first, err := read(name, "wwap.operation")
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

// WIR-036 and WIR-041. Return the digest of the one line that this
// correction continues. An empty digest leaves all earlier lines open.
func continues(r *w.Record, before, supplied map[string]*w.Record) (string, error) {
	previous := r.Str("previous")
	wanted := new(big.Int).Sub(bi(r.Str("revision")), big.NewInt(1)).String()
	if prev := supplied[previous]; prev != nil {
		if prev.Str("revision") != wanted {
			return "", w.Refuse(w.BindingMismatch, "receipt revision does not follow its predecessor")
		}
		// A refused correction can still contradict the receipt that names it.
		if err := w.CheckNextReceipt(prev, r); err != nil {
			return "", err
		}
		if before[previous] != nil {
			return previous, nil
		}
	}
	possible := ""
	for name, prev := range before {
		if prev.Str("revision") == wanted {
			return "", nil // Another predecessor at that revision proves another line.
		}
		if w.CheckNextReceipt(prev, r) == nil {
			if possible != "" {
				return "", nil // Across a gap, either line could have continued.
			}
			possible = name
		}
	}
	if possible == "" && len(before) > 0 {
		return "", w.Refuse(w.BindingMismatch, "the correction cannot follow any line")
	}
	return possible, nil
}

// Compare a whole revision with the same earlier receipts, in either
// delivery order. A later arrival can supply a missing link.
func newestReceipts(receipts []*w.Record) ([]*w.Record, map[string]error) {
	supplied := make(map[string]*w.Record)
	for _, r := range receipts {
		supplied[r.Digest()] = r
	}
	ordered := slices.Collect(maps.Values(supplied))
	slices.SortFunc(ordered, func(a, b *w.Record) int {
		return bi(a.Str("revision")).Cmp(bi(b.Str("revision")))
	})
	latest := make(map[string]*w.Record)
	rejected := make(map[string]error)
	var before map[string]*w.Record
	var revision string
	for _, r := range ordered {
		if r.Str("revision") != revision {
			revision = r.Str("revision")
			before = maps.Clone(latest)
		}
		previous, err := continues(r, before, supplied)
		if err != nil {
			rejected[r.Digest()] = err
			continue
		}
		delete(latest, previous)
		latest[r.Digest()] = r
	}
	return slices.Collect(maps.Values(latest)), rejected
}

func draftSetAside(e env, c M) any {
	read := draftReplyReader(e, c)
	q, a := e.ok(c["quote"], "wwap.quote"), e.ok(c["acceptance"], "wwap.acceptance")
	ac := w.NewAccount(q, a)
	answers := map[string]*w.Record{}
	names := strs(c["evidence"])
	faults := make([]error, len(names))
	type received struct {
		pos int
		r   *w.Record
	}
	var receipts []received
	for i, name := range names {
		r, err := read(name, "")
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
					receipts = append(receipts, received{i, r})
				}
			}
		}
		faults[i] = err
	}
	// An answer can lower the charge even when it arrived last.
	var checked []*w.Record
	for _, item := range receipts {
		i, r := item.pos, item.r
		if ans := answers[r.Str("answer_digest")]; ans != nil {
			faults[i] = w.CheckReceiptPayees(q, ans, r)
		}
		if faults[i] == nil {
			checked = append(checked, r)
		}
	}
	latest, rejected := newestReceipts(checked)
	for _, item := range receipts {
		if err := rejected[item.r.Digest()]; err != nil {
			faults[item.pos] = err
			delete(rejected, item.r.Digest())
		}
	}
	var errors []any
	for _, err := range faults {
		if err != nil {
			errors = append(errors, w.CodeOf(err))
		}
	}
	t := ac.TotalsFor(latest)
	out := M{"spent": t.Spent.String(), "held": t.Held.String(), "free": t.Free.String()}
	if len(errors) > 0 {
		out["errors"] = errors
	}
	return out
}
