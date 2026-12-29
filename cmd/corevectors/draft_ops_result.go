package main

import (
	"fmt"
	"maps"
	"math/big"
	"time"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

// WIR-034. The provider clock decides whether the answer was stored
// in time. The keeper's later charge deadline is a separate clock.
func (o *draftSale) late(now time.Time) bool {
	return !now.Before(w.DeliveryEnd(o.quote, at(o.FirstAccepted)))
}

// Recovered WIR-006 revisions can exceed the node edition's int64.
func (o *draftSale) revision() string {
	if o.shownRevision != "" {
		return o.shownRevision
	}
	return fmt.Sprint(o.Revision)
}

func (o *draftSale) revise(state string, now time.Time) {
	o.shownRevision = new(big.Int).Add(bi(o.revision()), big.NewInt(1)).String()
	o.signed = ""
	o.State, o.RecordedAt = state, w.FormatInstant(now)
	if state == "ready" && o.ReadyAt == "" {
		o.ReadyAt = o.RecordedAt
	}
}

func (o *draftSale) setReceipt(r *w.Record, exact bool) {
	o.Receipt, o.ReceiptDigest = r.Obj, r.Digest()
	o.receipt = ""
	if exact {
		o.receipt = r.Digest()
	}
}

func (x *draftSeller) expire(o *draftSale) {
	if (o.State != "accepted" && o.State != "unknown") || !o.stored.IsZero() || (o.waiting && x.incomplete()) || o.quote == nil || !o.late(x.now) {
		return
	}
	changed := false
	if o.RecordKeeper == o.Provider && o.Price != "0" && o.Receipt == nil {
		// No charge was submitted. Even an unknown effect now frees the money.
		o.setReceipt(result(o.quote, &o.Operation, "failed", nil, x.now).Receipt, false)
		changed = true
	}
	if o.State == "accepted" {
		o.revise("failed", x.now)
	} else if changed {
		o.revise("unknown", x.now)
	}
}

// WIR-013. Check a second name against this sale's acceptance. Keep
// the digest of the signed record when comparing it under the local name.
func (x *draftSeller) readForSale(o *draftSale, name any, typ string) (*w.Record, error) {
	r, err := x.read(name, typ)
	if err != nil || o.acceptance == nil || r.Str("acceptance_digest") == o.acceptance.Digest() {
		return r, err
	}
	if x.matches(r.Str("acceptance_digest"), o.acceptance) {
		r.Obj["acceptance_digest"] = o.acceptance.Digest()
	}
	return r, nil
}

func (x *draftSeller) answerForSale(o *draftSale, name string) (*w.Record, error) {
	if name == "" {
		return nil, nil
	}
	ans, err := x.readForSale(o, name, "wwap.answer")
	if err != nil {
		return nil, err
	}
	return ans, w.CheckAnswer(o.quote, o.acceptance, ans, nil)
}

// WIR-053. A restored provider waits for the latest receipt from the
// external book before charging or returning money.
func (x *draftSeller) progress(o *draftSale, st M) M {
	if st["do"] == "store" {
		if o.stored.IsZero() && (o.State == "accepted" || o.State == "unknown") {
			name := s(st["answer"])
			if _, err := x.answerForSale(o, name); err != nil {
				return refused(err)
			}
			o.storedAnswer = name
			o.stored = x.now
		}
		return draftState(o)
	}
	if o.quote == nil || o.State == "refused" {
		return draftError(w.BindingMismatch)
	}
	candidate := *o
	if st["newest"] != nil {
		newest, err := x.readForSale(o, st["newest"], "wwap.receipt")
		if err != nil {
			return refused(err)
		}
		var previous *w.Record
		if o.receipt != "" && o.Receipt != nil && o.ReceiptDigest == o.receipt {
			previous = must(w.Trusted(must(w.Canonical(o.Receipt)), newest.Type, o.receipt))
			if previous.Str("revision") == newest.Str("revision") && previous.Digest() != newest.Digest() {
				return draftError(w.BindingMismatch)
			}
		}
		if err = w.CheckReceipt(o.quote, o.acceptance, newest, previous); err != nil {
			return refused(err)
		}
		if o.Receipt != nil && (higherSequence(s(o.Receipt["revision"]), newest.Str("revision")) || higherSequence(s(o.Receipt["returned"].(M)["amount"]), s(newest.Map("returned")["amount"]))) {
			return draftError(w.BindingMismatch)
		}
		candidate.setReceipt(newest, true)
	} else if o.checkKeeper && (st["do"] == "refund" || st["state"] == "ready") {
		return draftError(w.Busy)
	}
	var reply M
	switch st["do"] {
	case "finish":
		reply = x.finishSale(&candidate, st)
	case "refund":
		reply = x.refund(&candidate, st)
	case "charge_refused":
		reply = x.refusal(&candidate, st)
	}
	if reply["error"] == nil {
		if st["stored"] != nil && !x.storeRecords(&candidate, st) {
			return draftError(w.BindingMismatch)
		}
		*o = candidate
	}
	return reply
}

func (x *draftSeller) finishSale(o *draftSale, st M) M {
	state := s(st["state"])
	if err := w.CheckTransition(o.State, state); err != nil {
		return refused(err)
	}
	name := s(st["answer"])
	if name == "" && state == "ready" {
		name = o.storedAnswer
	}
	ans, err := x.answerForSale(o, name)
	if err != nil {
		return refused(err)
	}
	res := result(o.quote, &o.Operation, state, ans, x.now)
	if state == "ready" {
		if o.stored.IsZero() {
			o.stored = x.now
		}
		if ans == nil {
			ans = res.Answer
		} else {
			o.answer = ans.Digest()
		}
		_, amount, err := w.ChargeOf(o.quote, ans)
		if err != nil {
			return refused(err)
		}
		if amount.Sign() > 0 && (o.late(o.stored) || (ans.Str("issued_at") != "" && o.late(ans.Time("issued_at")))) {
			return draftError(w.NotAuthorized)
		}
		o.Answer, o.AnswerDigest = ans.Obj, ans.Digest()
	}
	switch {
	case st["receipt"] != nil:
		r, err := x.readForSale(o, st["receipt"], "wwap.receipt")
		if err != nil {
			return refused(err)
		}
		if err = w.CheckReceipt(o.quote, o.acceptance, r, nil); err != nil {
			return refused(err)
		}
		if r.Map("still_chargeable")["amount"] != "0" || res.Receipt == nil || !w.Equal(r.Map("charged"), res.Receipt.Map("charged")) {
			return draftError(w.BindingMismatch)
		}
		o.setReceipt(r, true)
	case res.Receipt != nil:
		if o.RecordKeeper != o.Provider {
			if o.Receipt != nil && o.Receipt["still_chargeable"].(M)["amount"] == "0" {
				if !w.Equal(o.Receipt["charged"], res.Receipt.Map("charged")) {
					return draftError(w.BindingMismatch)
				}
				break
			}
			res.Receipt.Obj["issuer"] = o.RecordKeeper
			res.Receipt = w.Bare("wwap.receipt", res.Receipt.Obj)
		}
		o.setReceipt(res.Receipt, false)
	}
	// An explicit answer and charge must agree before the provider
	// reports ready (WIR-034). A matching total alone is insufficient.
	rc := &w.Record{Obj: o.Receipt}
	if state == "ready" && name != "" && o.receipt != "" && rc.Map("charged")["amount"] != "0" {
		// Compute the second name from the original signed answer, before
		// readForSale translated the acceptance name for the local check.
		if draftImplements(x.c, draftTestAlgorithm) &&
			rc.Str("answer_digest") == draftDigest(x.e.recs[name].(M), draftTestAlgorithm) {
			rc.Obj = maps.Clone(rc.Obj)
			rc.Obj["answer_digest"] = ans.Digest()
		}
		if err := w.CheckReceiptPayees(o.quote, ans, rc); err != nil {
			return refused(err)
		}
	}
	o.revise(state, x.now)
	return draftState(o)
}

// A transport error on its own says nothing. The signed refusal of the
// keeper must concern this acceptance and cannot override a charge.
func (x *draftSeller) refusal(o *draftSale, st M) M {
	if o.RecordKeeper == o.Provider || o.stored.IsZero() || (o.State != "accepted" && o.State != "unknown") {
		return draftError(w.BindingMismatch)
	}
	if st["refusal"] == nil {
		return draftState(o)
	}
	r, err := x.readForSale(o, st["refusal"], "wwap.operation")
	if err != nil {
		return refused(err)
	}
	if r.Str("issuer") != o.RecordKeeper || r.Str("state") != "refused" || w.CheckOperation(o.quote, o.acceptance, r) != nil {
		return draftError(w.BindingMismatch)
	}
	if o.Receipt == nil || o.Receipt["charged"].(M)["amount"] == "0" {
		o.Receipt, o.ReceiptDigest, o.receipt = nil, "", ""
		o.stored = time.Time{}
		o.revise("failed", x.now)
	}
	return draftState(o)
}

// amount is the intended cumulative return. Only the positive remainder
// relative to the last known receipt is an additional effect.
func (x *draftSeller) refund(o *draftSale, st M) M {
	if o.Receipt == nil {
		return draftError(w.BindingMismatch)
	}
	requested := bi(st["amount"])
	if requested.Cmp(bi(o.Receipt["charged"].(M)["amount"])) > 0 {
		return draftError(w.BindingMismatch)
	}
	delta := new(big.Int).Sub(requested, bi(o.Receipt["returned"].(M)["amount"]))
	if delta.Sign() <= 0 {
		return M{"returns": "0"}
	}
	if st["receipt"] != nil {
		r, err := x.readForSale(o, st["receipt"], "wwap.receipt")
		if err != nil {
			return refused(err)
		}
		var previous *w.Record
		if o.receipt != "" && o.ReceiptDigest == o.receipt {
			previous = must(w.Trusted(must(w.Canonical(o.Receipt)), r.Type, o.receipt))
		}
		if err = w.CheckReceipt(o.quote, o.acceptance, r, previous); err != nil {
			return refused(err)
		}
		if r.Map("returned")["amount"] != requested.String() || !higherSequence(r.Str("revision"), s(o.Receipt["revision"])) || !w.Equal(r.Map("charged"), o.Receipt["charged"]) {
			return draftError(w.BindingMismatch)
		}
		o.setReceipt(r, true)
	} else {
		next := maps.Clone(o.Receipt)
		returned := maps.Clone(next["returned"].(M))
		returned["amount"] = requested.String()
		next["returned"], next["previous"] = returned, o.ReceiptDigest
		next["revision"] = new(big.Int).Add(bi(next["revision"]), big.NewInt(1)).String()
		next["recorded_at"] = w.FormatInstant(x.now)
		if next["charged"].(M)["amount"] == requested.String() {
			next["status"] = "reversed"
		}
		o.setReceipt(w.Bare("wwap.receipt", next), false)
	}
	o.revise(o.State, x.now)
	return M{"returns": delta.String()}
}

func (x *draftSeller) giveBack(st M) M {
	record := x.e.ok(st["record"], "wwap.operation")
	look := x.e.ok(st["lookup"], "wwap.lookup")
	if look.Str("caller") != record.Str("caller") {
		return draftError(w.NotAuthorized)
	}
	if record.Str("issuer") != x.quotes[0].Str("issuer") || look.Str("audience") != record.Str("issuer") ||
		look.Str("acceptance_digest") != record.Str("acceptance_digest") || look.Str("operation_key") != record.Str("operation_key") {
		return draftError(w.BindingMismatch)
	}
	if !x.fresh(look) {
		return draftError(w.NotCurrent)
	}
	var receipt *w.Record
	if st["receipt"] != nil {
		receipt = x.e.ok(st["receipt"], "wwap.receipt")
	}
	if (receipt == nil && record.Str("receipt_digest") != "") ||
		(receipt != nil && (receipt.Digest() != record.Str("receipt_digest") || receipt.Str("acceptance_digest") != record.Str("acceptance_digest") || receipt.Str("caller") != record.Str("caller") || receipt.Str("provider") != record.Str("issuer") || receipt.Str("operation_key") != record.Str("operation_key"))) {
		return draftError(w.BindingMismatch)
	}
	o := x.find(record.Str("caller"), record.Str("operation_key"))
	if o != nil && o.AcceptanceDigest != record.Str("acceptance_digest") {
		return draftError(w.OperationKeyConflict)
	}
	if o != nil && o.quote != nil {
		if err := w.CheckOperation(o.quote, o.acceptance, record); err != nil {
			return refused(err)
		}
		if receipt != nil {
			if err := w.CheckReceipt(o.quote, o.acceptance, receipt, nil); err != nil {
				return refused(err)
			}
		}
	}
	if o == nil {
		o = &draftSale{Operation: w.Operation{Caller: look.Str("caller"), Provider: record.Str("issuer"), Key: record.Str("operation_key"), AcceptanceDigest: record.Str("acceptance_digest")}, keys: map[string]bool{}}
		x.sales = append(x.sales, o)
	}
	if o.revision() == record.Str("revision") && ((o.signed != "" && record.Digest() != o.signed) || o.State != record.Str("state")) {
		return draftError(w.BindingMismatch)
	}
	if !higherSequence(o.revision(), record.Str("revision")) {
		if o.State != "" && o.State != record.Str("state") && w.CheckTransition(o.State, record.Str("state")) != nil {
			return draftError(w.BindingMismatch)
		}
		o.State, o.RecordedAt, o.ID = record.Str("state"), record.Str("recorded_at"), record.Str("operation_id")
		o.shownRevision = record.Str("revision")
		o.signed, o.answer = record.Digest(), record.Str("answer_digest")
		o.AnswerDigest = o.answer
		if o.State == "ready" && o.ReadyAt == "" {
			o.ReadyAt = o.RecordedAt
		}
		if receipt != nil {
			o.setReceipt(receipt, true)
		}
	}
	o.waiting = false
	return draftState(o)
}

// WIR-038. Bind the actual signed bodies before accepting any request
// to sign them again. The candidate only becomes visible on success.
func (x *draftSeller) storeRecords(o *draftSale, st M) bool {
	byType := map[string]*w.Record{}
	for _, name := range strs(st["stored"]) {
		r, err := x.readForSale(o, name, "")
		if err != nil || byType[r.Type] != nil || (r.Type != "wwap.operation" && r.Type != "wwap.receipt" && r.Type != "wwap.answer") {
			return false
		}
		byType[r.Type] = r
	}
	op, ans, rc := byType["wwap.operation"], byType["wwap.answer"], byType["wwap.receipt"]
	if op == nil || op.Str("issuer") != o.Provider || w.CheckOperation(o.quote, o.acceptance, op) != nil ||
		op.Str("state") != o.State || op.Str("revision") != o.revision() || op.Str("recorded_at") != o.RecordedAt {
		return false
	}
	if (ans != nil) != (o.State == "ready") || (rc != nil) != (o.Receipt != nil) {
		return false
	}
	if ans != nil {
		if op.Str("answer_digest") != ans.Digest() || (o.answer != "" && ans.Digest() != o.answer) ||
			w.CheckAnswer(o.quote, o.acceptance, ans, nil) != nil || ans.Time("issued_at").After(op.Time("recorded_at")) {
			return false
		}
		o.Answer, o.AnswerDigest, o.answer = ans.Obj, ans.Digest(), ans.Digest()
	}
	if rc != nil {
		if op.Str("receipt_digest") != rc.Digest() || (o.receipt != "" && rc.Digest() != o.receipt) ||
			rc.Str("answer_digest") != o.answer || w.CheckReceipt(o.quote, o.acceptance, rc, nil) != nil ||
			rc.Time("recorded_at").After(op.Time("recorded_at")) {
			return false
		}
		for _, field := range []string{"charged", "returned", "still_chargeable", "payees"} {
			if !w.Equal(o.Receipt[field], rc.Obj[field]) {
				return false
			}
		}
		o.setReceipt(rc, true)
	}
	o.ID, o.signed = op.Str("operation_id"), op.Digest()
	return true
}

// WIR-038. A request to sign a record again cannot supply its own
// evidence of issuance. Only a digest already in the history qualifies.
func (x *draftSeller) signAgain(st M) M {
	r, err := x.read(st["record"], "")
	if err != nil {
		return refused(err)
	}
	if r.Type == "wwap.quote" {
		x.view()
		q, err := x.p.SignAgain(r)
		if err != nil {
			return refused(err)
		}
		return M{"digest": q.Digest()}
	}
	caller := r.Str("caller")
	if r.Type == "wwap.answer" {
		caller = r.Str("audience")
	}
	o := x.find(caller, r.Str("operation_key"))
	if o == nil || o.quote == nil || r.Str("issuer") != o.Provider || !x.matches(r.Str("acceptance_digest"), o.acceptance) {
		return draftError(w.BindingMismatch)
	}
	var issued string
	switch r.Type {
	case "wwap.operation":
		issued = o.signed
	case "wwap.answer":
		if o.State == "ready" {
			issued = o.answer
		}
	case "wwap.receipt":
		if o.Receipt != nil {
			issued = o.receipt
		}
	}
	if issued == "" || r.Digest() != issued {
		return draftError(w.BindingMismatch)
	}
	return M{"digest": issued}
}
