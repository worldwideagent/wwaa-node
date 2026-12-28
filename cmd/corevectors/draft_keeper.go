package main

import w "github.com/worldwideagent/wwaa-node/internal/wwap"

func init() {
	draftGroups["core/record-keepers"] = func(e env, c M) any { return runKeepers(e, c, true) }
}

func providerQuestion(e env, st, result M) bool {
	if result["state"] != "accepted" || st["acceptance"] == nil {
		return false
	}
	q := e.ok(st["record"], "wwap.lookup")
	a := e.ok(st["acceptance"], "wwap.acceptance")
	return q.Str("caller") == a.Str("audience") && q.Str("acceptance_digest") == a.Digest()
}

// Bind the reserve receipt to its recorded decision. The caller rolls
// back the tentative change if these supplied records disagree.
func (change *keeperChange) storeReceipt(e env, issuer string, quotes []string) bool {
	names := strs(change.step["stored"])
	if change.step["do"] != "reserve" || len(names) != 1 {
		return false
	}
	r, err := e.rec(names[0], "wwap.receipt")
	if err != nil || r.Str("issuer") != issuer || r.Str("recorded_at") != change.step["at"] || r.Str("revision") != "1" ||
		r.Str("answer_digest") != "" || r.Map("returned")["amount"] != "0" ||
		!w.Equal(r.Map("charged"), change.reply["charged"]) || !w.Equal(r.Map("still_chargeable"), change.reply["still_chargeable"]) {
		return false
	}
	a := e.ok(change.step["acceptance"], "wwap.acceptance")
	for _, name := range quotes {
		q := e.ok(name, "wwap.quote")
		if q.Digest() == a.Str("quote_digest") && w.CheckReceipt(q, a, r, nil) == nil {
			change.storedReceipt = r.Digest()
			return true
		}
	}
	return false
}

// A stopped keeper cannot sign a receipt, even after a lookup.
func (b *keeperCopy) signReceipt(e env, st M) M {
	if b.stopped {
		return M{"error": w.Busy}
	}
	r, err := e.rec(st["record"], "wwap.receipt")
	if err != nil {
		return refused(err)
	}
	digest := r.Str("acceptance_digest")
	prior := b.recorded(digest)
	if r.Str("issuer") != b.book.Identity || prior["charged"] == nil ||
		!w.Equal(prior["charged"], r.Obj["charged"]) ||
		!w.Equal(prior["still_chargeable"], r.Obj["still_chargeable"]) ||
		r.Map("extensions")[w.ExtChargeUntil] != prior["charge_until"] {
		return M{"error": w.BindingMismatch}
	}
	for i := len(b.log) - 1; i >= 0; i-- {
		change := b.log[i]
		if change.acceptance == digest {
			if change.storedReceipt != r.Digest() {
				return M{"error": w.BindingMismatch}
			}
			a := e.ok(change.step["acceptance"], "wwap.acceptance")
			if r.Str("provider") == a.Str("audience") && r.Str("caller") == a.Str("caller") && r.Str("operation_key") == a.Str("operation_key") {
				return M{"digest": r.Digest()}
			}
			break
		}
	}
	return M{"error": w.BindingMismatch}
}
