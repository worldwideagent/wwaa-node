package main

import (
	"maps"
	"slices"
	"strings"
	"time"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

func init() { draftGroups["core/operations"] = draftOperations }

// The exercise assumes verified records, one provider and serialized steps.
// Keep a separate snapshot of the decision, the time the content became
// available for charging, and the recovery obligations of the provider.
type draftSale struct {
	w.Operation
	quote, acceptance    *w.Record
	stored               time.Time
	storedAnswer         string // input record name, when supplied at store
	waiting, checkKeeper bool
	keys                 map[string]bool
	// Exact signed records are not supplied for every simulated transition.
	signed, answer, receipt string
	shownRevision           string
}

type draftSeller struct {
	seller
	sales, backup, missing []*draftSale
	restored               *time.Time
	announced              time.Time
	rebuilding             bool
	nonces                 map[[2]string]time.Time
}

func draftOperations(e env, c M) any {
	x := &draftSeller{seller: seller{e: e, c: c, seq: "0", revs: []any{}}, nonces: map[[2]string]time.Time{}}
	for _, name := range strs(c["quotes"]) {
		x.quotes = append(x.quotes, e.ok(name, "wwap.quote"))
	}
	return steps(c, func(st M) any {
		x.now = at(st["at"])
		for _, sale := range x.sales {
			x.expire(sale)
		}
		return x.decide(st)
	})
}

func draftState(o *draftSale) M { return M{"state": o.State} }
func draftError(code string) M  { return M{"error": code} }

func (x *draftSeller) find(caller, key string) *draftSale {
	for _, o := range x.sales {
		if o.Caller == caller && o.Key == key {
			return o
		}
	}
	return nil
}

func (x *draftSeller) target(st M) *draftSale {
	if st["of"] == nil {
		if len(x.sales) == 0 {
			return nil
		}
		return x.sales[0]
	}
	a := x.e.ok(st["of"], "wwap.acceptance")
	o := x.find(a.Str("caller"), a.Str("operation_key"))
	if o != nil && o.AcceptanceDigest == a.Digest() {
		return o
	}
	return nil
}

// Load a view into the original provider to reuse its acceptance rules,
// balance checks and pagination. WIR-022 counts a repeated acceptance
// against every working key that signed it, including after the decision.
func (x *draftSeller) view() {
	x.open()
	if x.rebuilding {
		x.p.Announced, x.p.Restored = x.announced, *x.restored
	}
	for _, o := range x.sales {
		op := o.Operation
		if o.quote != nil {
			op.QuoteDigest = o.quote.Digest()
		}
		if x.del != nil {
			key := s(x.del.Map("key")["key_id"])
			if o.keys[key] {
				op.SpendKey = key
			}
		}
		x.p.Rebuild(false, &op)
	}
}

func (x *draftSeller) matches(digest string, r *w.Record) bool {
	if r == nil {
		return false
	}
	if digest == r.Digest() {
		return true
	}
	name, _, _ := strings.Cut(digest, ":")
	return draftImplements(x.c, name) && draftDigest(r.Obj, name) == digest
}

func (x *draftSeller) accept(st M) M {
	a, err := x.read(st["acceptance"], "wwap.acceptance")
	if err != nil {
		return refused(err)
	}
	x.del = nil
	if st["delegation"] != nil {
		x.del = x.e.ok(st["delegation"], "wwap.delegation")
		x.known = append(x.known, x.del)
	}
	x.view()
	var quote *w.Record
	for _, q := range x.quotes {
		if x.matches(a.Str("quote_digest"), q) {
			quote = q
			if a.Str("quote_digest") != q.Digest() {
				// Also index the same unmodified record under the caller's digest.
				alias := must(w.Trusted(must(w.Canonical(q.Obj)), q.Type, a.Str("quote_digest")))
				if err := x.p.AddQuote(alias); err != nil {
					return refused(err)
				}
			}
			break
		}
	}
	o := x.find(a.Str("caller"), a.Str("operation_key"))
	if o == nil && quote != nil && a.Str("caller") == quote.Str("caller") && a.Str("audience") == x.p.Identity {
		for _, other := range x.sales {
			if other.quote == quote && other.State != "refused" {
				return draftError(w.OperationKeyConflict)
			}
		}
		// WIR-053. Rebuilding brings back decisions, not unused quotes.
		// In the same second the quote could predate the restore.
		if x.restored != nil && !quote.Time("issued_at").After(*x.restored) {
			return draftError(w.QuoteExpired)
		}
	}
	op, err := x.p.Accept(a, nil)
	if err != nil {
		return refused(err)
	}
	if o == nil {
		o = &draftSale{Operation: *op, quote: quote, acceptance: a, keys: map[string]bool{}}
		x.sales = append(x.sales, o)
	}
	if x.del != nil && o.State != "refused" {
		if o.keys == nil {
			o.keys = map[string]bool{}
		}
		o.keys[s(x.del.Map("key")["key_id"])] = true
	}
	return draftState(o)
}

func (x *draftSeller) read(name any, typ string) (*w.Record, error) {
	if draftImplements(x.c, draftTestAlgorithm) {
		return draftRecord(x.e, name, typ)
	}
	return x.e.rec(name, typ)
}

func (x *draftSeller) fresh(r *w.Record) bool {
	key := [2]string{r.Str("caller"), r.Str("nonce")}
	issued := r.Time("issued_at")
	if x.now.Sub(issued).Abs() > w.Skew || !x.now.After(x.nonces[key]) {
		return false
	}
	x.nonces[key] = issued.Add(w.Skew)
	return true
}

func (x *draftSeller) query(st M, typ string) M {
	r, err := x.read(st["record"], typ)
	if err != nil {
		return refused(err)
	}
	if r.Str("audience") != x.quotes[0].Str("issuer") {
		return draftError(w.BindingMismatch)
	}
	if typ == "wwap.close" {
		if err := w.CheckNow(r, x.now); err != nil {
			return refused(err)
		}
	} else if !x.fresh(r) {
		return draftError(w.NotCurrent)
	}
	if o := x.find(r.Str("caller"), r.Str("operation_key")); o != nil {
		if r.Str("acceptance_digest") != o.AcceptanceDigest && !x.matches(r.Str("acceptance_digest"), o.acceptance) {
			return draftError(w.OperationKeyConflict)
		}
		if st["do"] == "show_receipt" {
			return M{"receipt": orNull(o.ReceiptDigest)}
		}
		return draftState(o)
	}
	if x.incomplete() {
		return draftError(w.Busy)
	}
	if typ != "wwap.close" {
		return draftError(w.OperationNotFound)
	}
	// WIR-040 protects an early close even at a slower clock.
	for _, q := range x.quotes {
		if q.Str("caller") == r.Str("caller") && !x.now.After(q.Time("expires_at").Add(2*w.Skew)) {
			op := w.Operation{State: "refused", Provider: r.Str("audience"), Caller: r.Str("caller"), Key: r.Str("operation_key"), AcceptanceDigest: r.Str("acceptance_digest"), Revision: 1}
			x.sales = append(x.sales, &draftSale{Operation: op})
			break
		}
	}
	return M{"state": "refused"}
}

func (x *draftSeller) list(st M) M {
	q := x.e.ok(st["record"], "wwap.open-operations")
	if q.Str("audience") != x.quotes[0].Str("issuer") {
		return draftError(w.BindingMismatch)
	}
	if !x.fresh(q) {
		return draftError(w.NotCurrent)
	}
	x.view()
	other := x.p.Other(q.Str("caller"))
	if q.Obj["since"] != nil {
		payments, _ := x.c["payments"].([]any)
		for _, item := range payments {
			p := item.(M)
			if !at(p["booked_at"]).Before(q.Time("since")) {
				zero := maps.Clone(p["amount"].(M))
				zero["amount"] = "0"
				other = append(other, M{"digest": p["digest"], "type": "wwap.payment", "open": zero})
			}
		}
	}
	x.p.Other = func(string) []M { return other }
	out, err := x.step(st)
	if err != nil {
		return refused(err)
	}
	return out.(M)
}

func (x *draftSeller) decide(st M) M {
	switch st["do"] {
	case "accept":
		return x.accept(st)
	case "lookup", "show_receipt":
		return x.query(st, "wwap.lookup")
	case "close":
		return x.query(st, "wwap.close")
	case "open_operations":
		return x.list(st)
	case "sign_again":
		return x.signAgain(st)
	case "give_back":
		return x.giveBack(st)
	case "back_up":
		x.backup = cloneSales(x.sales)
	case "restore":
		x.restoreSales(st)
	case "announce":
		x.announced = x.e.ok(st["record"], "wwap.manifest").Time("issued_at")
	case "rebuild":
		x.rebuildSales()
	case "pause": // WIR-057 does not extend the provider's own time.
	case "store", "finish", "refund", "charge_refused":
		o := x.target(st)
		if o == nil {
			return draftError(w.OperationNotFound)
		}
		if o.waiting && x.incomplete() {
			return draftError(w.Busy)
		}
		return x.progress(o, st)
	default:
		panic("operations: unexpected step " + s(st["do"]))
	}
	return M{"operations": int64(len(x.sales))}
}

// cloneSales copies the mutable decision and key set. Record bodies and
// their monetary values are immutable, replaced as a whole on revision.
func cloneSales(sales []*draftSale) []*draftSale {
	out := slices.Clone(sales)
	for i, o := range sales {
		copy := *o
		copy.keys = maps.Clone(o.keys)
		out[i] = &copy
	}
	return out
}

func (x *draftSeller) incomplete() bool {
	return x.rebuilding && (x.announced.IsZero() || x.now.Before(x.announced.Add(90*24*time.Hour)))
}

func (x *draftSeller) restoreSales(st M) {
	// A second interruption must not erase the pre-restore history.
	x.missing = append(x.missing, x.sales...)
	x.sales = cloneSales(x.backup)
	if st["keep"] != nil {
		// The shorter exercise names the decisions retained at restore.
		x.sales = nil
		for _, name := range strs(st["keep"]) {
			a := x.e.ok(name, "wwap.acceptance")
			for i := len(x.missing) - 1; i >= 0; i-- {
				o := x.missing[i]
				if o.AcceptanceDigest == a.Digest() {
					x.sales = append(x.sales, o)
					break
				}
			}
		}
		x.sales = cloneSales(x.sales)
	}
	x.restored, x.announced = new(x.now), time.Time{}
	x.rebuilding = true
	for _, o := range x.sales {
		o.checkKeeper = o.Price != "0" && o.RecordKeeper != o.Provider
		o.waiting = o.State == "accepted" || o.State == "unknown" || (o.Price != "0" && o.RecordKeeper == o.Provider)
	}
}

func (x *draftSeller) rebuildSales() {
	for _, old := range x.missing {
		current := x.find(old.Caller, old.Key)
		if current == nil {
			x.sales = append(x.sales, old)
		} else if old.AcceptanceDigest == current.AcceptanceDigest && higherSequence(old.revision(), current.revision()) {
			*current = *old
		}
	}
	x.missing = nil
	x.rebuilding = false
}
