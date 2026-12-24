// Command corevectors runs the vector files of WWAP Core:
//
//	corevectors ../spec/vectors core/        every group
//	corevectors ../spec/vectors core/lists v  one group with the names of the good cases
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

type M = map[string]any

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func at(v any) time.Time { return must(w.ParseInstant(v.(string))) }

func s(v any) string { x, _ := v.(string); return x }

func bi(v any) *big.Int {
	n, ok := new(big.Int).SetString(s(v), 10)
	if !ok {
		panic("number")
	}
	return n
}

func strs(v any) []string {
	out := []string{}
	a, _ := v.([]any)
	for _, x := range a {
		out = append(out, x.(string))
	}
	return out
}

func anys(v []string) []any {
	out := []any{}
	for _, x := range v {
		out = append(out, x)
	}
	return out
}

func refused(err error) any { return M{"error": w.CodeOf(err)} }

func accepted(err error) any {
	if err != nil {
		return refused(err)
	}
	return M{"accepted": true}
}

type env struct{ recs M }

// rec parses a named record from its canonical bytes, as if it had been received.
func (e env) rec(name any, typ string) (*w.Record, error) {
	o, ok := e.recs[name.(string)]
	if !ok {
		panic("no record " + name.(string))
	}
	return w.ParseRecord(must(w.Canonical(o)), typ)
}

func (e env) ok(name any, typ string) *w.Record { return must(e.rec(name, typ)) }

func (e env) evidence(v any) (*w.Evidence, error) {
	m := M{}
	o, _ := v.(M)
	for _, k := range []string{"identity_records", "delegations", "revocations"} {
		l := []any{}
		for _, n := range strs(o[k]) {
			l = append(l, e.recs[n])
		}
		m[k] = l
	}
	return w.ParseEvidenceBytes(must(w.Canonical(m)))
}

func main() {
	root, only := os.Args[1], ""
	if len(os.Args) > 2 {
		only = os.Args[2]
	}
	verbose := len(os.Args) > 3
	failed := 0
	files, _ := filepath.Glob(filepath.Join(root, "*", "*.json"))
	sort.Strings(files)
	for _, f := range files {
		name := filepath.Base(filepath.Dir(f)) + "/" + strings.TrimSuffix(filepath.Base(f), ".json")
		if only != "" && !strings.Contains(name, only) {
			continue
		}
		b := must(os.ReadFile(f))
		v, err := w.ParseStrictDepth(b, 300)
		if err != nil {
			fmt.Println(name, "file not readable:", err)
			continue
		}
		d := v.(M)
		recs, _ := d["records"].(M)
		e := env{recs}
		run := groups[name]
		good, bad := 0, []string{}
		cases := d["cases"].([]any)
		for _, x := range cases {
			c := x.(M)
			got, want := attempt(run, e, c), c["expect"]
			if steps, ok := c["steps"].([]any); ok {
				l := []any{}
				for _, st := range steps {
					l = append(l, st.(M)["expect"])
				}
				want = l
			}
			if w.Equal(got, want) {
				good++
				if verbose {
					fmt.Println("   ok", c["id"])
				}
				continue
			}
			g, _ := w.Canonical(got)
			t, _ := w.Canonical(want)
			bad = append(bad, fmt.Sprintf("   FAIL %v\n      got  %.900s\n      want %.900s", c["id"], g, t))
		}
		fmt.Printf("%-24s %d of %d\n", name, good, len(cases))
		for _, l := range bad {
			fmt.Println(l)
		}
		failed += len(bad)
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func attempt(f func(env, M) any, e env, c M) (out any) {
	defer func() {
		if r := recover(); r != nil {
			out = M{"panic": fmt.Sprint(r)}
		}
	}()
	return f(e, c)
}

func steps(c M, f func(st M) any) any {
	out := []any{}
	for _, x := range c["steps"].([]any) {
		out = append(out, f(x.(M)))
	}
	return out
}

func unhex(v any) []byte { return must(hex.DecodeString(v.(string))) }

var groups = map[string]func(env, M) any{
	"core/digests": func(_ env, c M) any {
		switch {
		case c["record"] != nil:
			r := c["record"].(M)
			p := must(w.SignedBytes(fmt.Sprintf("%v/%v", r["type"], r["version"]), r))
			return M{"signed_bytes": hex.EncodeToString(p), "digest": must(w.RecordDigest(r))}
		case c["public_key"] != nil:
			return M{"key_id": w.KeyID(s(c["suite"]), must(w.B64Decode(s(c["public_key"]))))}
		}
		return M{"digest": w.RawDigest(unhex(c["bytes"]))}
	},
	"core/encoding": func(_ env, c M) any {
		v, err := w.ParseStrict(unhex(c["bytes"]))
		if err != nil {
			return refused(err)
		}
		if _, ok := v.(M); !ok {
			return M{"error": w.Malformed} // a record is one JSON object
		}
		return M{"canonical": hex.EncodeToString(must(w.Canonical(v)))}
	},
	"core/forms": func(_ env, c M) any {
		b := must(w.Canonical(c["record"]))
		if f, ok := c["fill"].(M); ok {
			t := []byte(s(f["replace"]))
			n := (int(f["size"].(int64)) - len(b)) / len(t)
			b = bytes.Replace(b, t, bytes.Repeat(t, n+1), 1)
		}
		_, err := w.ParseRecord(b, s(c["expected_type"]))
		return accepted(err)
	},
	"core/frames": func(_ env, c M) any {
		f, err := w.DecodeFrame(unhex(c["bytes"]))
		if err != nil {
			return refused(err)
		}
		return M{"operation": int64(f.Op), "response": f.Response, "body": f.Body}
	},
	"core/signatures": func(_ env, c M) any {
		pk, e1 := w.B64Decode(s(c["public_key"]))
		sig, e2 := w.B64Decode(s(c["signature"]))
		return M{"valid": e1 == nil && e2 == nil && w.VerifyRaw(s(c["suite"]), pk, unhex(c["message"]), sig)}
	},
	"core/identities": func(e env, c M) any {
		now := at("2027-06-01T00:00:00Z")
		st := w.NewStore(w.Policy{})
		if c["confirmed"] != nil {
			if err := st.Merge(must(e.evidence(M{"identity_records": c["confirmed"]})), now); err != nil {
				panic(err)
			}
		}
		ev, err := e.evidence(M{"identity_records": c["identity_records"]})
		if err != nil {
			return refused(err)
		}
		if err := st.Merge(ev, now); err != nil {
			return refused(err)
		}
		if len(ev.IdentityRecords) == 0 {
			ev = must(e.evidence(M{"identity_records": c["confirmed"]}))
		}
		name := w.SignerOf(ev.IdentityRecords[0])
		if st.ForkOf(name) != nil {
			return M{"error": w.IdentityForked}
		}
		cur := st.Current(name)
		ids := []any{}
		for _, k := range cur.Arr("keys") {
			ids = append(ids, k.(M)["key_id"])
		}
		return M{"identity": name, "sequence": cur.Str("sequence"), "key_ids": ids, "threshold": cur.Int("threshold")}
	},
	"core/signers": func(e env, c M) any {
		now := at(c["at"])
		st := w.NewStore(w.Policy{})
		if h, ok := c["held"].(M); ok {
			held := M{"identity_records": h["identity_records"], "delegations": h["delegations"], "revocations": h["revocations"]}
			if h["identity_records"] == nil { // what was verified before was verified with these
				held["identity_records"] = c["evidence"].(M)["identity_records"]
			}
			// A key change to a suite that is not implemented ends the old keys and is
			// refused (WIR-019), so this error belongs to the state.
			if err := st.Merge(must(e.evidence(held)), now); err != nil && w.CodeOf(err) != w.UnsupportedSuite {
				panic(err)
			}
		}
		r, err := e.rec(c["record"], s(c["expected_type"]))
		if err != nil {
			return refused(err)
		}
		ev, err := e.evidence(c["evidence"])
		if err == nil {
			err = st.Merge(ev, now)
		}
		if err == nil {
			_, err = st.VerifyRecord(r, now)
		}
		return accepted(err)
	},
	"core/manifests": func(e env, c M) any {
		now := at(c["at"])
		st := w.NewStore(w.Policy{})
		var held *w.Record
		if c["held"] != nil {
			held = e.ok(c["held"], "wwap.manifest")
			if err := w.CheckManifest(st, held, "", nil, now); err != nil {
				panic(err)
			}
		}
		m, err := e.rec(c["manifest"], "wwap.manifest")
		if err == nil {
			err = w.CheckManifest(st, m, "", held, now)
		}
		if err != nil {
			return refused(err)
		}
		return M{"identity": m.Str("issuer"), "sequence": st.Current(m.Str("issuer")).Str("sequence")}
	},
	"core/requests": func(e env, c M) any {
		r, err := e.rec(c["request"], "wwap.request")
		if err != nil {
			return refused(err)
		}
		offer := w.OfferOf(e.ok(c["manifest"], "wwap.manifest"))
		offer.Free = c["free"] == true
		return accepted(w.CheckRequest(r, unhex(c["input"]), offer, at(c["at"])))
	},
	"core/quotes": func(e env, c M) any {
		q, err := e.rec(c["quote"], "wwap.quote")
		if err != nil {
			return refused(err)
		}
		assets := map[string]int64{}
		for _, a := range c["assets"].([]any) {
			assets[s(a.(M)["asset_id"])] = a.(M)["exponent"].(int64)
		}
		return accepted(w.CheckQuote(e.ok(c["request"], "wwap.request"), q, assets, at(c["at"])))
	},
	"core/replies": func(e env, c M) any {
		q, a := e.ok(c["quote"], "wwap.quote"), e.ok(c["acceptance"], "wwap.acceptance")
		r, err := e.rec(c["record"], s(c["expected_type"]))
		if err != nil {
			return refused(err)
		}
		switch r.Type {
		case "wwap.answer":
			var content []byte
			if c["content"] != nil {
				content = append([]byte{}, unhex(c["content"])...)
			}
			return accepted(w.CheckAnswer(q, a, r, content))
		case "wwap.operation":
			return accepted(w.CheckOperation(q, a, r))
		}
		return accepted(w.CheckReceipt(q, a, r, nil))
	},
	"core/set-aside": func(e env, c M) any {
		ac := w.NewAccount(e.ok(c["quote"], "wwap.quote"), e.ok(c["acceptance"], "wwap.acceptance"))
		errs := []any{}
		for _, n := range c["evidence"].([]any) {
			r, err := e.rec(n, "")
			if err == nil {
				switch r.Type {
				case "wwap.operation":
					err = ac.ApplyOperation(r)
				case "wwap.receipt":
					err = ac.ApplyReceipt(r)
				}
			}
			if err != nil {
				errs = append(errs, w.CodeOf(err))
			}
		}
		t := ac.Totals()
		out := M{"spent": t.Spent.String(), "held": t.Held.String(), "free": t.Free.String()}
		if len(errs) > 0 || c["expect"].(M)["errors"] != nil {
			out["errors"] = errs
		}
		return out
	},
	"core/bodies": func(_ env, c M) any {
		body, ok := c["body"].(M)
		if !ok {
			return M{"error": w.Malformed}
		}
		code, isError, err := w.CheckBody(s(c["operation"]), c["reply"] == true, body)
		switch {
		case err != nil:
			return refused(err)
		case !isError:
			return M{"body": "success"}
		case code == "":
			return M{"body": "error", "code": nil}
		}
		return M{"body": "error", "code": code}
	},
	"core/conversions": func(_ env, c M) any {
		amount, err := w.ConvertAmount(s(c["amount"]), c["exponent"].(int64), c["target_exponent"].(int64))
		if err != nil {
			return refused(err)
		}
		return amount
	},
	"core/lists": func(e env, c M) any {
		var revs []*w.Record
		for _, n := range strs(c["revocations"]) {
			revs = append(revs, e.ok(n, "wwap.revocation"))
		}
		list, err := e.rec(c["list"], "wwap.open-operations-list")
		if err != nil {
			return refused(err)
		}
		applied, next, err := w.CheckOpenList(e.ok(c["question"], "wwap.open-operations"), list, revs, s(c["identity_sequence"]))
		if err != nil {
			return refused(err)
		}
		return M{"change_applied": applied, "ask_after": orNull(next)}
	},
	"core/operations":     operations,
	"core/record-keepers": keepers,
	"trade/holds":         holds,
	"trade/reservations":  reservations,
	"trade/shares": func(_ env, c M) any {
		var ws []*big.Int
		for _, x := range strs(c["weights"]) {
			ws = append(ws, bi(x))
		}
		out := []any{}
		for _, x := range w.Share(bi(c["amount"]), ws) {
			out = append(out, x.String())
		}
		return out
	},
	"trade/allowances": func(_ env, c M) any {
		var ps []w.Payment
		for i, x := range c["payments"].([]any) {
			p := x.(M)
			ps = append(ps, w.Payment{Digest: s(p["digest"]), Previous: fmt.Sprint(i), Amount: bi(p["amount"]), Sequence: bi(p["sequence"]), Presented: at("2027-01-01T00:00:00Z")})
		}
		r := w.SettleOffline(bi(c["ceiling"]), s(c["overflow"]), at("2027-01-02T00:00:00Z"), ps)
		paid := M{}
		for k, v := range r.Paid {
			paid[k] = v.String()
		}
		return M{"paid": paid, "returned": r.ToOwner.String()}
	},
	"trade/clearing": func(_ env, c M) any {
		return accepted(w.CheckProposalForm(w.Bare("wwap.clearing-proposal", M{"entries": c["entries"], "positions": c["positions"]})))
	},
	"trade/funding": func(_ env, c M) any {
		var ps []w.Pledge
		for _, x := range c["pledges"].([]any) {
			p := x.(M)
			q := w.Pledge{Digest: s(p["digest"]), Keeper: s(p["record_keeper"]), Counted: bi(p["counted"])}
			if p["held_at"] != nil {
				q.HeldAt = at(p["held_at"])
			}
			ps = append(ps, q)
		}
		res, sum, in := w.FundingResult(bi(c["minimum"]), strs(c["record_keepers"]), at(c["closes_at"]), ps)
		return M{"result": res, "counted_total": sum.String(), "pledges": anys(in)}
	},
	"trade/orders": func(_ env, c M) any {
		o := w.Bare("wwap.order", c["order"].(M))
		if err := w.CheckOrder(o); err != nil {
			return refused(err)
		}
		var cs []*w.Record
		for who, ids := range c["consents"].(M) {
			cs = append(cs, w.Bare("wwap.order-consent", M{"order_digest": o.Digest(), "issuer": who, "slice_ids": ids}))
		}
		return accepted(w.CheckConsents(o, cs))
	},
	"trade/reviews": func(_ env, c M) any {
		iss, src := map[string]string{}, map[string][]string{}
		for d, x := range c["modules"].(M) {
			iss[d], src[d] = s(x.(M)["issuer"]), strs(x.(M)["sources"])
		}
		var ns []w.StoredNotice
		for _, x := range c["notices"].([]any) {
			n := x.(M)
			ns = append(ns, w.StoredNotice{Digest: s(n["digest"]), Kind: s(n["kind"]), Subject: s(n["subject"]), Issuer: s(n["issuer"])})
		}
		return anys(w.NeedReview(iss, src, ns))
	},
}

func orNull(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// euros is a balance as the vectors give it: micro euros.
func euros(v any) func(string) []M {
	if v == nil {
		return nil
	}
	return func(string) []M { return []M{{"asset_id": "fiat:EUR", "exponent": int64(6), "amount": s(v)}} }
}

func rowsOf(v any) func(string) []M {
	return func(string) []M {
		var out []M
		l, _ := v.([]any)
		for _, x := range l {
			out = append(out, x.(M))
		}
		return out
	}
}

// listOf keeps the members of a list that the vectors compare.
func listOf(l M, sequence string, revocations []any) M {
	return M{"identity_sequence": sequence, "revocations": revocations, "operations": l["operations"], "other": l["other"], "balances": l["balances"], "more": l["more"]}
}

func room(st M) int {
	n, _ := st["room"].(int64)
	return int(n)
}

// seller runs one provider that keeps its own payment records.
type seller struct {
	e      env
	c      M
	now    time.Time
	quotes []*w.Record
	p      *w.Provider
	del    *w.Record      // the delegation of the message at hand
	known  []*w.Record    // every delegation that was shown, as a store keeps them
	first  *w.Operation   // finish names no operation: it is the first one
	lost   []*w.Operation // what a restored backup did not have
	seq    string         // what the evidence of the caller says about its identity
	revs   []any
}

func operations(e env, c M) any {
	x := &seller{e: e, c: c, seq: "0", revs: []any{}}
	for _, q := range strs(c["quotes"]) {
		x.quotes = append(x.quotes, e.ok(q, "wwap.quote"))
	}
	x.open()
	return steps(c, func(st M) any {
		x.now, x.del = at(st["at"]), nil
		if st["delegation"] != nil {
			x.del = e.ok(st["delegation"], "wwap.delegation")
			x.known = append(x.known, x.del)
		}
		out, err := x.step(st)
		if err != nil {
			return refused(err)
		}
		return out
	})
}

// open starts a provider that has the quotes and no decision.
func (x *seller) open() {
	x.p = w.NewProvider(x.quotes[0].Str("issuer"), nil, w.NoJournal{}, func() time.Time { return x.now })
	x.p.Balances, x.p.Other = euros(x.c["balance"]), rowsOf(x.c["other"])
	for _, q := range x.quotes {
		if err := x.p.AddQuote(q); err != nil {
			panic(err)
		}
	}
	x.p.Assume = func(*w.Record) (*w.Signer, error) {
		sg := &w.Signer{}
		if x.del == nil {
			return sg, nil
		}
		held := map[string]bool{}
		for _, d := range append([]*w.Record{x.del}, x.known...) {
			if !held[d.Digest()] && d.Map("key")["key_id"] == x.del.Map("key")["key_id"] {
				held[d.Digest()] = true
				sg.Delegations = append(sg.Delegations, d)
			}
		}
		return sg, nil
	}
	x.p.Release = func(op *w.Operation, q *w.Record, at time.Time) (*w.Record, error) {
		return result(q, op, "failed", nil, at).Receipt, nil
	}
}

func (x *seller) step(st M) (any, error) {
	state := func(op *w.Operation, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		if x.first == nil {
			x.first = op
		}
		return M{"state": op.State}, nil
	}
	reply := func(r *w.Reply, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		return state(r.Op, nil)
	}
	count := func() (any, error) { return M{"operations": int64(len(x.p.Operations()))}, nil }
	switch st["do"] {
	case "accept":
		a, err := x.e.rec(st["acceptance"], "wwap.acceptance")
		if err != nil {
			return nil, err
		}
		return state(x.p.Accept(a, nil))
	case "finish":
		return state(x.finish(st))
	case "lookup":
		return reply(x.p.Lookup(x.e.ok(st["record"], "wwap.lookup"), nil))
	case "close":
		return reply(x.p.CloseOperation(x.e.ok(st["record"], "wwap.close"), nil))
	case "open_operations":
		x.learn(st)
		l, err := x.p.OpenOperations(x.e.ok(st["record"], "wwap.open-operations"), nil, room(st))
		if err != nil {
			return nil, err
		}
		return listOf(l, x.seq, x.revs), nil
	case "pause": // moves nothing at a provider, WIR-057
		return count()
	case "sign_again":
		q, err := x.p.SignAgain(x.e.ok(st["record"], "wwap.quote"))
		if err != nil {
			return nil, err
		}
		return M{"digest": q.Digest()}, nil
	case "restore":
		x.restore(strs(st["keep"]))
		return count()
	case "rebuild":
		x.p.Rebuild(true, x.lost...)
		return count()
	case "announce":
		x.p.Announced = x.e.ok(st["record"], "wwap.manifest").Time("issued_at")
		return count()
	case "give_back":
		return state(x.p.GiveBack(x.e.ok(st["record"], "wwap.operation"), x.e.ok(st["lookup"], "wwap.lookup")))
	}
	panic(st["do"])
}

// finish stores an answer and its receipt, for the operation that of names.
func (x *seller) finish(st M) (*w.Operation, error) {
	op := x.first
	if st["of"] != nil {
		d := x.e.ok(st["of"], "wwap.acceptance").Digest()
		for _, o := range x.p.Operations() {
			if o.AcceptanceDigest == d {
				op = o
			}
		}
	}
	q := x.quotes[0]
	for _, y := range x.quotes {
		if y.Digest() == op.QuoteDigest {
			q = y
		}
	}
	var ans *w.Record
	if st["answer"] != nil {
		ans = x.e.ok(st["answer"], "wwap.answer")
	}
	return x.p.Finish(op.Caller, op.Key, result(q, op, s(st["state"]), ans, x.now))
}

// restore goes back to a backup that has only the operations of these acceptances.
func (x *seller) restore(keep []string) {
	var kept []*w.Operation
	for _, op := range x.p.Operations() {
		x.lost = append(x.lost, op)
		for _, n := range keep {
			if x.e.ok(n, "wwap.acceptance").Digest() == op.AcceptanceDigest {
				kept = append(kept, op)
			}
		}
	}
	x.open()
	x.p.Rebuild(false, kept...)
	x.p.Restored = x.now
}

// learn takes the identity records and revocations of the caller. Their signatures
// were checked before, so there is no store here.
func (x *seller) learn(st M) {
	for _, n := range strs(st["evidence"]) {
		switch r := must(x.e.rec(n, "")); r.Type {
		case "wwap.identity":
			x.seq = r.Str("sequence")
		case "wwap.revocation":
			x.revs = append(x.revs, r.Digest())
		}
	}
}

// answered makes the answer that a provider stores.
func answered(op *w.Operation, issuer string) (*w.Record, []byte) {
	content := []byte("x")
	return w.Bare("wwap.answer", M{"operation_key": op.Key, "acceptance_digest": op.AcceptanceDigest, "issuer": issuer, "audience": op.Caller,
		"content": M{"media_type": "text/plain", "size": "1", "digest": w.RawDigest(content)}}), content
}

// result makes the answer and the receipt that a provider stores with a state. given
// is the answer of the vector, whose content is not shown.
func result(q *w.Record, op *w.Operation, state string, given *w.Record, now time.Time) w.Result {
	r := w.Result{State: state}
	price := q.Map("price")
	money := func(a any) M { return M{"asset_id": price["asset_id"], "exponent": price["exponent"], "amount": a} }
	charged, payees := "0", []any{}
	if state == "ready" {
		r.Answer, r.Content = answered(op, q.Str("issuer"))
		if given != nil {
			r.Answer.Obj["extensions"] = given.Obj["extensions"]
		}
		if amounts, sum, err := w.ChargeOf(q, r.Answer); err == nil {
			charged = sum.String()
			for i, p := range q.Map("terms")["payees"].([]any) {
				payees = append(payees, M{"identity": p.(M)["identity"], "role": p.(M)["role"], "amount": amounts[i]})
			}
		}
	}
	if state != "unknown" && price["amount"] != "0" {
		r.Receipt = w.Bare("wwap.receipt", M{"operation_key": op.Key, "acceptance_digest": op.AcceptanceDigest, "issuer": q.Str("issuer"),
			"receipt_id": "r", "revision": "1", "previous": nil, "caller": op.Caller, "provider": q.Str("issuer"), "rail": q.Str("rail"),
			"charged": money(charged), "returned": money("0"), "still_chargeable": money("0"), "payees": payees, "recorded_at": w.FormatInstant(now)})
	}
	return r
}

// keepers runs one record keeper that is not the provider.
func keepers(e env, c M) any {
	k := w.NewKeeper(s(c["record_keeper"]))
	quotes := map[string]string{}
	for i, n := range strs(c["quotes"]) {
		q := e.recs[n].(M)
		quotes[must(w.RecordDigest(q))] = n
		if i == 0 && c["balance"] != nil { // the balance is that of the caller of the first quote
			own := euros(c["balance"])
			k.Balances = func(who string) []M {
				if who != q["caller"] {
					return nil
				}
				return own(who)
			}
		}
	}
	return steps(c, func(st M) any {
		now := at(st["at"])
		if st["do"] == "pause" {
			k.Pause(at(st["begins"]), now)
			return M{"operations": int64(k.Count())}
		}
		if st["do"] == "open_operations" {
			l, err := k.OpenOperations(e.ok(st["record"], "wwap.open-operations"), room(st), now)
			if err != nil {
				return refused(err)
			}
			return listOf(l, "0", []any{})
		}
		r, err := keeperStep(k, e, quotes, st, now)
		if err != nil {
			return refused(err)
		}
		out := M{"state": "accepted", "charged": nil, "still_chargeable": nil, "payees": []any{}}
		if r.Refused {
			out["state"] = "refused"
		}
		if r.Charged != nil {
			out["charged"], out["still_chargeable"], out["payees"] = euros(r.Charged.String())("")[0], euros(r.Still.String())("")[0], anys(r.Payees)
		}
		if !r.ChargeUntil.IsZero() {
			out["charge_until"] = w.FormatInstant(r.ChargeUntil)
		}
		return out
	})
}

func keeperStep(k *w.Keeper, e env, quotes map[string]string, st M, now time.Time) (*w.KeeperState, error) {
	if st["do"] == "lookup" {
		return k.Lookup(e.ok(st["record"], "wwap.lookup"), now)
	}
	a, err := e.rec(st["acceptance"], "wwap.acceptance")
	if err != nil {
		return nil, err
	}
	names := M{"operation_key": a.Str("operation_key"), "acceptance_digest": a.Digest(), "caller": a.Str("caller"), "audience": a.Str("audience")}
	switch st["do"] {
	case "reserve":
		q, err := e.rec(quotes[a.Str("quote_digest")], "wwap.quote")
		if err != nil {
			return nil, err
		}
		var ds []*w.Record
		if st["delegation"] != nil {
			ds = append(ds, e.ok(st["delegation"], "wwap.delegation"))
		}
		var order *w.Record
		if st["order"] != nil { // wwap.order belongs to the separate WWAP Trade specification
			o := e.recs[s(st["order"])].(M)
			order = must(w.Trusted(must(w.Canonical(o)), "wwap.order", must(w.RecordDigest(o))))
		}
		return k.Reserve(q, a, order, ds, now)
	case "charge":
		if st["answer"] != nil {
			return k.Charge(e.ok(st["answer"], "wwap.answer"), now)
		}
		ans, _ := answered(&w.Operation{Key: a.Str("operation_key"), Caller: a.Str("caller"), AcceptanceDigest: a.Digest()}, a.Str("audience"))
		return k.Charge(ans, now)
	case "close":
		return k.Close(w.Bare("wwap.close", names), st["provider_agrees"] == true, now)
	}
	panic(st["do"])
}

func holds(_ env, c M) any {
	o := w.Bare("wwap.order", c["order"].(M))
	if err := w.CheckOrder(o); err != nil {
		panic(err)
	}
	h := w.NewHoldMachine(o)
	return steps(c, func(st M) any {
		now := at(st["at"])
		var err error
		switch st["do"] {
		case "confirm":
			h.Confirm(now)
		case "tick":
			h.Tick(now)
		case "close":
			h.Close(now)
		case "event":
			name := ""
			for _, x := range h.Slices {
				if x.ID == s(st["slice_id"]) {
					name = x.Event
				}
			}
			err = h.TakeEvent(w.Bare("wwap.event", M{"order_digest": o.Digest(), "slice_id": st["slice_id"], "issuer": st["issuer"], "result": st["result"], "event": name}), now)
		case "dispute":
			err = h.Dispute(s(st["dispute_id"]), s(st["issuer"]), strs(st["slice_ids"]), now)
		case "decide":
			var aw []w.Award
			for _, x := range st["awards"].([]any) {
				m := x.(M)
				aw = append(aw, w.Award{SliceID: s(m["slice_id"]), ToPayee: bi(m["to_payee"]), ToCaller: bi(m["to_caller"])})
			}
			err = h.Decide(s(st["dispute_id"]), s(st["issuer"]), aw, nil, now)
		case "agree_return":
			err = w.CheckReturnRequest(w.Bare("wwap.return-request", M{"order_digest": o.Digest(), "issuer": o.Str("caller"), "slices": st["request"]}), o)
			if err == nil {
				req := map[string]*big.Int{}
				for _, x := range st["request"].([]any) {
					req[s(x.(M)["slice_id"])] = bi(x.(M)["to_caller"])
				}
				err = h.Agree(s(st["issuer"]), req, strs(st["slice_ids"]), now)
			}
		default:
			panic(st["do"])
		}
		if err != nil {
			return refused(err)
		}
		rows := []any{}
		for _, x := range h.Slices {
			rows = append(rows, []any{x.ID, x.State, x.Held().String(), x.Released.String(), x.Returned.String()})
		}
		return M{"state": h.State, "slices": rows}
	})
}

func reservations(_ env, c M) any {
	p := w.NewPartyState("self", []string{"self", "other"})
	return steps(c, func(st M) any {
		switch st["do"] {
		case "decided":
			p.Decision(s(st["result"]))
		case "release":
			want := "agree"
			if st["willing"] == false {
				want = "refuse"
			}
			p.Answer(s(st["number"]), want)
		case "others":
			p.Receive(s(st["number"]), "other", s(st["answer"]))
		default:
			panic(st["do"])
		}
		ans := M{}
		for k, v := range p.Answers() {
			ans[k] = v
		}
		return M{"state": map[string]string{"reserved": "reserved", "committed": "reduced", "released": "free"}[p.State], "answers": ans}
	})
}
