package wwap

import (
	"maps"
	"math/big"
	"slices"
	"time"
)

// Keeper is a record keeper that is not the provider: WIR-041, WIR-054 and WIR-057.
// It decides and holds its entries in memory. Signatures are checked before, and
// whoever runs it stores the entries.
type Keeper struct {
	Identity string
	// Balances gives what a caller owns here before the amounts set aside or spent,
	// as money objects. nil means that the balance is not checked.
	Balances func(caller string) []map[string]any
	Other    func(caller string) []map[string]any
	entries  map[string]*keeperEntry
	nonces   map[string]time.Time
}

// keeperEntry is what is recorded for one provider, caller and operation key.
type keeperEntry struct {
	provider, caller, key string
	digest                string  // of the acceptance
	quote, order          *Record // nil for an entry that a close made
	delegation            *Record
	end                   time.Time // no charge from here on
	moved                 bool      // a pause moved the end
	pauseStart, lastExtra time.Time // WIR-057 in the later draft only
	charged, still        *big.Int  // nil when no amount was ever set aside
	payees                []string  // what each payee of the quote received
	done                  bool      // the one charge was made
	barred                bool
	recordedAt            time.Time
}

// KeeperState is the current receipt of an operation and whether it was refused.
// Charged and Still are nil when there is no receipt.
type KeeperState struct {
	Refused        bool
	Charged, Still *big.Int
	Payees         []string
	ChargeUntil    time.Time // the value of charge-until/1, zero without it
}

func NewKeeper(identity string) *Keeper {
	return &Keeper{Identity: identity, entries: map[string]*keeperEntry{}, nonces: map[string]time.Time{}}
}

func (e *keeperEntry) state() *KeeperState {
	s := &KeeperState{Refused: e.barred, Charged: e.charged, Still: e.still, Payees: e.payees}
	if e.moved && e.still != nil && e.still.Sign() > 0 {
		s.ChargeUntil = e.end
	}
	return s
}

func keeperScope(provider, caller, key string) string { return provider + " " + caller + " " + key }

// Reserve sets the price aside for an acceptance, once, with steps 2 to 4 of WIR-033.
// ds are the current delegations of the key that signed the acceptance, none for
// identity keys, and order is the order of the quote, or nil.
func (k *Keeper) Reserve(q, a, order *Record, ds []*Record, now time.Time) (*KeeperState, error) {
	if q.Str("record_keeper") != k.Identity {
		return nil, fail(BindingMismatch, "the quote names another record keeper")
	}
	at := keeperScope(q.Str("issuer"), a.Str("caller"), a.Str("operation_key"))
	if e := k.entries[at]; e != nil {
		switch {
		case e.barred:
			return nil, fail(NotAuthorized, "the operation was closed")
		case e.digest != a.digest:
			return nil, &Error{Code: OperationKeyConflict, Msg: "the operation key belongs to another acceptance", OperationKey: e.key}
		}
		return e.state(), nil // without a new check of expiry, price or limits
	}
	if err := bind(a, "caller", q.Str("caller")); err != nil {
		return nil, err // a stranger is not told the key of the caller of the quote
	}
	for _, e := range k.entries {
		if e.quote != nil && e.quote.digest == q.digest && !e.barred {
			return nil, &Error{Code: OperationKeyConflict, Msg: "the quote belongs to another operation", OperationKey: e.key}
		}
	}
	if err := k.checkSale(q, a, order, now); err != nil {
		return nil, err
	}
	d, err := k.checkMoney(q, a, ds)
	if err != nil {
		return nil, err
	}
	e := &keeperEntry{provider: q.Str("issuer"), caller: a.Str("caller"), key: a.Str("operation_key"), digest: a.digest, quote: q, order: order, delegation: d,
		end: DeliveryEnd(q, a.Time("expires_at")), charged: new(big.Int), still: num(q.Map("price")["amount"]), recordedAt: now}
	for range q.Map("terms")["payees"].([]any) {
		e.payees = append(e.payees, "0")
	}
	k.entries[at] = e
	return e.state(), nil
}

// checkSale compares the acceptance, the quote and its order.
func (k *Keeper) checkSale(q, a, order *Record, now time.Time) error {
	if err := CheckAcceptance(q, a, now); err != nil {
		return err
	}
	if q.Map("extensions")[ExtOrder] == nil {
		return nil
	}
	// It applies the rules of every critical extension of the quote, WIR-041.
	if order == nil {
		return fail(EvidenceMissing, "the order of the quote is missing")
	}
	return CheckOrderQuote(q, order)
}

// checkMoney applies the limits of the delegations and the balance.
func (k *Keeper) checkMoney(q, a *Record, ds []*Record) (*Record, error) {
	earlier := []Exposure{}
	for _, e := range k.entries {
		if e.delegation != nil && len(ds) > 0 && e.delegation.Map("key")["key_id"] == ds[0].Map("key")["key_id"] {
			earlier = append(earlier, Exposure{str(e.quote.Map("price")["asset_id"]), k.Identity, e.charged, new(big.Int), e.still})
		}
	}
	d, err := CheckLimits(ds, a.Map("max_total"), q.Map("price"), k.Identity, earlier)
	if err != nil {
		return nil, err
	}
	if k.Balances != nil && num(q.Map("price")["amount"]).Sign() > 0 && !covers(k.free(a.Str("caller")), q.Map("price")) {
		return nil, fail(FundsNotAvailable, "the balance does not cover the price")
	}
	return d, nil
}

func (k *Keeper) free(caller string) []map[string]any {
	if k.Balances == nil {
		return nil
	}
	used := map[string]*big.Int{}
	for _, e := range k.entries {
		if e.caller == caller && e.charged != nil {
			use(used, str(e.quote.Map("price")["asset_id"]), new(big.Int).Add(e.charged, e.still))
		}
	}
	return less(k.Balances(caller), used)
}

// Charge books what the answer of the provider asks for, once, WIR-041. The same
// answer sent again gets the current receipt, also after the delivery time.
func (k *Keeper) Charge(ans *Record, now time.Time) (*KeeperState, error) {
	e := k.entries[keeperScope(ans.Str("issuer"), ans.Str("audience"), ans.Str("operation_key"))]
	switch {
	case e == nil:
		return nil, fail(NotAuthorized, "nothing is set aside for this charge")
	case e.barred:
		return nil, fail(NotAuthorized, "the operation was closed")
	case e.digest != ans.Str("acceptance_digest"):
		return nil, &Error{Code: OperationKeyConflict, Msg: "the answer names another acceptance", OperationKey: e.key}
	case e.done:
		return e.state(), nil
	}
	payees, sum, err := ChargeOf(e.quote, ans)
	if err != nil {
		return nil, err
	}
	if !now.Before(e.end) {
		return nil, fail(NotAuthorized, "a charge that was first received after the delivery time")
	}
	e.charged, e.still, e.payees, e.done, e.recordedAt = sum, new(big.Int), payees, true, now
	return e.state(), nil
}

// Close is WIR-054. c is the close, whose audience remains the provider. ended says
// that the provider's own signed operation in state failed or refused came with it.
func (k *Keeper) Close(c *Record, ended bool, now time.Time) (*KeeperState, error) {
	at := keeperScope(c.Str("audience"), c.Str("caller"), c.Str("operation_key"))
	e := k.entries[at]
	if e == nil {
		e = &keeperEntry{provider: c.Str("audience"), caller: c.Str("caller"), key: c.Str("operation_key"), digest: c.Str("acceptance_digest"), barred: true, recordedAt: now}
		k.entries[at] = e
		return e.state(), nil
	}
	if e.digest != c.Str("acceptance_digest") {
		return nil, &Error{Code: OperationKeyConflict, Msg: "the close names another acceptance", OperationKey: e.key}
	}
	if !e.barred && !e.done && (ended || !now.Before(e.end)) {
		e.barred, e.still, e.recordedAt = true, new(big.Int), now
	}
	return e.state(), nil
}

// Pause moves the end of every open charge after a time without contact, WIR-057.
// begins and ends are the two notes around it.
func (k *Keeper) Pause(begins, ends time.Time) {
	silence := ends.Sub(begins)
	if silence <= 300*time.Second {
		return
	}
	for _, e := range k.entries {
		if e.still != nil && e.still.Sign() > 0 && e.end.After(begins) {
			e.end, e.moved, e.recordedAt = e.end.Add(silence+time.Hour), true, ends
		}
	}
}

// ResumeDelivery applies the later WIR-057 to one acceptance that recovered
// early, or to all remaining operations when digest is empty. Pause remains
// the rule of the bundled edition. Call after the keeper has resumed.
func (k *Keeper) ResumeDelivery(digest string, begins, ends time.Time) *KeeperState {
	silence := ends.Sub(begins)
	for _, e := range k.entries {
		if digest != "" && e.digest != digest {
			continue
		}
		// If this operation resumed early, the general restart for the
		// same pause must not extend it again.
		if e.still != nil && e.still.Sign() > 0 && !e.end.Before(begins) && !e.pauseStart.Equal(begins) {
			e.pauseStart = begins
			if silence > Skew {
				e.end = e.end.Add(silence)
				if e.lastExtra.IsZero() || ends.Sub(e.lastExtra) >= 24*time.Hour {
					e.end = e.end.Add(time.Hour)
					e.lastExtra = ends
				}
				e.moved, e.recordedAt = true, ends
			}
		}
		if digest != "" {
			return e.state()
		}
	}
	return nil
}

// Count is the number of recorded operations, also of those that a close barred.
func (k *Keeper) Count() int { return len(k.entries) }

// Lookup is WIR-038 at a record keeper: the caller, the provider and everyone whom
// the order names can ask, and find the operation by the acceptance.
func (k *Keeper) Lookup(l *Record, now time.Time) (*KeeperState, error) {
	if err := bind(l, "audience", k.Identity); err != nil {
		return nil, err
	}
	if err := k.fresh(l, now); err != nil {
		return nil, err
	}
	for _, e := range k.entries {
		if e.digest == l.Str("acceptance_digest") && e.concerns(l.Str("caller")) {
			return e.state(), nil
		}
	}
	return nil, fail(OperationNotFound, "no operation for this acceptance and this party")
}

func (k *Keeper) fresh(r *Record, now time.Time) error {
	n, until, err := freshNonce(k.nonces, r, now)
	if err == nil {
		k.nonces[n] = until
	}
	return err
}

// concerns says whether an identity is a party of the operation or of its order.
func (e *keeperEntry) concerns(who string) bool {
	if who == e.caller || who == e.provider {
		return true
	}
	if e.order == nil {
		return false
	}
	if who == e.order.Str("arbiter") || who == e.order.Str("issuer") {
		return true
	}
	return slices.ContainsFunc(e.order.Arr("slices"), func(s any) bool { return obj(s)["payee"] == who || obj(s)["event_by"] == who })
}

// OpenOperations is WIR-055 at a record keeper. room is the number of rows that fit,
// 0 for all. It returns the members of the list that the entries decide.
func (k *Keeper) OpenOperations(o *Record, room int, now time.Time) (map[string]any, error) {
	if err := bind(o, "audience", k.Identity); err != nil {
		return nil, err
	}
	if err := k.fresh(o, now); err != nil {
		return nil, err
	}
	caller := o.Str("caller")
	var rows, other []map[string]any
	for _, e := range k.entries {
		// Nothing left set aside is final here, and what was barred is never listed.
		if !e.barred && e.concerns(caller) && (e.still.Sign() > 0 || recentSince(o, e.recordedAt)) {
			rows = append(rows, e.row(k.Identity))
		}
	}
	if k.Other != nil {
		other = k.Other(caller)
	}
	ops, rest, more := cutLists(rows, other, o.Str("after"), room)
	return map[string]any{"issuer": k.Identity, "caller": caller, "nonce": o.Str("nonce"), "operations": ops, "other": rest,
		"balances": balanceRows(k.free(caller)), "more": more, "recorded_at": FormatInstant(now)}, nil
}

func (e *keeperEntry) row(keeper string) map[string]any {
	still := maps.Clone(e.quote.Map("price"))
	still["amount"] = e.still.String()
	r := map[string]any{"acceptance_digest": e.digest, "operation_key": e.key, "caller": e.caller, "provider": e.provider, "record_keeper": keeper,
		"order_digest": nil, "state": "accepted", "still_chargeable": still, "delegation": nil}
	if e.order != nil {
		r["order_digest"] = e.order.digest
	}
	if e.delegation != nil {
		r["delegation"] = e.delegation.digest
	}
	return r
}

// --- money that a caller owns ---

func use(used map[string]*big.Int, asset string, amount *big.Int) {
	if used[asset] == nil {
		used[asset] = new(big.Int)
	}
	used[asset].Add(used[asset], amount)
}

// less takes the used amounts from the money objects.
func less(have []map[string]any, used map[string]*big.Int) []map[string]any {
	var out []map[string]any
	for _, m := range have {
		m = maps.Clone(m)
		n := num(m["amount"])
		if u := used[str(m["asset_id"])]; u != nil {
			n.Sub(n, u)
		}
		if n.Sign() < 0 {
			n.SetInt64(0)
		}
		m["amount"] = n.String()
		out = append(out, m)
	}
	return out
}

// covers says whether the free money pays the price.
func covers(free []map[string]any, price map[string]any) bool {
	return slices.ContainsFunc(free, func(m map[string]any) bool {
		return sameAsset(m, price) && num(m["amount"]).Cmp(num(price["amount"])) >= 0
	})
}

// balanceRows are the balances of WIR-055: sorted, and without an amount of zero.
func balanceRows(free []map[string]any) []any {
	free = slices.DeleteFunc(slices.Clone(free), func(m map[string]any) bool { return num(m["amount"]).Sign() == 0 })
	slices.SortFunc(free, func(a, b map[string]any) int { return cmpString(str(a["asset_id"]), str(b["asset_id"])) })
	out := []any{}
	for _, m := range free {
		out = append(out, m)
	}
	return out
}
