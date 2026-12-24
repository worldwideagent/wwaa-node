package wwap

import (
	"math/big"
	"slices"
	"time"
)

// Share is TRD-040: floor(amount*weight/sum), the units left over one each to the
// largest remainders, equal remainders in the order of the list.
func Share(amount *big.Int, weights []*big.Int) []*big.Int {
	sum := new(big.Int)
	for _, w := range weights {
		sum.Add(sum, w)
	}
	out, rem, idx := make([]*big.Int, len(weights)), make([]*big.Int, len(weights)), make([]int, len(weights))
	left := new(big.Int).Set(amount)
	for i, w := range weights {
		out[i], rem[i], idx[i] = new(big.Int), new(big.Int), i
		if sum.Sign() > 0 {
			out[i].QuoRem(new(big.Int).Mul(amount, w), sum, rem[i])
			left.Sub(left, out[i])
		}
	}
	if sum.Sign() == 0 {
		return out
	}
	slices.SortStableFunc(idx, func(a, b int) int { return rem[b].Cmp(rem[a]) })
	for i := 0; left.Sign() > 0; i++ {
		out[idx[i]].Add(out[idx[i]], big.NewInt(1))
		left.Sub(left, big.NewInt(1))
	}
	return out
}

// ShareByIdentity is TRD-040 when the terms give no order: equal remainders are
// decided by the byte order of the payee identities.
func ShareByIdentity(amount *big.Int, weights map[string]*big.Int) map[string]*big.Int {
	var ids []string
	for k := range weights {
		ids = append(ids, k)
	}
	slices.Sort(ids)
	w := make([]*big.Int, len(ids))
	for i, k := range ids {
		w[i] = weights[k]
	}
	out := map[string]*big.Int{}
	for i, s := range Share(amount, w) {
		out[ids[i]] = s
	}
	return out
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

func str(v any) string { s, _ := v.(string); return s }

// tradeStructure holds the rules about one trade record that its schema does not
// express.
func (r *Record) tradeStructure() error {
	switch r.Type {
	case "wwap.order":
		return r.orderStructure()
	case "wwap.hold":
		if r.Str("revision") == "0" {
			return fail(Malformed, "the first revision is 1")
		}
	case "wwap.return-request":
		if !sortedBy(r.Arr("slices"), "slice_id") {
			return fail(Malformed, "slices is not sorted by slice_id")
		}
	case "wwap.obligation-change":
		if r.Str("sequence") == "0" {
			return fail(Malformed, "the first sequence is 1")
		}
		if (r.Str("sequence") == "1") != (r.Obj["previous"] == nil) {
			return fail(BindingMismatch, "previous is null in the first change only")
		}
	case "wwap.clearing-proposal":
		return r.proposalStructure()
	case "wwap.allowance":
		if !r.Time("present_by").After(r.Time("expires_at")) {
			return fail(BindingMismatch, "present_by is not later than expires_at")
		}
	case "wwap.observation":
		if (r.Obj["acceptance_digest"] == nil) == (r.Obj["order_digest"] == nil) {
			return fail(BindingMismatch, "exactly one of acceptance_digest and order_digest is null")
		}
	case "wwap.attestation":
		if !r.Time("period_end").After(r.Time("period_start")) {
			return fail(Malformed, "the period is empty")
		}
	case "wwap.presentation":
		if !sortedStrings(r.Arr("records")) {
			return fail(Malformed, "records is not sorted")
		}
	case "wwap.trial":
		if e := r.Str("evaluator"); e == r.Str("worker") || e == r.Str("caller") || e == r.Str("underwriter") {
			return fail(BindingMismatch, "the evaluator is the worker, the caller or the underwriter")
		}
	case "wwap.funding-result":
		if !sortedStrings(r.Arr("pledges")) {
			return fail(Malformed, "pledges is not sorted")
		}
	case "wwap.assisted-action":
		if r.Obj["second_observer"] == nil && r.Obj["follow_up_by"] == nil {
			return fail(BindingMismatch, "without a second observer follow_up_by is needed")
		}
		if r.Str("second_observer") == r.Str("recorder") {
			return fail(BindingMismatch, "the recorder is not a second observer")
		}
	}
	return nil
}

func (r *Record) orderStructure() error {
	slices := r.Arr("slices")
	if !sortedBy(slices, "slice_id") {
		return fail(Malformed, "slices is not sorted by slice_id")
	}
	sum, deps := new(big.Int), map[string][]any{}
	for _, s := range slices {
		m := obj(s)
		if !sortedStrings(m["depends_on"].([]any)) {
			return fail(Malformed, "depends_on is not sorted")
		}
		if m["amount"] == "0" {
			return fail(BindingMismatch, "a slice amount is zero")
		}
		sum.Add(sum, num(m["amount"]))
		deps[str(m["slice_id"])] = m["depends_on"].([]any)
	}
	if sum.Cmp(num(r.Map("price")["amount"])) != 0 {
		return fail(BindingMismatch, "the slices do not add up to the price")
	}
	state := map[string]int{}
	var visit func(id string) error
	visit = func(id string) error {
		d, ok := deps[id]
		if !ok {
			return fail(BindingMismatch, "depends_on names the unknown slice %s", id)
		}
		switch state[id] {
		case 1:
			return fail(BindingMismatch, "depends_on has a cycle")
		case 2:
			return nil
		}
		state[id] = 1
		for _, x := range d {
			if err := visit(str(x)); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	for id := range deps {
		if err := visit(id); err != nil {
			return err
		}
	}
	return nil
}

// LatestHeld is the instant of TRD-009. The text is read as: the latest deadline
// plus decide_within_seconds once for each slice, when there is an arbiter.
func LatestHeld(order *Record) time.Time {
	var t time.Time
	for _, s := range order.Arr("slices") {
		if d, _ := ParseInstant(str(obj(s)["deadline"])); d.After(t) {
			t = d
		}
	}
	if order.Obj["arbiter"] != nil {
		t = t.Add(time.Duration(order.Int("decide_within_seconds")*int64(len(order.Arr("slices")))) * time.Second)
	}
	return t
}

// CheckConsents is TRD-008: every payee other than the issuer agrees to all of its
// slices.
func CheckConsents(order *Record, consents []*Record) error {
	agreed := map[string]bool{}
	payee := map[string]string{}
	for _, s := range order.Arr("slices") {
		payee[str(obj(s)["slice_id"])] = str(obj(s)["payee"])
	}
	for _, c := range consents {
		if err := bind(c, "order_digest", order.digest); err != nil {
			return err
		}
		for _, x := range c.Arr("slice_ids") {
			if payee[str(x)] != c.Str("issuer") {
				return fail(NotAuthorized, "a consent names a slice of another payee")
			}
			agreed[str(x)] = true
		}
	}
	for id, p := range payee {
		if p != order.Str("issuer") && !agreed[id] {
			return fail(NotAuthorized, "no consent for slice %s", id)
		}
	}
	return nil
}

// CheckOrderQuote compares the quote for an order with the order, TRD-008.
func CheckOrderQuote(q, order *Record) error {
	x := obj(q.Map("extensions")[ExtOrder])
	if x == nil || x["order_digest"] != any(order.digest) {
		return fail(BindingMismatch, "the quote does not carry this order")
	}
	if !sameAsset(q.Map("price"), order.Map("price")) {
		return fail(AssetMismatch, "quote and order have different assets")
	}
	if q.Map("price")["amount"] != order.Map("price")["amount"] {
		return fail(BindingMismatch, "quote and order have different prices")
	}
	size := num(order.Map("goods")["size"])
	for _, d := range q.Map("terms")["documents"].([]any) {
		size.Add(size, num(obj(obj(d)["content"])["size"]))
	}
	if size.Cmp(big.NewInt(MaxDocuments)) > 0 { // WIR-030: one reply can carry them all
		return fail(Malformed, "the documents and the goods have more than %d bytes", MaxDocuments)
	}
	return bindAll(q, "issuer", order.Str("issuer"), "caller", order.Str("caller"), "rail", order.Str("rail"), "record_keeper", order.Str("record_keeper"))
}

// CheckHold compares a hold with its order and with the revision before it, TRD-010.
func CheckHold(h, order, prev *Record) error {
	if err := bindAll(h, "order_digest", order.digest, "issuer", order.Str("record_keeper"), "caller", order.Str("caller")); err != nil {
		return err
	}
	amount := map[string]*big.Int{}
	for _, s := range order.Arr("slices") {
		amount[str(obj(s)["slice_id"])] = num(obj(s)["amount"])
	}
	seen, final := map[string]bool{}, true
	st := h.Str("state")
	for _, x := range h.Arr("slices") {
		m := obj(x)
		id := str(m["slice_id"])
		if amount[id] == nil || seen[id] {
			return fail(BindingMismatch, "slice %s is unknown or listed twice", id)
		}
		seen[id] = true
		held, rel, ret := num(m["held"]), num(m["released"]), num(m["returned"])
		if new(big.Int).Add(new(big.Int).Add(held, rel), ret).Cmp(amount[id]) != 0 {
			return fail(BindingMismatch, "the amounts of slice %s do not add up", id)
		}
		if m["state"] == "final" && held.Sign() != 0 || m["state"] != "final" && held.Cmp(amount[id]) != 0 {
			return fail(BindingMismatch, "slice %s: state and held do not agree", id)
		}
		final = final && m["state"] == "final"
		if (st == "lapsed" || st == "closed") && ret.Cmp(amount[id]) != 0 {
			return fail(BindingMismatch, "in state %s everything is returned", st)
		}
	}
	if len(seen) != len(amount) {
		return fail(BindingMismatch, "a slice of the order is missing")
	}
	if final != (st == "lapsed" || st == "closed" || st == "finished") {
		return fail(BindingMismatch, "state %s does not agree with the slices", st)
	}
	if prev == nil {
		if h.Str("revision") == "1" && st != "reserved" {
			return fail(BindingMismatch, "a hold starts as reserved")
		}
		return nil
	}
	return CheckHoldChange(prev, h)
}

var holdNext = map[string][]string{"reserved": {"reserved", "confirmed", "lapsed", "closed"}, "confirmed": {"confirmed", "finished"},
	"lapsed": {"lapsed"}, "closed": {"closed"}, "finished": {"finished"}}

// CheckHoldChange compares two revisions of one hold.
func CheckHoldChange(prev, h *Record) error {
	if err := bindAll(h, "hold_id", prev.Str("hold_id"), "issuer", prev.Str("issuer"), "order_digest", prev.Str("order_digest"), "acceptance_digest", prev.Str("acceptance_digest")); err != nil {
		return err
	}
	if num(h.Str("revision")).Cmp(num(prev.Str("revision"))) <= 0 {
		if h.digest == prev.digest {
			return nil
		}
		return fail(BindingMismatch, "the revision is not higher")
	}
	next := holdNext[prev.Str("state")]
	// Over a revision that was not seen, reserved can also become finished.
	gap := new(big.Int).Sub(num(h.Str("revision")), num(prev.Str("revision"))).Cmp(big.NewInt(1)) > 0
	if !has(next, h.Str("state")) && !(gap && prev.Str("state") == "reserved" && h.Str("state") == "finished") {
		return fail(BindingMismatch, "a hold cannot change from %s to %s", prev.Str("state"), h.Str("state"))
	}
	old := map[string]map[string]any{}
	for _, x := range prev.Arr("slices") {
		old[str(obj(x)["slice_id"])] = obj(x)
	}
	for _, x := range h.Arr("slices") {
		o := old[str(obj(x)["slice_id"])]
		if o != nil && o["state"] == "final" && !Equal(o, x) {
			return fail(BindingMismatch, "a final slice changed")
		}
	}
	return nil
}

// Slice is the state of one slice at the record keeper.
type Slice struct {
	ID, Payee, Event, EventBy string
	Amount                    *big.Int
	Deadline                  time.Time
	IfSilent                  string
	DependsOn                 []string
	Rank                      int64
	State                     string // waiting, stopped or final
	Released, Returned        *big.Int
	counts                    bool   // counts as released for the slices that depend on it
	said                      string // "", met or not-met
}

// Held is what has not been released or returned.
func (s *Slice) Held() *big.Int {
	return new(big.Int).Sub(new(big.Int).Sub(s.Amount, s.Released), s.Returned)
}

// Debt is an entry of owed, TRD-017.
type Debt struct {
	From, To string
	Amount   *big.Int
}

type openDispute struct {
	id     string
	slices []string
	end    time.Time // last instant at which the arbiter decides in time
	open   bool
}

// HoldMachine is the record keeper's side of section 2. Every method first applies
// the timers that ran out before now, in the order of their instants.
type HoldMachine struct {
	Order    *Record
	State    string
	Revision int64
	Slices   []*Slice
	Owed     []Debt
	disputes []*openDispute
	by       map[string]*Slice
}

// NewHoldMachine reserves every slice.
func NewHoldMachine(order *Record) *HoldMachine {
	h := &HoldMachine{Order: order, State: "reserved", Revision: 1, by: map[string]*Slice{}}
	for _, x := range order.Arr("slices") {
		m := obj(x)
		d, _ := ParseInstant(str(m["deadline"]))
		s := &Slice{ID: str(m["slice_id"]), Payee: str(m["payee"]), Event: str(m["event"]), EventBy: str(m["event_by"]), Amount: num(m["amount"]), Deadline: d,
			IfSilent: str(m["if_silent"]), Rank: m["refund_rank"].(int64), State: "waiting", Released: new(big.Int), Returned: new(big.Int)}
		for _, y := range m["depends_on"].([]any) {
			s.DependsOn = append(s.DependsOn, str(y))
		}
		h.Slices, h.by[s.ID] = append(h.Slices, s), s
	}
	return h
}

func (h *HoldMachine) finish(s *Slice, released *big.Int, counts bool) {
	s.Released, s.Returned = new(big.Int).Set(released), new(big.Int).Sub(s.Amount, released)
	s.State, s.counts = "final", counts
}

func (h *HoldMachine) returnAll(state string) {
	for _, s := range h.Slices {
		if s.State != "final" {
			h.finish(s, new(big.Int), false)
		}
	}
	h.State = state
}

// covered: an open dispute covers the slice or a slice that it depends on.
func (h *HoldMachine) covered(s *Slice) bool {
	for _, d := range h.disputes {
		if d.open && slices.Contains(d.slices, s.ID) {
			return true
		}
	}
	for _, x := range s.DependsOn {
		if p := h.by[x]; p.State != "final" && h.covered(p) {
			return true
		}
	}
	return false
}

func (h *HoldMachine) settle(now time.Time) {
	for changed := true; changed; {
		changed = false
		for _, d := range h.disputes {
			if d.open && !slices.ContainsFunc(d.slices, func(x string) bool { return h.by[x].State != "final" }) {
				d.open, changed = false, true
			}
		}
		for _, s := range h.Slices {
			if s.State == "final" {
				continue
			}
			ready, lost := true, false
			for _, x := range s.DependsOn {
				p := h.by[x]
				ready = ready && p.State == "final" && p.counts
				lost = lost || p.State == "final" && !p.counts
			}
			if lost {
				h.finish(s, new(big.Int), false)
				changed = true
				continue
			}
			if h.covered(s) {
				s.State = "stopped"
				continue
			}
			s.State = "waiting"
			said := s.said
			if said == "" && !now.Before(s.Deadline) {
				said = map[string]string{"release": "met", "return": "not-met"}[s.IfSilent]
			}
			if said == "not-met" {
				h.finish(s, new(big.Int), false)
				changed = true
			} else if said == "met" && ready {
				h.finish(s, s.Amount, true)
				changed = true
			}
		}
	}
	if h.State == "confirmed" && !slices.ContainsFunc(h.Slices, func(s *Slice) bool { return s.State != "final" }) {
		h.State = "finished"
	}
}

// Tick applies confirm_by, the deadlines and the time of the arbiter up to now.
func (h *HoldMachine) Tick(now time.Time) {
	before := h.image()
	if h.State == "reserved" && !now.Before(h.Order.Time("confirm_by")) {
		h.returnAll("lapsed")
	}
	for h.State == "confirmed" {
		var next time.Time
		pick := func(t time.Time) {
			if !t.After(now) && (next.IsZero() || t.Before(next)) {
				next = t
			}
		}
		for _, s := range h.Slices {
			if s.State == "waiting" && s.said == "" {
				pick(s.Deadline)
			}
		}
		for _, d := range h.disputes {
			if d.open {
				pick(d.end)
			}
		}
		if next.IsZero() {
			break
		}
		for _, d := range h.disputes {
			if d.open && !next.Before(d.end) {
				for _, x := range d.slices {
					if s := h.by[x]; s.State != "final" {
						if h.Order.Str("if_undecided") == "payee" {
							h.finish(s, s.Amount, true)
						} else {
							h.finish(s, new(big.Int), false)
						}
					}
				}
				d.open = false
			}
		}
		img := h.image()
		h.settle(next)
		if h.image() == img && !h.pendingAt(next) {
			break
		}
		for _, s := range h.Slices { // a silent slice that waits for others has been decided
			if s.State == "waiting" && s.said == "" && !next.Before(s.Deadline) && s.IfSilent == "release" {
				s.said = "met"
			}
		}
	}
	if h.State == "confirmed" {
		h.settle(now)
	}
	h.bump(before)
}

func (h *HoldMachine) pendingAt(t time.Time) bool {
	return slices.ContainsFunc(h.Slices, func(s *Slice) bool { return s.State == "waiting" && s.said == "" && !t.Before(s.Deadline) })
}

func (h *HoldMachine) image() string {
	b := h.State
	for _, s := range h.Slices {
		b += "|" + s.State + "," + s.Released.String() + "," + s.Returned.String()
	}
	return b
}

func (h *HoldMachine) bump(before string) {
	if h.image() != before {
		h.Revision++
	}
}

// Confirm takes the seller's operation in state accepted, TRD-011. A confirmation
// that comes second changes nothing.
func (h *HoldMachine) Confirm(now time.Time) {
	h.Tick(now)
	if h.State == "reserved" {
		b := h.image()
		h.State = "confirmed"
		h.settle(now)
		h.bump(b)
		h.Tick(now)
	}
}

// Close is the caller's close. It returns everything only before a confirmation.
func (h *HoldMachine) Close(now time.Time) {
	h.Tick(now)
	if h.State == "reserved" {
		b := h.image()
		h.returnAll("closed")
		h.bump(b)
	}
}

func (h *HoldMachine) active(now time.Time) error {
	h.Tick(now)
	if h.State != "confirmed" {
		return fail(NotCurrent, "the hold is %s", h.State)
	}
	return nil
}

// TakeEvent is TRD-014. Arrival counts, by the clock of the record keeper.
func (h *HoldMachine) TakeEvent(ev *Record, now time.Time) error {
	if err := bind(ev, "order_digest", h.Order.digest); err != nil {
		return err
	}
	s := h.by[ev.Str("slice_id")]
	if s == nil {
		return fail(BindingMismatch, "unknown slice")
	}
	if err := bind(ev, "event", s.Event); err != nil {
		return err
	}
	if ev.Str("issuer") != s.EventBy {
		return fail(NotAuthorized, "the event is not from event_by of the slice")
	}
	return h.Say(s.ID, ev.Str("result"), now)
}

// Say records an event that comes from the right identity.
func (h *HoldMachine) Say(id, result string, now time.Time) error {
	if err := h.active(now); err != nil {
		return err
	}
	s := h.by[id]
	if s == nil {
		return fail(BindingMismatch, "unknown slice")
	}
	if s.State == "final" || s.said != "" {
		return nil // each slice is decided once
	}
	if !now.Before(s.Deadline) {
		return fail(NotCurrent, "the event came after the deadline")
	}
	b := h.image()
	s.said = result
	h.settle(now)
	h.bump(b)
	return nil
}

// Dispute is TRD-015.
func (h *HoldMachine) Dispute(id, issuer string, ids []string, now time.Time) error {
	if h.Order.Obj["arbiter"] == nil {
		return fail(NotAuthorized, "an order without an arbiter cannot be disputed")
	}
	ok := issuer == h.Order.Str("caller")
	for _, s := range h.Slices {
		ok = ok || s.Payee == issuer
	}
	if !ok {
		return fail(NotAuthorized, "only the caller or a payee opens a dispute")
	}
	for _, x := range ids {
		if h.by[x] == nil {
			return fail(BindingMismatch, "unknown slice")
		}
	}
	if err := h.active(now); err != nil {
		return err
	}
	for _, d := range h.disputes {
		if d.id == id {
			return nil
		}
	}
	b := h.image()
	h.disputes = append(h.disputes, &openDispute{id, ids, now.Add(time.Duration(h.Order.Int("decide_within_seconds")) * time.Second), true})
	h.settle(now)
	h.bump(b)
	return nil
}

// Award is one entry of a decision.
type Award struct {
	SliceID           string
	ToPayee, ToCaller *big.Int
}

// Decide is TRD-016.
func (h *HoldMachine) Decide(id, issuer string, awards []Award, owed []Debt, now time.Time) error {
	if a, _ := h.Order.Obj["arbiter"].(string); a == "" || a != issuer {
		return fail(NotAuthorized, "the decision is not from the arbiter")
	}
	h.Tick(now)
	var d *openDispute
	for _, x := range h.disputes {
		if x.id == id {
			d = x
		}
	}
	if d == nil {
		return fail(BindingMismatch, "unknown dispute")
	}
	if !d.open && len(awards) > 0 {
		return fail(NotCurrent, "the dispute has ended")
	}
	given := map[string]bool{}
	for _, a := range awards {
		s := h.by[a.SliceID]
		if s == nil || given[a.SliceID] || !slices.Contains(d.slices, a.SliceID) || s.State == "final" {
			return fail(BindingMismatch, "an award names a slice that the dispute does not hold")
		}
		given[a.SliceID] = true
		if new(big.Int).Add(a.ToPayee, a.ToCaller).Cmp(s.Held()) != 0 {
			return fail(BindingMismatch, "an award does not add up to what is held")
		}
	}
	for _, x := range d.slices {
		if h.by[x].State != "final" && !given[x] {
			return fail(BindingMismatch, "the decision leaves out the disputed slice %s", x)
		}
	}
	b := h.image()
	for _, a := range awards {
		h.finish(h.by[a.SliceID], a.ToPayee, a.ToPayee.Sign() > 0)
	}
	d.open = false
	h.Owed = append(h.Owed, owed...)
	h.settle(now)
	h.bump(b)
	return nil
}

// CheckReturnRequest compares a return request with the order, TRD-038.
func CheckReturnRequest(req, order *Record) error {
	if err := bindAll(req, "order_digest", order.digest, "issuer", order.Str("caller")); err != nil {
		return err
	}
	amount := map[string]*big.Int{}
	for _, s := range order.Arr("slices") {
		amount[str(obj(s)["slice_id"])] = num(obj(s)["amount"])
	}
	for _, x := range req.Arr("slices") {
		a := amount[str(obj(x)["slice_id"])]
		if a == nil || num(obj(x)["to_caller"]).Cmp(a) > 0 {
			return fail(BindingMismatch, "unknown slice, or more than the slice")
		}
	}
	return nil
}

// Agree is TRD-038: payee agrees to give back the amounts of a request for its own
// slices.
func (h *HoldMachine) Agree(payee string, toCaller map[string]*big.Int, ids []string, now time.Time) error {
	for _, x := range ids {
		s := h.by[x]
		if s != nil && s.Payee != payee {
			return fail(NotAuthorized, "a payee agrees only for its own slices")
		}
		if s == nil || toCaller[x] == nil || toCaller[x].Cmp(s.Amount) > 0 {
			return fail(BindingMismatch, "a consent covers only the payee's own slices in the request")
		}
	}
	h.Tick(now)
	if h.State != "confirmed" && h.State != "finished" {
		return fail(NotCurrent, "the hold is %s", h.State)
	}
	b := h.image()
	for _, x := range ids {
		s := h.by[x]
		if s.State != "final" {
			h.finish(s, new(big.Int).Sub(s.Amount, toCaller[x]), true)
			continue
		}
		// Already final: what the caller did not get back becomes a debt of the payee.
		if d := new(big.Int).Sub(toCaller[x], s.Returned); d.Sign() > 0 {
			h.Owed = append(h.Owed, Debt{payee, h.Order.Str("caller"), d})
		}
	}
	h.settle(now)
	h.bump(b)
	return nil
}

// RefundPlan is TRD-017 for a refund that names no slices: slices that are not
// final, lowest refund_rank first, then slice_id. It returns what is not covered.
func (h *HoldMachine) RefundPlan(amount *big.Int) ([]Award, *big.Int) {
	list := slices.Clone(h.Slices)
	slices.SortStableFunc(list, func(a, b *Slice) int {
		if a.Rank != b.Rank {
			return int(a.Rank - b.Rank)
		}
		return cmpString(a.ID, b.ID)
	})
	left := new(big.Int).Set(amount)
	var out []Award
	for _, s := range list {
		if s.State == "final" || left.Sign() == 0 {
			continue
		}
		t := new(big.Int).Set(s.Held())
		if t.Cmp(left) > 0 {
			t.Set(left)
		}
		left.Sub(left, t)
		out = append(out, Award{s.ID, new(big.Int).Sub(s.Held(), t), t})
	}
	return out, left
}

// MayReplace is TRD-012.
func MayReplace(holdState string, ownerAcceptsBoth, limitsCoverBoth bool) bool {
	return holdState == "lapsed" || holdState == "closed" || ownerAcceptsBoth && limitsCoverBoth
}

// CheckNotice is TRD-002. subject is the record that the notice names.
func CheckNotice(n, subject *Record) error {
	if err := bind(n, "subject", subject.digest); err != nil {
		return err
	}
	switch n.Str("kind") {
	case "disputed", "confirmed":
		return nil
	case "reinstated":
		if subject.Type != "wwap.notice" || subject.Str("kind") != "withdrawn" {
			return fail(BindingMismatch, "the subject of reinstated is a withdrawn notice")
		}
	}
	if n.Str("issuer") != SignerOf(subject) {
		return fail(NotAuthorized, "only the issuer of the subject may issue %s", n.Str("kind"))
	}
	return nil
}

// Dependents is TRD-003: every stored item that depends on the subject through the
// whole chain of sources. sources maps an item to the digests that it lists.
func Dependents(sources map[string][]string, subject string) []string {
	hit := map[string]bool{subject: true}
	for changed := true; changed; {
		changed = false
		for item, src := range sources {
			if !hit[item] && slices.ContainsFunc(src, func(s string) bool { return hit[s] }) {
				hit[item], changed = true, true
			}
		}
	}
	delete(hit, subject)
	return sortedKeys(hit)
}

// GrantsBeyond is TRD-004: uses in the terms of a new work that a source does not
// allow.
func GrantsBeyond(rights []string, sources [][]string) []string {
	var out []string
	for _, r := range rights {
		for _, s := range sources {
			if !slices.Contains(s, r) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}
