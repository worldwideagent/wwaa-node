package wwap

import (
	"math/big"
	"slices"
	"time"
)

func (r *Record) proposalStructure() error {
	if !sortedBy(r.Arr("entries"), "obligation_digest") {
		return fail(Malformed, "entries is not sorted by obligation_digest without duplicates")
	}
	for _, p := range r.Arr("positions") {
		if !sortedBy(obj(p)["changes"].([]any), "asset_id") {
			return fail(Malformed, "changes is not sorted by asset_id")
		}
	}
	return CheckProposal(r)
}

type assetKey struct {
	id  string
	exp int64
}

// CheckProposal is TRD-021.
func CheckProposal(r *Record) error {
	exp := map[string]int64{}
	delta := map[string]map[assetKey]*big.Int{}
	add := func(party string, k assetKey, n *big.Int) {
		if delta[party] == nil {
			delta[party] = map[assetKey]*big.Int{}
		}
		if delta[party][k] == nil {
			delta[party][k] = new(big.Int)
		}
		delta[party][k].Add(delta[party][k], n)
	}
	for _, x := range r.Arr("entries") {
		e := obj(x)
		k := assetKey{str(e["asset_id"]), e["exponent"].(int64)}
		if v, ok := exp[k.id]; ok && v != k.exp {
			return fail(AssetMismatch, "asset %s has two exponents", k.id)
		}
		exp[k.id] = k.exp
		red := num(e["reduce"])
		if red.Sign() <= 0 || red.Cmp(num(e["open"])) > 0 {
			return fail(BindingMismatch, "reduce is not above zero and at most open")
		}
		add(str(e["debtor"]), k, red)
		add(str(e["creditor"]), k, new(big.Int).Neg(red))
	}
	seen, total := map[string]bool{}, map[assetKey]*big.Int{}
	for _, x := range r.Arr("positions") {
		p := obj(x)
		party := str(p["party"])
		if seen[party] || delta[party] == nil {
			return fail(BindingMismatch, "a party has two positions, or none of the entries")
		}
		seen[party] = true
		want := 0
		for _, d := range delta[party] {
			if d.Sign() != 0 {
				want++
			}
		}
		for _, y := range p["changes"].([]any) {
			c := obj(y)
			k := assetKey{str(c["asset_id"]), c["exponent"].(int64)}
			if v, ok := exp[k.id]; ok && v != k.exp {
				return fail(AssetMismatch, "asset %s has two exponents", k.id)
			}
			n, _ := new(big.Int).SetString(str(c["delta"]), 10)
			d := delta[party][k]
			if d == nil || n.Sign() == 0 || d.Cmp(n) != 0 {
				return fail(BindingMismatch, "a change does not equal the reductions of the party")
			}
			if total[k] == nil {
				total[k] = new(big.Int)
			}
			total[k].Add(total[k], n)
			want--
		}
		if want != 0 {
			return fail(BindingMismatch, "a position leaves out a change")
		}
	}
	for p := range delta {
		if !seen[p] {
			return fail(BindingMismatch, "a party in an entry has no position")
		}
	}
	for _, t := range total {
		if t.Sign() != 0 {
			return fail(BindingMismatch, "the deltas of an asset do not add up to zero")
		}
	}
	return nil
}

// Due is TRD-019: the debt has matured at the time of the proposal, or both agreed
// to an earlier discharge.
func Due(ob, proposal *Record, earlierAgreed bool) bool {
	return earlierAgreed || !ob.Time("matures_at").After(proposal.Time("issued_at"))
}

// CheckObligationChange is TRD-036. open is the open part before the change,
// prev the change before it or nil, stated whether the agreement states an expiry.
func CheckObligationChange(c, ob, prev *Record, open *big.Int, stated bool) error {
	if err := bind(c, "obligation_digest", ob.digest); err != nil {
		return err
	}
	if c.Str("issuer") != ob.Str("creditor") {
		return fail(BindingMismatch, "the creditor signs a change")
	}
	want, link := big.NewInt(1), ""
	if prev != nil {
		want.Add(want, num(prev.Str("sequence")))
		link = prev.digest
	}
	if num(c.Str("sequence")).Cmp(want) != 0 || c.Str("previous") != link {
		return fail(BindingMismatch, "sequence or previous does not follow the change before it")
	}
	if c.Str("kind") == "expired" && !stated {
		return fail(BindingMismatch, "the agreement states no expiry")
	}
	if new(big.Int).Sub(open, num(c.Str("amount"))).Cmp(num(c.Str("open"))) != 0 {
		return fail(BindingMismatch, "open is not the open part before the change less amount")
	}
	return nil
}

// CheckEntryAgainstBooks is the check of a party before it signs a consent, TRD-022.
func CheckEntryAgainstBooks(e map[string]any, ob *Record, open *big.Int) error {
	if e["obligation_digest"] != any(ob.digest) || e["debtor"] != ob.Obj["debtor"] || e["creditor"] != ob.Obj["creditor"] {
		return fail(BindingMismatch, "the entry does not match the debt")
	}
	if !sameAsset(e, ob.Map("amount")) {
		return fail(AssetMismatch, "the entry has another asset")
	}
	if num(e["open"]).Cmp(open) > 0 {
		return fail(BindingMismatch, "open is larger than the own books show")
	}
	return nil
}

// CheckClearingConsent compares a consent with its proposal, TRD-022.
func CheckClearingConsent(c, p *Record) error {
	if err := bind(c, "proposal_digest", p.digest); err != nil {
		return err
	}
	for _, x := range p.Arr("positions") {
		if obj(x)["party"] == c.Obj["issuer"] && Equal(x, c.Obj["position"]) {
			return nil
		}
	}
	return fail(BindingMismatch, "position is not the own position of the issuer in the proposal")
}

// DecideClearing is TRD-023. held maps a party to the instant when the decider
// received its valid consent. It returns "" while the decider has to wait.
func DecideClearing(parties []string, held map[string]time.Time, decideBy, now time.Time) string {
	for _, p := range parties {
		if t, ok := held[p]; !ok || !t.Before(decideBy) {
			if now.Before(decideBy) {
				return ""
			}
			return "abandoned"
		}
	}
	return "committed"
}

// PartyState is the state of one party after its consent, TRD-023 and TRD-037.
type PartyState struct {
	Self     string
	Parties  []string
	State    string // reserved, committed or released
	Fault    bool   // the decider signed two different results
	decision string
	mine     map[string]string            // number -> own answer
	others   map[string]map[string]string // number -> party -> answer
}

func NewPartyState(self string, parties []string) *PartyState {
	return &PartyState{Self: self, Parties: parties, State: "reserved", mine: map[string]string{}, others: map[string]map[string]string{}}
}

// blocked: an own agreement to a number that no other party has refused.
func (p *PartyState) blocked() bool {
	for n, a := range p.mine {
		if a != "agree" {
			continue
		}
		refused := false
		for who, x := range p.others[n] {
			refused = refused || who != p.Self && x == "refuse"
		}
		if !refused {
			return true
		}
	}
	return false
}

func (p *PartyState) apply() {
	if p.State != "reserved" || p.decision == "" || p.blocked() {
		return
	}
	if p.decision == "committed" {
		p.State = "committed"
	} else {
		p.State = "released"
	}
}

// Decision takes a verified decision. It waits while an own agreement is open.
func (p *PartyState) Decision(result string) {
	if p.decision != "" && p.decision != result {
		p.Fault = true
		return
	}
	p.decision = result
	p.apply()
}

// Answer gives the party's answer to a release number. want is what its owner
// would say. The first answer is stored and never changes.
func (p *PartyState) Answer(number string, want string) string {
	if a, ok := p.mine[number]; ok {
		return a
	}
	if p.State == "committed" {
		want = "refuse"
	}
	p.mine[number] = want
	p.Receive(number, p.Self, want)
	return want
}

// Receive takes a verified answer of a party. A second answer changes nothing.
func (p *PartyState) Receive(number, party, answer string) {
	if p.others[number] == nil {
		p.others[number] = map[string]string{}
	}
	if _, ok := p.others[number][party]; !ok {
		p.others[number][party] = answer
	}
	all := true
	for _, x := range p.Parties {
		all = all && p.others[number][x] == "agree"
	}
	if all && p.State == "reserved" {
		p.State = "released"
	}
	p.apply()
}

// Payment is one offline payment that was presented.
type Payment struct {
	Digest, Payee, Previous string
	Amount, Sequence        *big.Int
	Presented               time.Time
}

// Settlement is the result of TRD-026.
type Settlement struct {
	Paid     map[string]*big.Int // payment digest -> paid
	Unpaid   map[string]*big.Int // stays a debt of the owner
	ToOwner  *big.Int
	Conflict [][2]string // TRD-027
}

// SettleOffline settles the payments of one allowance. presentBy is the date that
// applies now, after any extension.
func SettleOffline(ceiling *big.Int, overflow string, presentBy time.Time, pays []Payment) Settlement {
	r := Settlement{Paid: map[string]*big.Int{}, Unpaid: map[string]*big.Int{}}
	var in []Payment
	seen := map[string]bool{}
	sum := new(big.Int)
	var uniq []Payment
	for _, p := range pays {
		late := !p.Presented.Before(presentBy)
		if seen[p.Digest] {
			continue
		}
		if late {
			if !slices.ContainsFunc(pays, func(q Payment) bool { return q.Digest == p.Digest && q.Presented.Before(presentBy) }) {
				seen[p.Digest] = true
				uniq = append(uniq, p)
				r.Paid[p.Digest], r.Unpaid[p.Digest] = new(big.Int), new(big.Int).Set(p.Amount)
			}
			continue
		}
		seen[p.Digest] = true
		in, uniq = append(in, p), append(uniq, p)
		sum.Add(sum, p.Amount)
	}
	left := new(big.Int).Set(ceiling)
	pay := func(p Payment, n *big.Int) {
		r.Paid[p.Digest], r.Unpaid[p.Digest] = n, new(big.Int).Sub(p.Amount, n)
		left.Sub(left, n)
	}
	switch {
	case sum.Cmp(ceiling) <= 0:
		for _, p := range in {
			pay(p, new(big.Int).Set(p.Amount))
		}
	case overflow == "first":
		slices.SortFunc(in, func(a, b Payment) int {
			if c := a.Sequence.Cmp(b.Sequence); c != 0 {
				return c
			}
			return cmpString(a.Digest, b.Digest)
		})
		for _, p := range in {
			n := new(big.Int).Set(p.Amount)
			if n.Cmp(left) > 0 {
				n.Set(left)
			}
			pay(p, n)
		}
	default:
		w := map[string]*big.Int{}
		for _, p := range in {
			w[p.Digest] = p.Amount
		}
		s := ShareByIdentity(ceiling, w) // equal remainders by digest, lowest first
		for _, p := range in {
			pay(p, s[p.Digest])
		}
	}
	r.ToOwner = left
	for i, a := range uniq {
		for _, b := range uniq[i+1:] {
			if a.Sequence.Cmp(b.Sequence) == 0 || a.Previous == b.Previous {
				r.Conflict = append(r.Conflict, [2]string{a.Digest, b.Digest})
			}
		}
	}
	return r
}

// CheckOfflinePayment compares a payment with its allowance, TRD-025.
func CheckOfflinePayment(p, al *Record) error {
	if err := bind(p, "allowance_digest", al.digest); err != nil {
		return err
	}
	if !sameAsset(p.Map("amount"), al.Map("ceiling")) {
		return fail(AssetMismatch, "the payment has another asset than the ceiling")
	}
	t := p.Time("issued_at")
	if t.Before(al.Time("not_before")) || !t.Before(al.Time("expires_at")) {
		return fail(NotCurrent, "the payment is outside the period of the allowance")
	}
	return nil
}

// ExtendPresentBy adds the time in which presentations could not be received.
func ExtendPresentBy(presentBy time.Time, outage time.Duration) time.Time {
	return presentBy.Add(outage)
}

// Observation is the part of a wwap.observation that counting needs.
type Observation struct{ Issuer, Job, Result string }

// CountObservations is TRD-029: several observations about one job, or from
// identities under one owner, count once. relied is the choice of the reader, nil
// for every issuer. ownerOf maps an identity to its owner.
func CountObservations(obs []Observation, relied map[string]bool, ownerOf func(string) string) [][]int {
	parent := map[string]string{}
	var find func(x string) string
	find = func(x string) string {
		if parent[x] == "" || parent[x] == x {
			parent[x] = x
			return x
		}
		parent[x] = find(parent[x])
		return parent[x]
	}
	for _, o := range obs {
		if relied == nil || relied[o.Issuer] {
			parent[find("job "+o.Job)] = find("owner " + ownerOf(o.Issuer))
		}
	}
	var out [][]int
	at := map[string]int{}
	for i, o := range obs {
		if relied != nil && !relied[o.Issuer] {
			continue
		}
		g := find("job " + o.Job)
		if n, ok := at[g]; ok {
			out[n] = append(out[n], i)
		} else {
			at[g] = len(out)
			out = append(out, []int{i})
		}
	}
	return out
}

// RelyOnTotals is TRD-039 for totals that could cover the same jobs.
func RelyOnTotals(counts ...*big.Int) *big.Int {
	m := new(big.Int)
	for _, c := range counts {
		if c.Cmp(m) > 0 {
			m = c
		}
	}
	return m
}

// CheckPresentation is TRD-039 for one reader. shown are the records by digest.
func CheckPresentation(p *Record, audience, nonce string, shown map[string]*Record, now time.Time) error {
	if err := bindAll(p, "audience", audience, "nonce", nonce); err != nil {
		return err
	}
	for _, d := range p.Arr("records") {
		r := shown[str(d)]
		if r == nil || r.Str("subject") != p.Str("issuer") {
			return fail(BindingMismatch, "a record is missing or has another subject")
		}
	}
	return CheckNow(p, now)
}

// CheckTrial compares a trial with its work order and its cover order, TRD-030.
func CheckTrial(t, work, cover *Record) error {
	if err := bind(t, "order_digest", work.digest); err != nil {
		return err
	}
	if err := bind(work, "caller", t.Str("caller")); err != nil {
		return err
	}
	pof := num(t.Map("worker_pay_on_fail")["amount"])
	fixed, rest := new(big.Int), new(big.Int)
	for _, x := range work.Arr("slices") {
		s := obj(x)
		if s["payee"] != t.Obj["worker"] {
			continue
		}
		switch {
		case s["event"] == "delivered":
			fixed.Add(fixed, num(s["amount"]))
		case s["event"] == "approved" && s["event_by"] == t.Obj["evaluator"]:
			rest.Add(rest, num(s["amount"]))
		default:
			return fail(BindingMismatch, "the worker's pay is not in the two slices of a trial")
		}
	}
	if !sameAsset(t.Map("worker_pay_on_fail"), work.Map("price")) {
		return fail(AssetMismatch, "worker_pay_on_fail has another asset than the order")
	}
	if fixed.Cmp(pof) != 0 {
		return fail(BindingMismatch, "the slice for delivered is not worker_pay_on_fail")
	}
	if err := bind(cover, "caller", t.Str("underwriter")); err != nil {
		return err
	}
	if !Equal(cover.Obj["price"], t.Obj["max_loss"]) {
		return fail(BindingMismatch, "the price of the cover is not max_loss")
	}
	for _, x := range cover.Arr("slices") {
		s := obj(x)
		if s["payee"] != t.Obj["caller"] || s["event_by"] != t.Obj["evaluator"] || s["event"] != "trial-failed" || s["if_silent"] != "return" {
			return fail(BindingMismatch, "the cover does not follow TRD-030")
		}
	}
	return nil
}

// Pledge is the part of a pledge that the decider counts.
type Pledge struct {
	Digest, Keeper string
	Counted        *big.Int
	HeldAt         time.Time // zero when no keeper holds the money
}

// FundingResult is TRD-032.
func FundingResult(minimum *big.Int, keepers []string, closesAt time.Time, pledges []Pledge) (string, *big.Int, []string) {
	sum := new(big.Int)
	in := map[string]bool{}
	for _, p := range pledges {
		if in[p.Digest] || p.HeldAt.IsZero() || !p.HeldAt.Before(closesAt) || !slices.Contains(keepers, p.Keeper) {
			continue
		}
		in[p.Digest] = true
		sum.Add(sum, p.Counted)
	}
	res := "not-met"
	if sum.Cmp(minimum) >= 0 {
		res = "met"
	}
	return res, sum, sortedKeys(in)
}

// StoredNotice is a verified notice as a user of the work keeps it.
type StoredNotice struct{ Digest, Kind, Subject, Issuer string }

// NeedReview is TRD-002 and TRD-003 for a store of modules and notices. A notice
// from the wrong issuer has no effect. A reinstated notice lets new use begin after
// a check, so it does not take a mark away.
func NeedReview(issuers map[string]string, sources map[string][]string, notices []StoredNotice) []string {
	hit := map[string]bool{}
	for _, n := range notices {
		if (n.Kind == "corrected" || n.Kind == "withdrawn") && issuers[n.Subject] == n.Issuer {
			for _, d := range Dependents(sources, n.Subject) {
				hit[d] = true
			}
		}
	}
	return sortedKeys(hit)
}

// CheckOrder checks an order record that was built outside the schema, for tests.
func CheckOrder(r *Record) error { return r.orderStructure() }

// CheckProposalForm does the same for a clearing proposal.
func CheckProposalForm(r *Record) error { return r.proposalStructure() }

// Bare wraps an object as a record without checks, for tests with short names.
func Bare(typ string, m map[string]any) *Record {
	d, _ := RecordDigest(map[string]any{"type": typ, "version": int64(1), "x": m})
	return &Record{Type: typ, Version: 1, Obj: m, digest: d}
}

// Answers returns a copy of the own answers of a party.
func (p *PartyState) Answers() map[string]string {
	m := map[string]string{}
	for k, v := range p.mine {
		m[k] = v
	}
	return m
}
