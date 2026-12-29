package wwap

import (
	"math/big"
	"slices"
	"strconv"
	"time"
)

func bind(r *Record, member, want string) error {
	if r.Str(member) != want {
		return fail(BindingMismatch, "%s: member %s names something else", r.Type, member)
	}
	return nil
}

func bindAll(r *Record, pairs ...string) error {
	for i := 0; i+1 < len(pairs); i += 2 {
		if err := bind(r, pairs[i], pairs[i+1]); err != nil {
			return err
		}
	}
	return nil
}

// CheckManifest verifies a manifest with the evidence inside it, WIR-025. want is
// the identity that the client already knows, or "" (WIR-044). held is the
// manifest that the client verified before, or nil.
func CheckManifest(s *Store, m *Record, want string, held *Record, now time.Time) error {
	if want != "" && m.Str("issuer") != want {
		return fail(BindingMismatch, "the manifest belongs to another identity")
	}
	ev, err := ParseEvidence(map[string]any{"identity_records": m.Obj["identity_records"], "delegations": m.Obj["delegations"], "revocations": m.Obj["revocations"]})
	if err != nil {
		return err
	}
	for i, r := range ev.IdentityRecords {
		if nameOf(r) != m.Str("issuer") {
			return fail(BindingMismatch, "identity_records belong to another identity than issuer")
		}
		if r.Str("sequence") != strconv.Itoa(i) {
			return fail(BindingMismatch, "identity_records are not in order from sequence 0")
		}
	}
	for _, l := range [][]*Record{ev.Delegations, ev.Revocations} {
		for _, d := range l {
			if d.Str("identity") != m.Str("issuer") {
				return fail(BindingMismatch, "a %s belongs to another identity than issuer", d.Type)
			}
		}
	}
	if err := s.Merge(ev, now); err != nil {
		return err
	}
	if _, err := s.Verify(m, m.Str("issuer"), now); err != nil {
		return err
	}
	if err := CheckNow(m, now); err != nil {
		return err
	}
	return CheckRevision(m, held)
}

// CheckRevision compares a manifest with the one verified before. contradiction
// tells the caller to keep both and to start no new purchase.
func CheckRevision(m, held *Record) error {
	if held == nil || held.Str("issuer") != m.Str("issuer") {
		return nil
	}
	c := num(m.Str("revision")).Cmp(num(held.Str("revision")))
	if c < 0 {
		return fail(NotCurrent, "a manifest with revision %s is already verified", held.Str("revision"))
	}
	if Contradicts(m, held) {
		return fail(NotCurrent, "two manifests with revision %s", held.Str("revision"))
	}
	return nil
}

// Contradicts: same issuer and revision, different digests.
func Contradicts(a, b *Record) bool {
	return a.Str("issuer") == b.Str("issuer") && a.Str("revision") == b.Str("revision") && a.digest != b.digest
}

// MissingProfiles lists the required profiles that are not supported.
func MissingProfiles(required, supported []any) []string {
	var out []string
	for _, p := range required {
		if !containsStr(supported, p.(string)) {
			out = append(out, p.(string))
		}
	}
	return out
}

// CheckContent compares bytes with a content object.
func CheckContent(c map[string]any, b []byte) error {
	if c["size"] != strconv.Itoa(len(b)) {
		return fail(BindingMismatch, "size is %v, the bytes are %d", c["size"], len(b))
	}
	if err := CheckDigestText(c["digest"].(string)); err != nil {
		return err
	}
	if c["digest"] != RawDigest(b) {
		return fail(BindingMismatch, "digest does not match the bytes")
	}
	return nil
}

// Offer is what a provider compares a request with. nil members are not checked.
type Offer struct {
	Identity    string
	Profiles    []any
	Services    []any // service entries of the manifest
	Payment     []any // pairs of rail and record keeper that the provider accepts
	Free        bool  // the provider asks no price for this service
	Unavailable bool
}

func OfferOf(m *Record) Offer {
	return Offer{Identity: m.Str("issuer"), Profiles: m.Arr("profiles"), Services: m.Arr("services"), Payment: m.Arr("payment")}
}

// CheckRequest is the provider's check of a request, without its signatures.
// input nil means that the bytes are checked elsewhere.
func CheckRequest(r *Record, input []byte, o Offer, now time.Time) error {
	if err := bind(r, "audience", o.Identity); err != nil {
		return err
	}
	if err := CheckNow(r, now); err != nil {
		return err
	}
	if o.Profiles != nil {
		if m := MissingProfiles(r.Arr("required_profiles"), o.Profiles); len(m) > 0 {
			return &Error{Code: UnsupportedProfile, Msg: "required profiles are not supported", Missing: m}
		}
	}
	if o.Services != nil {
		var svc map[string]any
		for _, s := range o.Services {
			if s.(map[string]any)["service_id"] == r.Obj["service_id"] {
				svc = s.(map[string]any)
			}
		}
		if svc == nil {
			return fail(BindingMismatch, "service_id is not offered")
		}
		if !containsStr(svc["input_types"].([]any), r.Map("input")["media_type"].(string)) {
			return fail(BindingMismatch, "media type is not offered")
		}
		for _, u := range r.Arr("usage") {
			if containsStr(svc["rights"].([]any), u.(string)) {
				continue
			}
			if !reg().uses[u.(string)] {
				return fail(UnsupportedCritical, "use %v is not implemented", u)
			}
			return fail(UseNotOffered, "use %v is not offered", u)
		}
	}
	if input != nil {
		if err := CheckContent(r.Map("input"), input); err != nil {
			return err
		}
	}
	if o.Unavailable {
		return fail(NotAvailable, "the service is not available")
	}
	// WIR-028: a shared "none" pair cannot pay for a priced service.
	if want := r.Arr("payment"); len(want) > 0 && o.asksPrice() {
		if !slices.ContainsFunc(want, func(p any) bool {
			pair := obj(p)
			return pair["rail"] != "none" && hasPair(o.Payment, pair["rail"], pair["record_keeper"])
		}) {
			return fail(NotAvailable, "none of the ways to pay in the request is accepted")
		}
	}
	return nil
}

// asksPrice says whether the provider asks a price for the service. One without any
// price lists the rail none (WIR-025).
func (o Offer) asksPrice() bool {
	return !o.Free && slices.ContainsFunc(o.Payment, func(p any) bool { return obj(p)["rail"] != "none" })
}

// hasPair says whether the list holds this pair. One half from one pair and the other
// half from another is not a pair.
func hasPair(pairs []any, rail, keeper any) bool {
	return slices.ContainsFunc(pairs, func(p any) bool { return obj(p)["rail"] == rail && obj(p)["record_keeper"] == keeper })
}

// CheckQuote is the caller's check of a quote against its own request, WIR-050,
// without the signatures. assets come from the manifest, nil skips that check.
func CheckQuote(req, q *Record, assets map[string]int64, now time.Time) error {
	if err := checkNow(q, QuoteExpired, now); err != nil {
		return err
	}
	if err := bindAll(q, "issuer", req.Str("audience"), "caller", req.Str("caller"), "service_id", req.Str("service_id"), "request_digest", req.digest); err != nil {
		return err
	}
	// WIR-029: rail and record_keeper are one of the pairs that the request names.
	if pairs := req.Arr("payment"); len(pairs) > 0 && q.Str("rail") != "none" && !hasPair(pairs, q.Obj["rail"], q.Obj["record_keeper"]) {
		return fail(BindingMismatch, "the request does not name this way to pay")
	}
	terms := q.Map("terms")
	for _, u := range req.Arr("usage") {
		if !containsStr(terms["rights"].([]any), u.(string)) {
			return fail(BindingMismatch, "terms.rights does not include %v", u)
		}
	}
	sel := q.Arr("selected_profiles")
	if m := MissingProfiles(req.Arr("required_profiles"), sel); len(m) > 0 {
		return &Error{Code: UnsupportedProfile, Msg: "the quote omits a required profile", Missing: m}
	}
	for _, p := range sel {
		if !containsStr(req.Arr("required_profiles"), p.(string)) && !containsStr(req.Arr("optional_profiles"), p.(string)) {
			return fail(UnsupportedProfile, "the quote adds profile %v", p)
		}
	}
	if assets != nil {
		if err := checkAsset(q.Map("price"), assets); err != nil {
			return err
		}
	}
	return knownNames(q)
}

// knownNames is the last rule of WIR-048 for a quote that the caller will use.
func knownNames(q *Record) error {
	if _, ok := reg().rails[q.Str("rail")]; !ok {
		return fail(UnsupportedCritical, "rail %s is not implemented", q.Str("rail"))
	}
	terms := q.Map("terms")
	if !reg().refunds[terms["refund"].(string)] {
		return fail(UnsupportedCritical, "refund rule %v is not implemented", terms["refund"])
	}
	for _, p := range terms["payees"].([]any) {
		if !reg().roles[p.(map[string]any)["role"].(string)] {
			return fail(UnsupportedCritical, "payee role %v is not implemented", p.(map[string]any)["role"])
		}
	}
	return nil
}

// CheckDocuments: before it accepts, the caller holds the bytes of every listed
// document, WIR-030. docs is keyed by digest.
func CheckDocuments(q *Record, docs map[string][]byte) error {
	for _, d := range q.Map("terms")["documents"].([]any) {
		c := d.(map[string]any)["content"].(map[string]any)
		b, ok := docs[c["digest"].(string)]
		if !ok {
			return fail(BindingMismatch, "the bytes of a listed document are missing")
		}
		if err := CheckContent(c, b); err != nil {
			return err
		}
	}
	return nil
}

// checkAcceptanceForm compares an acceptance with its quote, WIR-031.
func checkAcceptanceForm(q, a *Record) error {
	if err := bindAll(a, "quote_digest", q.digest, "audience", q.Str("issuer"), "caller", q.Str("caller")); err != nil {
		return err
	}
	price, max := q.Map("price"), a.Map("max_total")
	if !sameAsset(price, max) {
		return fail(AssetMismatch, "max_total has another asset or exponent than the price")
	}
	if num(max["amount"]).Cmp(num(price["amount"])) < 0 {
		return fail(LimitTooLow, "the price exceeds max_total")
	}
	if a.Time("expires_at").After(q.Time("expires_at")) {
		return fail(BindingMismatch, "the acceptance expires after the quote")
	}
	return nil
}

// CheckAcceptance is the comparison of step 4 of WIR-033 without signer, limits of
// a delegation and funds.
func CheckAcceptance(q, a *Record, now time.Time) error {
	if err := checkAcceptanceForm(q, a); err != nil {
		return err
	}
	return CheckNow(a, now)
}

func bindOperation(r, a *Record) error {
	return bindAll(r, "operation_key", a.Str("operation_key"), "acceptance_digest", a.digest)
}

// CheckOperation is the caller's check of an operation record. Its issuer is the
// provider, or the record keeper that answered a close (WIR-041, WIR-054).
func CheckOperation(q, a, op *Record) error {
	if err := bindOperation(op, a); err != nil {
		return err
	}
	if err := bind(op, "caller", a.Str("caller")); err != nil {
		return err
	}
	if op.Str("issuer") == q.Str("issuer") {
		if op.Str("state") == "accepted" && op.Str("revision") == "1" && op.Time("recorded_at").After(a.Time("expires_at")) {
			return fail(BindingMismatch, "accepted after the acceptance expired")
		}
		return checkReceiptNamed(q, op)
	}
	if op.Str("issuer") == q.Str("record_keeper") && op.Str("state") == "refused" {
		return nil
	}
	return fail(BindingMismatch, "issuer is neither the provider nor the record keeper")
}

// checkReceiptNamed: a final operation with a price names its receipt, WIR-034. With
// another record keeper the provider can report failed without one: it never sent the
// answer, or the record keeper refused the acceptance.
func checkReceiptNamed(q, op *Record) error {
	st := op.Str("state")
	if st != "ready" && st != "failed" || num(q.Map("price")["amount"]).Sign() == 0 || op.Obj["receipt_digest"] != nil {
		return nil
	}
	if st == "failed" && q.Str("record_keeper") != q.Str("issuer") {
		return nil
	}
	return fail(BindingMismatch, "a final operation with a price has no receipt")
}

// ChargeOf gives what an answer asks for each payee of the quote and the sum: the
// amounts of the quote, or those of charge/1, which are never above them (WIR-041).
// Without an answer, use the limits in the quote.
func ChargeOf(q, ans *Record) ([]string, *big.Int, error) {
	payees := q.Map("terms")["payees"].([]any)
	var asked []any
	less := false
	if ans != nil {
		asked, less = ans.Map("extensions")[ExtCharge].([]any)
	}
	if less && len(asked) != len(payees) {
		return nil, nil, fail(BindingMismatch, "charge/1 has %d amounts for %d payees", len(asked), len(payees))
	}
	out, sum := []string{}, new(big.Int)
	for i, p := range payees {
		amount := obj(p)["amount"].(string)
		if less {
			if num(asked[i]).Cmp(num(amount)) > 0 {
				return nil, nil, fail(BindingMismatch, "charge/1 is above the quote for payee %d", i)
			}
			amount = asked[i].(string)
		}
		out = append(out, amount)
		sum.Add(sum, num(amount))
	}
	return out, sum, nil
}

// CheckAnswer is the caller's check of an answer and its bytes, WIR-050. content
// nil means that the bytes are not there.
func CheckAnswer(q, a, ans *Record, content []byte) error {
	if err := bindOperation(ans, a); err != nil {
		return err
	}
	if err := bindAll(ans, "issuer", q.Str("issuer"), "audience", a.Str("caller")); err != nil {
		return err
	}
	if _, _, err := ChargeOf(q, ans); err != nil {
		return err
	}
	if content == nil {
		return nil
	}
	return CheckContent(ans.Map("content"), content)
}

// CheckReceipt is the caller's check of a receipt, WIR-036. prev is the receipt
// with the highest revision that the caller already holds, or nil.
func CheckReceipt(q, a, rc, prev *Record) error {
	if err := bindOperation(rc, a); err != nil {
		return err
	}
	if err := bindAll(rc, "issuer", q.Str("record_keeper"), "caller", a.Str("caller"), "provider", q.Str("issuer"), "rail", q.Str("rail")); err != nil {
		return err
	}
	c := rc.Map("charged")
	if !sameAsset(c, q.Map("price")) {
		return fail(AssetMismatch, "the receipt has another asset or exponent than the price")
	}
	if chargeable(rc).Cmp(num(q.Map("price")["amount"])) > 0 {
		return fail(BindingMismatch, "charged and still_chargeable exceed the price")
	}
	if err := CheckReceiptPayees(q, nil, rc); err != nil {
		return err
	}
	return CheckNextReceipt(prev, rc)
}

// CheckReceiptPayees adds receipt rows by identity and role (WIR-036).
// Only the charge/1 amounts follow the order of the quote (WIR-041).
func CheckReceiptPayees(q, ans, rc *Record) error {
	if ans != nil && rc.Str("answer_digest") != ans.Digest() {
		return fail(BindingMismatch, "the receipt names a different answer")
	}
	amounts, _, err := ChargeOf(q, ans)
	if err != nil {
		return err
	}
	type payee struct{ identity, role string }
	key := func(row map[string]any) payee { return payee{row["identity"].(string), row["role"].(string)} }
	left := map[payee]*big.Int{}
	for i, part := range q.Map("terms")["payees"].([]any) {
		k := key(obj(part))
		if left[k] == nil {
			left[k] = new(big.Int)
		}
		left[k].Add(left[k], num(amounts[i]))
	}
	for _, part := range rc.Arr("payees") {
		row := obj(part)
		limit := left[key(row)]
		if limit == nil || limit.Sub(limit, num(row["amount"])).Sign() < 0 {
			return fail(BindingMismatch, "a receipt payee exceeds its share")
		}
	}
	return nil
}

func chargeable(rc *Record) *big.Int {
	return new(big.Int).Add(num(rc.Map("charged")["amount"]), num(rc.Map("still_chargeable")["amount"]))
}

// CheckNextReceipt compares two revisions of a receipt. Between revisions that do
// not follow each other only the totals can be compared.
func CheckNextReceipt(prev, rc *Record) error {
	if prev == nil {
		return nil
	}
	if rc.Str("receipt_id") != prev.Str("receipt_id") {
		return fail(BindingMismatch, "a correction has the same receipt_id")
	}
	if !sameAsset(rc.Map("charged"), prev.Map("charged")) {
		return fail(AssetMismatch, "a correction in another asset")
	}
	lo, hi := prev, rc
	c := num(rc.Str("revision")).Cmp(num(prev.Str("revision")))
	if c == 0 {
		return nil // the same record, or a contradiction that the account handles
	}
	if c < 0 {
		lo, hi = rc, prev
	}
	if new(big.Int).Sub(num(hi.Str("revision")), num(lo.Str("revision"))).Cmp(big.NewInt(1)) == 0 && hi.Str("previous") != lo.digest {
		return fail(BindingMismatch, "previous is not the digest of the revision before it")
	}
	for _, k := range []string{"charged", "returned"} {
		if num(hi.Map(k)["amount"]).Cmp(num(lo.Map(k)["amount"])) < 0 {
			return fail(BindingMismatch, "%s cannot fall", k)
		}
	}
	if chargeable(hi).Cmp(chargeable(lo)) > 0 {
		return fail(BindingMismatch, "charged and still_chargeable cannot rise together")
	}
	return nil
}

// reach gives the states that can follow a state, also over revisions that the
// caller did not see.
var reach = map[string][]string{"accepted": {"accepted", "ready", "failed", "unknown"}, "unknown": {"unknown", "ready", "failed"},
	"ready": {"ready"}, "failed": {"failed"}, "refused": {"refused"}}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// OperationsContradict is the proof of WIR-034 that an issuer contradicted itself.
func OperationsContradict(a, b *Record) bool {
	if a.digest == b.digest || a.Str("issuer") != b.Str("issuer") || a.Str("caller") != b.Str("caller") || a.Str("operation_key") != b.Str("operation_key") {
		return false
	}
	switch num(a.Str("revision")).Cmp(num(b.Str("revision"))) {
	case 0:
		return true
	case 1:
		a, b = b, a
	}
	return !has(reach[a.Str("state")], b.Str("state"))
}

// better ranks states for the caller: after refused and failed everything charged
// has to be returned.
var better = map[string]int{"accepted": 0, "unknown": 1, "ready": 2, "failed": 3, "refused": 4}

// BetterForCaller picks the record that binds the issuer after a contradiction.
func BetterForCaller(a, b *Record) *Record {
	if better[b.Str("state")] > better[a.Str("state")] {
		return b
	}
	return a
}

// DeliveryEnd is the last instant at which the answer is stored in time, WIR-034.
func DeliveryEnd(q *Record, firstAccepted time.Time) time.Time {
	return firstAccepted.Add(time.Duration(q.Map("terms")["deliver_within_seconds"].(int64)) * time.Second)
}

// Account is what the caller has set aside for one operation, WIR-041.
type Account struct {
	Quote, Acceptance *Record
	Reserved          *big.Int
	Contradiction     bool
	Evidence          []*Record // refused or contradicting records that are kept
	refusal           *Record   // by the record keeper
	final             bool      // a final state from the provider for a price of zero
	receipts          []*Record // accepted receipts
}

// NewAccount sets aside max_total before the acceptance is sent, WIR-032.
func NewAccount(q, a *Record) *Account {
	return &Account{Quote: q, Acceptance: a, Reserved: num(a.Map("max_total")["amount"])}
}

// ApplyOperation takes an operation record whose signatures were checked.
func (s *Account) ApplyOperation(op *Record) error {
	if err := CheckOperation(s.Quote, s.Acceptance, op); err != nil {
		return err
	}
	st := op.Str("state")
	if st == "refused" && op.Str("issuer") == s.Quote.Str("record_keeper") {
		s.refusal = op
	}
	if (st == "refused" || st == "ready" || st == "failed") && op.Str("issuer") == s.Quote.Str("issuer") && num(s.Quote.Map("price")["amount"]).Sign() == 0 {
		s.final = true
	}
	return nil
}

// ApplyReceipt takes a receipt whose signatures were checked.
func (s *Account) ApplyReceipt(rc *Record) error {
	if err := CheckReceipt(s.Quote, s.Acceptance, rc, nil); err != nil {
		return err
	}
	for _, x := range s.receipts {
		if x.digest == rc.digest {
			return nil
		}
		if x.Str("revision") == rc.Str("revision") || s.otherLine(x, rc) {
			continue
		}
		if err := CheckNextReceipt(x, rc); err != nil {
			s.Evidence = append(s.Evidence, rc)
			return err
		}
	}
	s.receipts = append(s.receipts, rc)
	return nil
}

// before gives the held receipt that rc names in previous, or nil.
func (s *Account) before(rc *Record) *Record {
	for _, x := range s.receipts {
		if x.digest == rc.Str("previous") {
			return x
		}
	}
	return nil
}

// otherLine says that two receipts of different revisions stand in two lines, which
// two receipts with one revision started (WIR-041).
func (s *Account) otherLine(a, b *Record) bool {
	lo, hi := a, b
	if num(a.Str("revision")).Cmp(num(b.Str("revision"))) > 0 {
		lo, hi = b, a
	}
	at := num(lo.Str("revision"))
	for x := s.before(hi); x != nil; x = s.before(x) {
		if num(x.Str("revision")).Cmp(at) <= 0 {
			return x.digest != lo.digest
		}
	}
	return false
}

// tips are the receipts that count: the newest one of each line. Without two
// receipts of one revision that is the one with the highest revision.
func (s *Account) tips() []*Record {
	var top *Record
	named, seen := map[string]bool{}, map[string]bool{}
	fork := false
	for _, rc := range s.receipts {
		fork = fork || seen[rc.Str("revision")]
		seen[rc.Str("revision")], named[rc.Str("previous")] = true, true
		if top == nil || num(rc.Str("revision")).Cmp(num(top.Str("revision"))) > 0 {
			top = rc
		}
	}
	if top == nil {
		return nil
	}
	if !fork {
		return []*Record{top}
	}
	return slices.DeleteFunc(slices.Clone(s.receipts), func(r *Record) bool { return named[r.digest] })
}

// Totals is the state of the set-aside amount. Nothing else than the records given
// to the account changes it: no timer, no transport error, no unsigned error.
type Totals struct{ Spent, Held, Free *big.Int }

func (s *Account) of(rc *Record) Totals {
	sp := new(big.Int).Sub(num(rc.Map("charged")["amount"]), num(rc.Map("returned")["amount"]))
	h := num(rc.Map("still_chargeable")["amount"])
	return Totals{sp, h, new(big.Int).Sub(new(big.Int).Sub(s.Reserved, sp), h)}
}

func (s *Account) Totals() Totals {
	return s.TotalsFor(s.tips())
}

// TotalsFor compares the newest verified receipt on every line together.
// A refusal can release a hold only when none of those lines shows a charge.
func (s *Account) TotalsFor(latest []*Record) Totals {
	zero := func() *big.Int { return new(big.Int) }
	charged := false
	var best *Totals
	for _, rc := range latest {
		charged = charged || num(rc.Map("charged")["amount"]).Sign() > 0
		t := s.of(rc)
		if best == nil || t.Free.Cmp(best.Free) < 0 ||
			(t.Free.Cmp(best.Free) == 0 && t.Spent.Cmp(best.Spent) > 0) {
			best = &t
		}
	}
	all := Totals{zero(), zero(), new(big.Int).Set(s.Reserved)}
	s.Contradiction = len(latest) > 1 || (s.refusal != nil && charged)
	if s.refusal != nil && !charged {
		return all
	}
	if best != nil {
		return *best
	}
	if s.final {
		return all
	}
	return Totals{zero(), new(big.Int).Set(s.Reserved), zero()}
}

// ConvertAmount is WIR-042: amount * 10^(target - exponent), whole or refused.
func ConvertAmount(amount string, exponent, target int64) (string, error) {
	if !counterRe.MatchString(amount) || exponent < 0 || exponent > 30 || target < 0 || target > 30 {
		return "", fail(Malformed, "not an amount with an exponent from 0 to 30")
	}
	n := num(amount)
	d := target - exponent
	if d >= 0 {
		n.Mul(n, new(big.Int).Exp(big.NewInt(10), big.NewInt(d), nil))
	} else {
		r := new(big.Int)
		n.QuoRem(n, new(big.Int).Exp(big.NewInt(10), big.NewInt(-d), nil), r)
		if r.Sign() != 0 {
			return "", fail(AssetMismatch, "the amount is not whole in the target unit")
		}
	}
	out, err := counterText(n)
	if err != nil {
		return "", fail(AssetMismatch, "the amount has more than 38 digits in the target unit")
	}
	return out, nil
}
