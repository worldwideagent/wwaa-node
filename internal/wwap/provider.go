package wwap

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"os"
	"slices"
	"sync"
	"time"
)

// Journal makes a decision durable before anything acts on it.
type Journal interface{ Append(entry any) error }

// FileJournal appends one JSON line for each entry and syncs it to the disk.
type FileJournal struct{ f *os.File }

func OpenFileJournal(path string) (*FileJournal, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	return &FileJournal{f}, err
}

func (j *FileJournal) Append(entry any) error {
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if _, err = j.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return j.f.Sync()
}

func (j *FileJournal) Close() error { return j.f.Close() }

// NoJournal is for tests of the decisions alone.
type NoJournal struct{}

func (NoJournal) Append(any) error { return nil }

// Operation is the provider's stored decision for one scope.
type Operation struct {
	Provider, Caller, Key string
	ID                    string
	AcceptanceDigest      string
	QuoteDigest           string
	Delegation            string // digest of the delegation that signed, or ""
	SpendKey              string // the key of that delegation, whose operations count together
	Asset, RecordKeeper   string
	Price                 string
	State                 string
	Revision              int64
	RecordedAt            string
	FirstAccepted         string
	ReadyAt               string
	Sequence              int // key state of the caller at the decision
	AnswerDigest          string
	ReceiptDigest         string
	Code                  string
	Answer, Receipt       map[string]any
	Content               []byte
	NoStore               bool `json:"-"`
}

func (o *Operation) receipt() *Record {
	if o.Receipt == nil {
		return nil
	}
	return &Record{Type: "wwap.receipt", Version: 1, Obj: o.Receipt, digest: o.ReceiptDigest}
}

// stillChargeable is what is set aside for an operation at the record keeper.
func (o *Operation) stillChargeable() *big.Int {
	if r := o.receipt(); r != nil {
		return num(r.Map("still_chargeable")["amount"])
	}
	if o.State == "accepted" || o.State == "unknown" {
		return num(o.Price)
	}
	return new(big.Int)
}

func (o *Operation) exposure() Exposure {
	e := Exposure{o.Asset, o.RecordKeeper, new(big.Int), new(big.Int), o.stillChargeable()}
	if r := o.receipt(); r != nil {
		e.Charged, e.Returned = num(r.Map("charged")["amount"]), num(r.Map("returned")["amount"])
	}
	return e
}

// A signed record keeps the same integer representation on both sides of a
// restart. encoding/json otherwise reads interface-valued numbers as float64.
type journalRecord map[string]any

func (r *journalRecord) UnmarshalJSON(data []byte) error {
	v, err := ParseStrict(data)
	if err != nil {
		return err
	}
	m, ok := v.(map[string]any)
	if !ok && v != nil {
		return fmt.Errorf("journal: expected an object or null")
	}
	*r = m
	return nil
}

func (op *Operation) UnmarshalJSON(data []byte) error {
	type plain Operation
	row := struct {
		*plain
		Answer, Receipt journalRecord
	}{plain: (*plain)(op)}
	if err := json.Unmarshal(data, &row); err != nil {
		return err
	}
	op.Answer, op.Receipt = row.Answer, row.Receipt
	return nil
}

type journalEntry struct {
	Quote      journalRecord `json:",omitempty"`
	Acceptance journalRecord `json:",omitempty"`
	Op         *Operation    `json:",omitempty"`
	Nonce      string        `json:",omitempty"`
	Until      time.Time     `json:",omitzero"`
}

// SignFunc signs the record of a provider. It fills "signatures".
type SignFunc func(rec map[string]any) error

// Provider decides acceptances for one provider identity.
type Provider struct {
	mu       sync.Mutex
	Identity string
	Store    *Store
	Journal  Journal
	Sign     SignFunc
	Now      func() time.Time
	// Assume replaces the signature check, for tests that give the delegation.
	Assume func(r *Record) (*Signer, error)
	// Balances gives what a caller owns where the provider is the record keeper, as
	// money objects, before the amounts set aside or spent here. nil means that the
	// balance is not checked.
	Balances func(caller string) []map[string]any
	// Other gives the rows for everything else that is open for a caller, WIR-055.
	Other func(caller string) []map[string]any
	// Release makes and signs the receipt with nothing charged and nothing still
	// chargeable, when this provider is the record keeper and gives up an operation.
	Release func(op *Operation, q *Record, now time.Time) (*Record, error)
	// Restored is the moment of a restored backup, zero when nothing was lost or when
	// the missing decisions were rebuilt.
	Restored time.Time
	// Announced is the issued_at of the manifest that says that records were lost.
	Announced time.Time
	// Stopped is set when the clock cannot be kept within 300 seconds, WIR-009.
	Stopped     bool
	quotes      map[string]*Record
	acceptances map[string]*Record
	ops         map[string]*Operation
	nonces      map[string]time.Time
}

// ErrTransition is a fault of the provider's own software.
var ErrTransition = fail(BindingMismatch, "the state cannot change in that way")

func NewProvider(identity string, s *Store, j Journal, now func() time.Time) *Provider {
	return &Provider{Identity: identity, Store: s, Journal: j, Now: now, quotes: map[string]*Record{},
		acceptances: map[string]*Record{}, ops: map[string]*Operation{}, nonces: map[string]time.Time{}}
}

// Replay loads a journal before serving any requests. Older journals have
// decisions and nonces but no signed papers. Do not invent missing records.
func (p *Provider) Replay(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	quotes, acceptances := maps.Clone(p.quotes), maps.Clone(p.acceptances)
	ops, nonces := maps.Clone(p.ops), maps.Clone(p.nonces)
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<26)
	for sc.Scan() {
		var e journalEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return fmt.Errorf("journal: %w", err)
		}
		if e.Quote != nil {
			q, err := CheckRecord(map[string]any(e.Quote), "wwap.quote")
			if err != nil {
				return fmt.Errorf("journal: %w", err)
			}
			if q.Str("issuer") != p.Identity {
				return fmt.Errorf("journal: quote belongs to a different provider")
			}
			quotes[q.digest] = q
		}
		if e.Acceptance != nil {
			a, err := CheckRecord(map[string]any(e.Acceptance), "wwap.acceptance")
			if err != nil {
				return fmt.Errorf("journal: %w", err)
			}
			op := e.Op
			if op == nil || a.digest != op.AcceptanceDigest || a.Str("audience") != p.Identity ||
				a.Str("caller") != op.Caller || a.Str("operation_key") != op.Key || a.Str("quote_digest") != op.QuoteDigest {
				return fmt.Errorf("journal: acceptance does not match the recorded decision")
			}
			acceptances[a.digest] = a
		}
		if e.Op != nil {
			if e.Op.Provider != p.Identity {
				return fmt.Errorf("journal: decision belongs to a different provider")
			}
			ops[scope(e.Op.Caller, e.Op.Key)] = e.Op
		}
		if e.Nonce != "" {
			nonces[e.Nonce] = e.Until
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	p.quotes, p.acceptances, p.ops, p.nonces = quotes, acceptances, ops, nonces
	return nil
}

// AddQuote keeps a quote that this provider signed until it expires, WIR-029.
func (p *Provider) AddQuote(q *Record) error {
	if err := bind(q, "issuer", p.Identity); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.Journal.Append(journalEntry{Quote: q.Obj}); err != nil {
		return err
	}
	p.quotes[q.digest] = q
	return nil
}

func scope(caller, key string) string { return caller + " " + key }

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// put saves the original signed acceptance with the first decision. Later
// revisions of the operation refer to that same paper by digest.
func (p *Provider) put(op Operation, now time.Time, acceptance *Record) (*Operation, error) {
	op.Revision++
	op.RecordedAt = FormatInstant(now)
	if op.State == "accepted" && op.FirstAccepted == "" {
		op.FirstAccepted = op.RecordedAt
	}
	if op.State == "ready" && op.ReadyAt == "" {
		op.ReadyAt = op.RecordedAt
	}
	if op.NoStore {
		return &op, nil
	}
	entry := journalEntry{Op: &op}
	if acceptance != nil {
		entry.Acceptance = acceptance.Obj
	}
	if err := p.Journal.Append(entry); err != nil {
		return nil, err
	}
	if acceptance != nil {
		p.acceptances[acceptance.digest] = acceptance
	}
	p.ops[scope(op.Caller, op.Key)] = &op
	return &op, nil
}

// signer checks the signatures of a message, WIR-033 step 1. recorded is the
// decision for the same digest: an older key state then applies (WIR-021).
func (p *Provider) signer(r *Record, recorded *Operation, now time.Time) (*Signer, error) {
	if p.Assume != nil {
		if recorded != nil {
			return nil, nil
		}
		return p.Assume(r)
	}
	if p.Store == nil {
		return nil, nil
	}
	if recorded != nil && recorded.State != "refused" {
		at, _ := ParseInstant(recorded.FirstAccepted)
		p.Store.mu.Lock()
		p.Store.Recorded[r.digest] = Seen{at, recorded.Sequence}
		p.Store.mu.Unlock()
	}
	return p.Store.Verify(r, SignerOf(r), now)
}

// recordsLostFor is how long the parties can bring back what an issuer lost, WIR-053.
const recordsLostFor = 90 * 24 * time.Hour

// incomplete says that decisions are missing, so that a question about one that is
// not found has no answer yet (WIR-053).
func (p *Provider) incomplete(now time.Time) bool {
	return !p.Restored.IsZero() && (p.Announced.IsZero() || now.Before(p.Announced.Add(recordsLostFor)))
}

// Rebuild adds decisions that were missing, from the payment records or the lists of
// the record keepers. complete ends the time in which questions get BUSY.
func (p *Provider) Rebuild(complete bool, ops ...*Operation) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, op := range ops {
		if at := scope(op.Caller, op.Key); p.ops[at] == nil {
			p.ops[at] = op
		}
	}
	if complete {
		p.Restored, p.Announced = time.Time{}, time.Time{}
	}
}

// Operations lists the stored decisions.
func (p *Provider) Operations() []*Operation {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Collect(maps.Values(p.ops))
}

// GiveBack takes a lost operation record that this provider signed once, from the
// caller of the operation, whose own lookup shows who sends it (WIR-053). The caller
// of GiveBack has checked both signatures.
func (p *Provider) GiveBack(op, look *Record) (*Operation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.Now()
	if op.Type != "wwap.operation" || look.Type != "wwap.lookup" {
		return nil, fail(BindingMismatch, "not an operation with a lookup")
	}
	if err := bindAll(op, "issuer", p.Identity, "operation_key", look.Str("operation_key"), "acceptance_digest", look.Str("acceptance_digest")); err != nil {
		return nil, err
	}
	if err := bind(look, "audience", p.Identity); err != nil {
		return nil, err
	}
	if look.Str("caller") != op.Str("caller") {
		return nil, fail(Busy, "the caller of the operation has not shown its records")
	}
	if err := p.fresh(look, now); err != nil {
		return nil, err
	}
	if held := p.ops[scope(op.Str("caller"), op.Str("operation_key"))]; held != nil {
		return held, nil
	}
	n := &Operation{Provider: p.Identity, Caller: op.Str("caller"), Key: op.Str("operation_key"), ID: op.Str("operation_id"), AcceptanceDigest: op.Str("acceptance_digest"),
		State: op.Str("state"), Revision: num(op.Str("revision")).Int64(), RecordedAt: op.Str("recorded_at"), FirstAccepted: op.Str("recorded_at"),
		AnswerDigest: op.Str("answer_digest"), ReceiptDigest: op.Str("receipt_digest"), Code: op.Str("code")}
	if err := p.Journal.Append(journalEntry{Op: n}); err != nil {
		return nil, err
	}
	p.ops[scope(n.Caller, n.Key)] = n
	return n, nil
}

// SignAgain gives a quote with a current signature of its issuer, WIR-029. The digest
// stays the same.
func (p *Provider) SignAgain(q *Record) (*Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	held := p.quotes[q.digest]
	if held == nil {
		return nil, fail(BindingMismatch, "the provider does not know this quote")
	}
	if err := checkNow(held, QuoteExpired, p.Now()); err != nil {
		return nil, err
	}
	m := maps.Clone(held.Obj)
	m["signatures"] = []any{}
	if p.Sign != nil {
		if err := p.Sign(m); err != nil {
			return nil, err
		}
	}
	return &Record{Type: held.Type, Version: held.Version, Obj: m, digest: held.digest}, nil
}

func (p *Provider) merge(ev *Evidence, now time.Time) error {
	if p.Store == nil || ev == nil {
		return nil
	}
	return p.Store.Merge(ev, now)
}

func keyConflict(op *Operation) error {
	return &Error{Code: OperationKeyConflict, Msg: "the operation key or the quote belongs to another acceptance", OperationKey: op.Key}
}

// Accept decides an acceptance once, WIR-033. An error records nothing.
func (p *Provider) Accept(a *Record, ev *Evidence) (*Operation, error) {
	now := p.Now()
	if a.Type != "wwap.acceptance" {
		return nil, fail(BindingMismatch, "not an acceptance")
	}
	if err := bind(a, "audience", p.Identity); err != nil {
		return nil, err
	}
	if err := p.merge(ev, now); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	op := p.ops[scope(a.Str("caller"), a.Str("operation_key"))]
	same := op != nil && op.AcceptanceDigest == a.digest
	var recorded *Operation
	if same {
		recorded = op
	}
	sg, err := p.signer(a, recorded, now)
	if err != nil {
		return nil, err
	}
	if same {
		return op, nil
	}
	if op != nil {
		return nil, keyConflict(op)
	}
	q := p.quotes[a.Str("quote_digest")]
	if q == nil {
		return nil, fail(BindingMismatch, "quote_digest names no quote of this provider")
	}
	// A stranger is not told the key of the caller of the quote.
	if err := bind(a, "caller", q.Str("caller")); err != nil {
		return nil, err
	}
	for _, o := range p.ops {
		if o.QuoteDigest == q.digest && o.State != "refused" {
			return nil, keyConflict(o)
		}
	}
	if p.Stopped {
		return nil, fail(NotAvailable, "the clock of the provider is not reliable")
	}
	if !p.Restored.IsZero() && q.Time("issued_at").Before(p.Restored) {
		return nil, fail(QuoteExpired, "the quote was issued before decisions were lost")
	}
	if p.incomplete(now) && q.Str("record_keeper") == p.Identity && num(q.Map("price")["amount"]).Sign() > 0 {
		return nil, fail(Busy, "a record keeper takes no new money while its records are incomplete")
	}
	if err := CheckAcceptance(q, a, now); err != nil {
		return nil, err
	}
	n := Operation{Provider: p.Identity, Caller: a.Str("caller"), Key: a.Str("operation_key"), ID: newID(), AcceptanceDigest: a.digest,
		QuoteDigest: q.digest, State: "accepted", Asset: q.Map("price")["asset_id"].(string), RecordKeeper: q.Str("record_keeper"), Price: q.Map("price")["amount"].(string)}
	if sg != nil {
		n.Sequence = sg.Sequence
	}
	if d, err := p.spend(q, a, sg); err != nil {
		return nil, err
	} else if d != nil {
		n.Delegation, n.SpendKey = d.digest, str(d.Map("key")["key_id"])
	}
	if p.Balances != nil && q.Str("record_keeper") == p.Identity && num(n.Price).Sign() > 0 {
		if !covers(p.free(n.Caller), q.Map("price")) {
			return nil, fail(FundsNotAvailable, "the balance does not cover the price")
		}
	}
	return p.put(n, now, a)
}

// free is what the caller owns here and is not set aside, one entry for each asset.
func (p *Provider) free(caller string) []map[string]any {
	if p.Balances == nil {
		return nil
	}
	used := map[string]*big.Int{}
	for _, o := range p.ops {
		if o.Caller == caller && o.RecordKeeper == p.Identity {
			use(used, o.Asset, o.exposure().total())
		}
	}
	return less(p.Balances(caller), used)
}

// spend applies the limits of WIR-022 and returns the delegation that covers it.
func (p *Provider) spend(q, a *Record, sg *Signer) (*Record, error) {
	if sg == nil || len(sg.Delegations) == 0 {
		return nil, nil
	}
	keeper := q.Str("record_keeper")
	var earlier []Exposure // the total is kept by the record keeper
	if keeper == p.Identity {
		earlier = []Exposure{}
		for _, o := range p.ops {
			if o.SpendKey != "" && o.SpendKey == sg.Delegations[0].Map("key")["key_id"] {
				earlier = append(earlier, o.exposure())
			}
		}
	}
	return CheckLimits(sg.Delegations, a.Map("max_total"), q.Map("price"), keeper, earlier)
}

// Decline is for a quote with subject-to-availability/1 only, WIR-029.
func (p *Provider) Decline(a *Record) (*Operation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := p.quotes[a.Str("quote_digest")]
	if q == nil {
		return nil, fail(BindingMismatch, "quote_digest names no quote of this provider")
	}
	if q.Map("extensions")[ExtAvailability] != true {
		return nil, fail(BindingMismatch, "the provider is bound by this quote")
	}
	if op := p.ops[scope(a.Str("caller"), a.Str("operation_key"))]; op != nil {
		return op, nil
	}
	return p.put(Operation{Provider: p.Identity, Caller: a.Str("caller"), Key: a.Str("operation_key"), ID: newID(), AcceptanceDigest: a.digest,
		QuoteDigest: q.digest, State: "refused", Code: "NO_CAPACITY"}, p.Now(), a)
}

// fresh is the rule of WIR-038 for nonce and issued_at. It is called after the
// signature was verified.
func (p *Provider) fresh(r *Record, now time.Time) error {
	n, until, err := freshNonce(p.nonces, r, now)
	if err != nil {
		return err
	}
	if err := p.Journal.Append(journalEntry{Nonce: n, Until: until}); err != nil {
		return err
	}
	p.nonces[n] = until
	return nil
}

// freshNonce forgets the nonces that are too old to matter and refuses one that this
// caller used before. The caller of it stores the new one.
func freshNonce(nonces map[string]time.Time, r *Record, now time.Time) (string, time.Time, error) {
	if d := now.Sub(r.Time("issued_at")); d > Skew || d < -Skew {
		return "", time.Time{}, &Error{Code: NotCurrent, Msg: "issued_at is more than 300 seconds from the clock of the receiver", ProviderTime: now}
	}
	maps.DeleteFunc(nonces, func(_ string, until time.Time) bool { return now.After(until) })
	n := scope(r.Str("caller"), r.Str("nonce"))
	if _, seen := nonces[n]; seen {
		return "", time.Time{}, &Error{Code: NotCurrent, Msg: "nonce was already used", ProviderTime: now}
	}
	return n, r.Time("issued_at").Add(Skew), nil
}

// Reply is what a lookup or close returns, before it is signed.
type Reply struct {
	Op      *Operation
	Answer  map[string]any
	Content []byte
	Receipt map[string]any
	Papers  []*Record // the quote and the acceptance, as far as they are here
}

// Lookup is WIR-038.
func (p *Provider) Lookup(l *Record, ev *Evidence) (*Reply, error) {
	now := p.Now()
	if l.Type != "wwap.lookup" {
		return nil, fail(BindingMismatch, "not a lookup")
	}
	if err := bind(l, "audience", p.Identity); err != nil {
		return nil, err
	}
	if err := p.merge(ev, now); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.signer(l, nil, now); err != nil {
		return nil, err
	}
	if err := p.fresh(l, now); err != nil {
		return nil, err
	}
	op := p.ops[scope(l.Str("caller"), l.Str("operation_key"))]
	if op == nil {
		if p.incomplete(now) {
			return nil, fail(Busy, "decisions are being rebuilt")
		}
		return nil, fail(OperationNotFound, "no record of this operation")
	}
	if op.AcceptanceDigest != l.Str("acceptance_digest") {
		return nil, keyConflict(op)
	}
	op, err := p.overdue(op, now)
	if err != nil {
		return nil, err
	}
	r := &Reply{Op: op, Answer: op.Answer, Content: op.Content, Receipt: op.Receipt}
	if q := p.quotes[op.QuoteDigest]; q != nil {
		r.Papers = append(r.Papers, q) // WIR-038: the papers of the operation
	}
	if a := p.acceptances[op.AcceptanceDigest]; a != nil {
		r.Papers = append(r.Papers, a)
	}
	if !p.retained(op, now) {
		r.Content = nil
	}
	return r, nil
}

// retained says whether the content of an answer can still be fetched, WIR-035.
func (p *Provider) retained(op *Operation, now time.Time) bool {
	q := p.quotes[op.QuoteDigest]
	if q == nil || op.ReadyAt == "" {
		return op.State == "ready" && len(op.Content) > 0
	}
	t, _ := ParseInstant(op.ReadyAt)
	return now.Before(t.Add(time.Duration(q.Map("terms")["retain_seconds"].(int64)) * time.Second))
}

// overdue records failed for an operation whose delivery time has passed, or
// unknown while an amount is still open, WIR-034.
func (p *Provider) overdue(op *Operation, now time.Time) (*Operation, error) {
	q := p.quotes[op.QuoteDigest]
	if q == nil || op.State != "accepted" {
		return op, nil
	}
	t, _ := ParseInstant(op.FirstAccepted)
	if now.Before(DeliveryEnd(q, t)) {
		return op, nil
	}
	n := *op
	n.Code = "NOT_DELIVERED_IN_TIME"
	n.State = "failed"
	if num(op.Price).Sign() > 0 && op.receipt() == nil && q.Str("record_keeper") == p.Identity && p.Release != nil {
		rc, err := p.Release(op, q, now) // no charge is open here, so WIR-034 asks for failed
		if err != nil {
			return nil, err
		}
		a := &Record{Obj: map[string]any{"operation_key": op.Key, "caller": op.Caller, "expires_at": FormatInstant(now)}, digest: op.AcceptanceDigest}
		if err := CheckReceipt(q, a, rc, nil); err != nil {
			return nil, err
		}
		n.Receipt, n.ReceiptDigest = rc.Obj, rc.digest
	} else if num(op.Price).Sign() > 0 && (op.receipt() == nil || op.stillChargeable().Sign() != 0) {
		n.State = "unknown" // until the receipt with still_chargeable zero exists
	}
	return p.put(n, now, nil)
}

// CloseOperation is WIR-040. A close of any age is acted on.
func (p *Provider) CloseOperation(c *Record, ev *Evidence) (*Reply, error) {
	now := p.Now()
	if c.Type != "wwap.close" {
		return nil, fail(BindingMismatch, "not a close")
	}
	if err := bind(c, "audience", p.Identity); err != nil {
		return nil, err
	}
	if err := CheckNow(c, now); err != nil {
		return nil, err // from the future, WIR-009. Any age in the past is good
	}
	if err := p.merge(ev, now); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.signer(c, nil, now); err != nil {
		return nil, err
	}
	if op := p.ops[scope(c.Str("caller"), c.Str("operation_key"))]; op != nil {
		if op.AcceptanceDigest != c.Str("acceptance_digest") {
			return nil, keyConflict(op)
		}
		op, err := p.overdue(op, now)
		if err != nil {
			return nil, err
		}
		return &Reply{Op: op, Receipt: op.Receipt}, nil
	}
	if p.incomplete(now) {
		return nil, fail(Busy, "decisions are being rebuilt")
	}
	// Two clocks within WIR-009 can disagree by 2*Skew. Until more
	// than that has elapsed, another copy may still honor a late acceptance.
	keep := false
	for _, q := range p.quotes {
		if q.Str("caller") == c.Str("caller") && !now.After(q.Time("expires_at").Add(2*Skew)) {
			keep = true
			break
		}
	}
	op, err := p.put(Operation{Provider: p.Identity, Caller: c.Str("caller"), Key: c.Str("operation_key"), ID: newID(),
		AcceptanceDigest: c.Str("acceptance_digest"), State: "refused", Code: "CLOSED_BY_CALLER", NoStore: !keep}, now, nil)
	if err != nil {
		return nil, err
	}
	return &Reply{Op: op}, nil
}

// OpenOperations is WIR-055. limit is the number of entries that fit.
func (p *Provider) OpenOperations(o *Record, ev *Evidence, limit int) (map[string]any, error) {
	now := p.Now()
	if o.Type != "wwap.open-operations" {
		return nil, fail(BindingMismatch, "not a question for open operations")
	}
	if err := bind(o, "audience", p.Identity); err != nil {
		return nil, err
	}
	if err := p.merge(ev, now); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.signer(o, nil, now); err != nil {
		return nil, err
	}
	if err := p.fresh(o, now); err != nil {
		return nil, err
	}
	if p.incomplete(now) {
		return nil, fail(Busy, "decisions are being rebuilt")
	}
	caller := o.Str("caller")
	var rows, other []map[string]any
	for _, op := range p.ops {
		if op.Caller == caller && p.listed(op, o, now) {
			rows = append(rows, p.row(op))
		}
	}
	if p.Other != nil {
		other = p.Other(caller)
	}
	ops, rest, more := cutLists(rows, other, o.Str("after"), limit)
	seq, revs := "0", []any{}
	if p.Store != nil {
		if c := p.Store.Current(caller); c != nil {
			seq = c.Str("sequence")
		}
		revs = p.Store.RevocationsOf(caller)
	}
	r := map[string]any{"type": "wwap.open-operations-list", "version": int64(1), "issuer": p.Identity, "caller": caller, "nonce": o.Str("nonce"),
		"identity_sequence": seq, "revocations": revs, "operations": ops, "other": rest, "balances": balanceRows(p.free(caller)), "more": more, "recorded_at": FormatInstant(now)}
	if p.Sign == nil {
		return r, nil
	}
	return r, p.Sign(r)
}

// listed says whether an operation stands in the list of WIR-055.
func (p *Provider) listed(op *Operation, question *Record, now time.Time) bool {
	switch {
	case op.State == "refused":
		return false
	case op.State == "accepted", op.State == "unknown", op.stillChargeable().Sign() != 0:
		return true
	case op.State == "ready" && p.retained(op, now):
		return true
	}
	at, err := ParseInstant(op.RecordedAt)
	return err == nil && recentSince(question, at)
}

func (p *Provider) row(op *Operation) map[string]any {
	exponent := any(int64(0))
	if q := p.quotes[op.QuoteDigest]; q != nil {
		exponent = q.Map("price")["exponent"]
	}
	return map[string]any{"acceptance_digest": op.AcceptanceDigest, "operation_key": op.Key, "caller": op.Caller, "provider": op.Provider,
		"record_keeper": op.RecordKeeper, "order_digest": nil, "state": op.State, "delegation": orNull(op.Delegation),
		"still_chargeable": map[string]any{"asset_id": op.Asset, "exponent": exponent, "amount": op.stillChargeable().String()}}
}

// Result is what a provider stores when the state of an operation changes.
type Result struct {
	State           string
	Answer, Receipt *Record
	Content         []byte
	Code            string
}

// CheckTransition is the table of WIR-034.
func CheckTransition(from, to string) error {
	if from == to || !has(reach[from], to) || to == "accepted" {
		return fail(BindingMismatch, "%s cannot change to %s", from, to)
	}
	return nil
}

// Finish moves an operation along the table of WIR-034. The answer and the
// receipt become durable in the same step as the state.
func (p *Provider) Finish(caller, key string, res Result) (*Operation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	op := p.ops[scope(caller, key)]
	if op == nil {
		return nil, fail(OperationNotFound, "no record of this operation")
	}
	if err := CheckTransition(op.State, res.State); err != nil {
		return nil, err
	}
	now := p.Now()
	q := p.quotes[op.QuoteDigest]
	if q == nil {
		return nil, fail(BindingMismatch, "the quote is not kept")
	}
	n := *op
	n.State, n.Code = res.State, res.Code
	if (res.State == "ready") != (res.Answer != nil) || res.State == "ready" && res.Code != "" {
		return nil, ErrTransition
	}
	first, _ := ParseInstant(op.FirstAccepted)
	if res.State == "ready" && (op.State == "accepted" || op.Code == "NOT_DELIVERED_IN_TIME") && !now.Before(DeliveryEnd(q, first)) {
		return nil, fail(BindingMismatch, "the delivery time has passed")
	}
	a := &Record{Obj: map[string]any{"operation_key": key, "caller": caller, "expires_at": FormatInstant(now)}, digest: op.AcceptanceDigest}
	if res.Receipt != nil {
		if err := CheckReceipt(q, a, res.Receipt, op.receipt()); err != nil {
			return nil, err
		}
		n.Receipt, n.ReceiptDigest = res.Receipt.Obj, res.Receipt.digest
	}
	if res.State != "unknown" && num(op.Price).Sign() > 0 {
		r := n.receipt()
		if r == nil || num(r.Map("still_chargeable")["amount"]).Sign() != 0 {
			return nil, fail(BindingMismatch, "%s needs a receipt with still_chargeable zero", res.State)
		}
	}
	if res.Answer != nil {
		if res.Content == nil {
			res.Content = []byte{}
		}
		if err := CheckAnswer(q, a, res.Answer, res.Content); err != nil {
			return nil, err
		}
		n.Answer, n.AnswerDigest, n.Content = res.Answer.Obj, res.Answer.digest, res.Content
		// charge/1 applies in the same way when the provider keeps the record, WIR-041.
		_, asked, _ := ChargeOf(q, res.Answer)
		if r := n.receipt(); r != nil && num(r.Map("charged")["amount"]).Cmp(asked) > 0 {
			return nil, fail(BindingMismatch, "the receipt charges more than the answer asks for")
		}
	}
	return p.put(n, now, nil)
}

func orNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Record builds the wwap.operation record of a stored operation and signs it.
func (p *Provider) Record(op *Operation) (map[string]any, error) {
	r := map[string]any{"type": "wwap.operation", "version": int64(1), "operation_id": op.ID, "operation_key": op.Key, "issuer": op.Provider,
		"caller": op.Caller, "acceptance_digest": op.AcceptanceDigest, "state": op.State, "revision": fmt.Sprint(op.Revision),
		"recorded_at": op.RecordedAt, "answer_digest": orNull(op.AnswerDigest), "receipt_digest": orNull(op.ReceiptDigest), "code": orNull(op.Code)}
	if p.Sign == nil {
		return r, nil
	}
	return r, p.Sign(r)
}

// SignWith returns a SignFunc for one SLH-DSA key.
func SignWith(k *SlhKey) SignFunc {
	id := KeyID(k.Suite, k.Public())
	return func(rec map[string]any) error {
		p, err := SignedBytes(fmt.Sprintf("%s/%d", rec["type"], rec["version"]), rec)
		if err != nil {
			return err
		}
		sigs, _ := rec["signatures"].([]any)
		rec["signatures"] = append(sigs, map[string]any{"suite": k.Suite, "key_id": id, "value": base64.RawURLEncoding.EncodeToString(k.Sign(p))})
		return nil
	}
}

// KeyObject is the public form of a key for identity records and delegations.
func (k *SlhKey) KeyObject() map[string]any {
	return map[string]any{"key_id": KeyID(k.Suite, k.Public()), "suite": k.Suite, "public_key": base64.RawURLEncoding.EncodeToString(k.Public())}
}
