package wwap

import (
	"crypto/mldsa"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Policy is what the relying party decides, WIR-016 and WIR-051.
type Policy struct {
	Accept  []string             // suites that count. nil means every implemented suite
	Without []string             // suites to treat as not implemented
	Retired map[string]time.Time // instant from which a suite is no longer accepted
	Other   map[string]CheckFunc // suites that this package does not have itself
}

// CheckFunc checks one signature over the bytes p.
type CheckFunc func(publicKey, p, sig []byte) bool

func (p Policy) implements(s string) bool {
	_, ok := slhSuites[s]
	return (ok || s == "ml-dsa-65" || p.Other[s] != nil) && !slices.Contains(p.Without, s)
}

func (p Policy) verify(suite string, publicKey, b, sig []byte) bool {
	if f := p.Other[suite]; f != nil {
		return f(publicKey, b, sig)
	}
	return VerifyRaw(suite, publicKey, b, sig)
}

func (p Policy) accepts(s string, now time.Time) bool {
	if t, ok := p.Retired[s]; ok && !now.Before(t) {
		return false
	}
	return p.implements(s) && (p.Accept == nil || slices.Contains(p.Accept, s))
}

// VerifyRaw checks one signature over P.
func VerifyRaw(suite string, publicKey, p, sig []byte) bool {
	if sp, ok := slhSuites[suite]; ok {
		return slhVerify(sp, publicKey, p, sig)
	}
	if suite == "ml-dsa-65" {
		k, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey)
		return err == nil && mldsa.Verify(k, p, sig, nil) == nil
	}
	return false
}

type pubKey struct {
	suite string
	pk    []byte
}

type keySet map[string]pubKey

func keysOf(lists ...[]any) keySet {
	m := keySet{}
	for _, l := range lists {
		for _, k := range l {
			o := k.(map[string]any)
			b, _ := B64Decode(o["public_key"].(string))
			m[o["key_id"].(string)] = pubKey{o["suite"].(string), b}
		}
	}
	return m
}

type sigResult struct {
	good, skipped map[string]bool
	reported      []string // suites that did not count, for the policy
}

// goodKeys are the keys whose signatures were checked and count.
func (s *sigResult) goodKeys() []string { return sortedKeys(s.good) }

// checkSignatures verifies every signature of a record against the keys of the
// signer (WIR-016). One in a suite that is not implemented is skipped first. Of
// the others, one that fails makes the record invalid.
func (s *Store) checkSignatures(r *Record, keys keySet, pol Policy, now time.Time) (*sigResult, error) {
	p, err := SignedBytes(r.label(), r.Obj)
	if err != nil {
		return nil, err
	}
	res := &sigResult{good: map[string]bool{}, skipped: map[string]bool{}}
	if len(r.Arr("signatures")) == 0 {
		return nil, fail(SignatureInvalid, "no signature")
	}
	for _, x := range r.Arr("signatures") {
		m := x.(map[string]any)
		id, suite := m["key_id"].(string), m["suite"].(string)
		if !pol.implements(suite) {
			res.skipped[id] = true
			res.reported = append(res.reported, suite)
			continue
		}
		if err := s.checkOne(r, m, keys, p); err != nil {
			return nil, err
		}
		if pol.accepts(suite, now) {
			res.good[id] = true
		} else {
			res.skipped[id] = true
			res.reported = append(res.reported, suite)
		}
	}
	return res, nil
}

// checkOne checks one signature object over the bytes p of a record.
func (s *Store) checkOne(r *Record, sig map[string]any, keys keySet, p []byte) error {
	id, suite := sig["key_id"].(string), sig["suite"].(string)
	k, ok := keys[id]
	if !ok {
		return fail(SignatureInvalid, "key %s is not a key of the signer", id)
	}
	if k.suite != suite {
		return fail(SignatureInvalid, "key %s belongs to suite %s", id, k.suite)
	}
	text := sig["value"].(string)
	memo := r.digest + id + text
	good, known := s.memo[memo]
	if !known {
		v, err := B64Decode(text)
		if err != nil {
			return err
		}
		good = s.Policy.verify(suite, k.pk, p, v)
		s.Verified++
		s.Cost += costOf(suite, len(v))
		if s.memo != nil {
			s.memo[memo] = good
		}
	}
	if !good {
		return fail(SignatureInvalid, "signature by %s does not verify", id)
	}
	return nil
}

// costOf is the time of one check, measured in checks of ML-DSA-65. A check of
// SLH-DSA takes 6 to 28 times as long, about in proportion to its signature.
func costOf(suite string, signature int) int {
	if strings.HasPrefix(suite, "slh-dsa") {
		return 1 + signature/1800
	}
	return 1
}

// need: at least threshold distinct keys of one set. A skipped signature could
// belong to any key, also to one that is not known here.
func (s *sigResult) need(set keySet, threshold int64) error {
	good := int64(0)
	for id := range set {
		if s.good[id] {
			good++
		}
	}
	if good >= threshold {
		return nil
	}
	if good+int64(len(s.skipped)) >= threshold {
		return fail(UnsupportedSuite, "%d of %d signatures in an accepted suite", good, threshold)
	}
	return fail(SignatureInvalid, "%d of %d signatures", good, threshold)
}

type heldRevocation struct {
	rec  *Record
	held time.Time
}

type identity struct {
	name        string
	chain       []*Record
	held        []time.Time
	fork        *Fork
	ended       bool // a later record in an unknown suite ended the last key state (WIR-019)
	delegations []*Record
	revocations []heldRevocation
	revoked     map[string][]heldRevocation // by delegation_id
}

func (id *identity) revoke(rv heldRevocation) {
	id.revocations = append(id.revocations, rv)
	if id.revoked == nil {
		id.revoked = map[string][]heldRevocation{}
	}
	for _, x := range rv.rec.Arr("delegation_ids") {
		name := x.(string)
		id.revoked[name] = append(id.revoked[name], rv)
	}
}

// Fork is the evidence of WIR-020.
type Fork struct {
	Identity string
	Sequence int
	A, B     *Record
}

// Seen is the entry that a verifier or an accepted source made for a digest.
type Seen struct {
	At       time.Time
	Sequence int // key state that was current then, -1 when not known
}

// Store holds the verified evidence of a receiver. It never goes back to a lower
// sequence.
type Store struct {
	mu       sync.Mutex
	Policy   Policy
	ids      map[string]*identity
	Recorded map[string]Seen      // digest of a statement or identity record -> when it was recorded
	Checked  map[string]time.Time // identity -> instant of the last evidence
	Verified int                  // signatures checked so far
	Cost     int                  // the time of these checks, see costOf
	copies   bool                 // keep copies as MSH-001 asks, see NewCopies
	memo     map[string]bool      // results of signature checks, in a store for one message
}

func NewStore(p Policy) *Store {
	return &Store{Policy: p, ids: map[string]*identity{}, Recorded: map[string]Seen{}, Checked: map[string]time.Time{}}
}

// Evidence is the object of WIR-024 with records whose form has been checked.
type Evidence struct {
	IdentityRecords, Delegations, Revocations []*Record
}

var evidenceTypes = map[string]string{"identity_records": "wwap.identity", "delegations": "wwap.delegation", "revocations": "wwap.revocation"}

func (e *Evidence) list(name string) *[]*Record {
	return map[string]*[]*Record{"identity_records": &e.IdentityRecords, "delegations": &e.Delegations, "revocations": &e.Revocations}[name]
}

// ParseEvidence checks the form of the evidence object and of its records.
func ParseEvidence(v any) (*Evidence, error) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 3 {
		return nil, fail(Malformed, "evidence is an object with three members")
	}
	e := &Evidence{}
	for _, name := range []string{"identity_records", "delegations", "revocations"} {
		a, ok := m[name].([]any)
		if !ok {
			return nil, fail(Malformed, "evidence.%s is missing or not an array", name)
		}
		if len(a) > 1024 {
			return nil, fail(TooLarge, "evidence.%s has %d records", name, len(a))
		}
		for _, x := range a {
			r, err := CheckRecord(x, evidenceTypes[name])
			if err != nil {
				return nil, err
			}
			*e.list(name) = append(*e.list(name), r)
		}
	}
	return e, nil
}

// Merge verifies evidence and adds it to what the store holds. A fork is kept as
// evidence. It is reported when a statement of that identity is checked.
func (s *Store) Merge(e *Evidence, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range e.IdentityRecords {
		if err := s.addIdentity(r, e.IdentityRecords[i+1:], now); err != nil {
			return err
		}
		if i > 0 {
			p := e.IdentityRecords[i-1]
			if nameOf(p) != nameOf(r) {
				for _, q := range e.IdentityRecords[:i-1] {
					if nameOf(q) == nameOf(r) {
						return fail(BindingMismatch, "the identity records of one identity do not stand together")
					}
				}
			}
		}
		s.Checked[nameOf(r)] = now
	}
	for _, r := range e.Delegations {
		if id := s.ids[r.Str("identity")]; id != nil && id.hasDelegation(r.digest) {
			continue
		}
		id, r, err := s.checkIdentitySigned(r, now)
		if err != nil {
			return err
		}
		id.delegations = append(id.delegations, r)
	}
	for _, r := range e.Revocations {
		if id := s.ids[r.Str("identity")]; id != nil && id.hasRevocation(r.digest) {
			continue
		}
		id, r, err := s.checkIdentitySigned(r, now)
		if err != nil {
			return err
		}
		id.revoke(heldRevocation{r, now})
	}
	return nil
}

func (id *identity) hasDelegation(digest string) bool {
	return slices.ContainsFunc(id.delegations, func(x *Record) bool { return x.digest == digest })
}

func (id *identity) hasRevocation(digest string) bool {
	return slices.ContainsFunc(id.revocations, func(x heldRevocation) bool { return x.rec.digest == digest })
}

func nameOf(r *Record) string {
	if r.Str("sequence") == "0" {
		return r.digest
	}
	return r.Str("identity")
}

func (s *Store) addIdentity(r *Record, later []*Record, now time.Time) error {
	name := nameOf(r)
	id := s.ids[name]
	seqText := r.Str("sequence")
	if r.Time("issued_at").After(now.Add(Skew)) {
		return fail(NotCurrent, "issued_at of an identity record is in the future")
	}
	if id == nil || len(id.chain) == 0 {
		if seqText != "0" {
			return fail(BindingMismatch, "identity records do not start with the first record")
		}
		r, err := s.identitySignatures(r, nil, later, now)
		if err != nil {
			return err
		}
		if id == nil {
			id = &identity{name: name}
			s.ids[name] = id
		}
		id.chain, id.held = []*Record{r}, []time.Time{now}
		return nil
	}
	n := num(seqText)
	if n.Cmp(big.NewInt(int64(len(id.chain)))) > 0 {
		return fail(BindingMismatch, "identity records leave out a sequence before %s", seqText)
	}
	seq := int(n.Int64())
	if seq < len(id.chain) && id.chain[seq].digest == r.digest || id.fork != nil && id.fork.B.digest == r.digest {
		return nil
	}
	if id.fork != nil && seq > id.fork.Sequence {
		return nil // depends on the forked sequence: not accepted, and not an error of the other identities
	}
	r, err := s.checkSuccessor(id, id.chain[seq-1], r, later, now)
	if err != nil {
		return err
	}
	if err := CheckRehash(r, id.chain[:seq]); err != nil {
		return err
	}
	if seq < len(id.chain) {
		if id.fork == nil || seq < id.fork.Sequence {
			id.fork = &Fork{name, seq, id.chain[seq], r}
		}
		return nil
	}
	id.chain = append(id.chain, r)
	id.held = append(id.held, now)
	return nil
}

// identitySignatures: threshold of the shown keys and, for a later record, the
// threshold of the keys of the record before it. A key in both sets counts in each.
// It returns the record as it is kept.
func (s *Store) identitySignatures(r, prev *Record, later []*Record, now time.Time) (*Record, error) {
	own, all, old := keysOf(r.Arr("keys")), keysOf(r.Arr("keys")), keySet(nil)
	if prev != nil {
		old = keysOf(prev.Arr("keys"))
		all = keysOf(prev.Arr("keys"), r.Arr("keys"))
	}
	r, err := s.keep(r, all)
	if err != nil {
		return nil, err
	}
	return r, s.identityThresholds(r, prev, own, old, all, later, now)
}

// errEnded: the earlier keys agreed, and the new ones cannot be counted.
var errEnded = fail(UnsupportedSuite, "the new keys of the identity are in a suite that is not implemented")

func (s *Store) identityThresholds(r, prev *Record, own, old, all keySet, later []*Record, now time.Time) error {
	check := func(p Policy) error {
		res, err := s.checkSignatures(r, all, p, now)
		if err != nil {
			return err
		}
		if prev != nil {
			if err := res.need(old, prev.Int("threshold")); err != nil {
				return err
			}
		}
		err = res.need(own, r.Int("threshold"))
		if prev != nil && CodeOf(err) == UnsupportedSuite {
			return errEnded
		}
		return err
	}
	err := check(s.Policy)
	if CodeOf(err) != UnsupportedSuite || len(s.Policy.Retired) == 0 {
		return err
	}
	// WIR-051: a record in a retired suite stays valid when it, or a later record
	// of the same identity, was recorded before the retirement.
	open := s.Policy
	open.Retired = nil
	if e := check(open); e != nil {
		return err
	}
	first := time.Time{}
	for _, x := range r.Arr("signatures") {
		if t, ok := s.Policy.Retired[x.(map[string]any)["suite"].(string)]; ok && !now.Before(t) && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	cur := r
	if x, ok := s.Recorded[r.digest]; ok && x.At.Before(first) {
		return nil
	}
	for _, l := range later {
		if l.Str("previous") != cur.digest {
			break
		}
		if x, ok := s.Recorded[l.digest]; ok && x.At.Before(first) {
			return nil
		}
		cur = l
	}
	return err
}

func (s *Store) checkSuccessor(id *identity, prev, r *Record, later []*Record, now time.Time) (*Record, error) {
	if num(r.Str("sequence")).Cmp(new(big.Int).Add(num(prev.Str("sequence")), big.NewInt(1))) != 0 || r.Str("identity") != nameOf(prev) || r.Str("previous") != prev.digest {
		return nil, fail(BindingMismatch, "sequence, identity or previous does not follow the record before it")
	}
	next := prev.Map("next")
	if next == nil {
		return nil, fail(NotAuthorized, "the record before it ended key changes")
	}
	d, err := KeySetDigest(r.Arr("keys"), r.Int("threshold"))
	if err != nil {
		return nil, err
	}
	if next["keys_digest"] != d || next["threshold"] != r.Obj["threshold"] {
		return nil, fail(NotAuthorized, "keys and threshold do not match the commitment")
	}
	if r.Time("issued_at").Before(prev.Time("issued_at")) {
		return nil, fail(BindingMismatch, "issued_at is earlier than in the record before it")
	}
	kept, err := s.identitySignatures(r, prev, later, now)
	if err == error(errEnded) && prev == id.chain[len(id.chain)-1] {
		id.ended = true // WIR-019: otherwise the replaced keys would stay in force here
	}
	return kept, err
}

// VerifyChain checks identity records alone, from the first one. It reports a fork.
func VerifyChain(recs []*Record, pol Policy, now time.Time) (*Store, error) {
	s := NewStore(pol)
	if err := s.Merge(&Evidence{IdentityRecords: recs}, now); err != nil {
		return s, err
	}
	for _, id := range s.ids {
		if id.fork != nil {
			return s, fail(IdentityForked, "two valid records with sequence %d", id.fork.Sequence)
		}
	}
	return s, nil
}

// checkIdentitySigned verifies a delegation or a revocation with the keys of the
// identity record that its identity_sequence names.
func (s *Store) checkIdentitySigned(r *Record, now time.Time) (*identity, *Record, error) {
	id := s.ids[r.Str("identity")]
	if id == nil {
		return nil, nil, fail(BindingMismatch, "no identity records for %.24s", r.Str("identity"))
	}
	n := num(r.Str("identity_sequence"))
	if n.Cmp(big.NewInt(int64(len(id.chain)))) >= 0 {
		return nil, nil, fail(BindingMismatch, "no identity record with sequence %s", n)
	}
	state := id.chain[n.Int64()]
	keys := keysOf(state.Arr("keys")) // a working key is no key of the signer here (WIR-022)
	r, err := s.keep(r, keys)
	if err != nil {
		return nil, nil, err
	}
	res, err := s.checkSignatures(r, keys, s.Policy, now)
	if err != nil {
		return nil, nil, err
	}
	return id, r, res.need(keys, state.Int("threshold"))
}

// Signer says who signed a record.
type Signer struct {
	Identity    string
	Sequence    int
	Delegations []*Record // in force for the purpose, empty when the identity keys signed
	Unsupported []string  // suites that did not count, WIR-016
	Recorded    bool      // checked against the state at the time of an earlier entry
}

// Delegation is the working key's delegation, or nil.
func (s *Signer) Delegation() *Record {
	if s == nil || len(s.Delegations) == 0 {
		return nil
	}
	return s.Delegations[0]
}

// Current returns the newest verified identity record of an identity.
func (s *Store) Current(name string) *Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id := s.ids[name]; id != nil && len(id.chain) > 0 {
		return id.chain[len(id.chain)-1]
	}
	return nil
}

// ForkOf returns the stored fork of an identity, if there is one.
func (s *Store) ForkOf(name string) *Fork {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id := s.ids[name]; id != nil {
		return id.fork
	}
	return nil
}

// RevocationsOf lists the digests of the revocations that are held for an identity,
// also of those whose effective_at is still to come (WIR-055).
func (s *Store) RevocationsOf(name string) []any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []any{}
	if id := s.ids[name]; id != nil {
		for _, r := range id.revocations {
			out = append(out, r.rec.digest)
		}
	}
	slices.SortFunc(out, func(a, b any) int { return cmpString(a.(string), b.(string)) })
	return out
}

func cmpString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Verify checks a statement under WIR-016 and WIR-021: against the newest key
// state, or against the state at the time when this verifier recorded its digest.
func (s *Store) Verify(r *Record, signer string, now time.Time) (*Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.ids[signer]
	if id == nil || len(id.chain) == 0 {
		if id != nil && id.ended {
			return nil, errEnded
		}
		return nil, fail(BindingMismatch, "no identity records for the signer")
	}
	seq, at, old := len(id.chain)-1, now, false
	if x, ok := s.Recorded[r.digest]; ok {
		old, at = true, x.At
		if x.Sequence >= 0 && x.Sequence < len(id.chain) {
			seq = x.Sequence
		} else {
			for seq > 0 && id.held[seq].After(at) {
				seq--
			}
		}
	}
	if !old && id.ended {
		return nil, errEnded
	}
	if !old && id.fork != nil && seq >= id.fork.Sequence {
		return nil, fail(IdentityForked, "identity is forked at sequence %d", id.fork.Sequence)
	}
	state := id.chain[seq]
	idKeys, working, all := id.keysAt(seq)
	res, err := s.checkSignatures(r, all, s.Policy, at)
	if err != nil {
		return nil, err
	}
	out := &Signer{Identity: signer, Sequence: seq, Unsupported: res.reported, Recorded: old}
	purpose := reg().records[r.Type].purpose
	var workErr error
	for _, k := range sortedKeys(res.good) {
		if _, ok := idKeys[k]; ok {
			continue
		}
		if purpose == "" {
			return nil, fail(SignatureInvalid, "a working key may not sign %s", r.Type)
		}
		for _, d := range working[k] {
			if err := id.inForce(d, seq, at, purpose); err != nil {
				workErr = err
			} else {
				out.Delegations = append(out.Delegations, d)
			}
		}
	}
	idErr := res.need(idKeys, state.Int("threshold"))
	switch {
	case idErr == nil:
		out.Delegations = nil
		return out, nil
	case len(out.Delegations) > 0:
		return out, nil
	case workErr != nil:
		return nil, workErr
	}
	return nil, idErr
}

// VerifyRaw checks one signature over p under the newest key state: by an identity key, when one signature is enough for the
// identity, or by a working key with a delegation for purpose.
func (s *Store) VerifyRaw(signer, purpose string, p, sig []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.ids[signer]
	switch {
	case id != nil && id.ended:
		return errEnded
	case id == nil || len(id.chain) == 0:
		return fail(BindingMismatch, "no identity records for the signer")
	}
	seq := len(id.chain) - 1
	if id.fork != nil && seq >= id.fork.Sequence {
		return fail(IdentityForked, "identity is forked at sequence %d", id.fork.Sequence)
	}
	var err error = fail(SignatureInvalid, "the signature is not enough for this identity")
	idKeys, working, all := id.keysAt(seq)
	for kid, k := range all {
		if !s.Policy.accepts(k.suite, now) || !s.Policy.verify(k.suite, k.pk, p, sig) {
			continue
		}
		if _, ok := idKeys[kid]; ok && id.chain[seq].Int("threshold") <= 1 {
			return nil
		}
		for _, d := range working[kid] {
			if err = id.inForce(d, seq, now, purpose); err == nil {
				return nil
			}
		}
	}
	return err
}

// keysAt gives the identity keys at a sequence, the working keys with their
// delegations, and both together.
func (id *identity) keysAt(seq int) (idKeys keySet, working map[string][]*Record, all keySet) {
	list := id.chain[seq].Arr("keys")
	idKeys, working, all = keysOf(list), map[string][]*Record{}, keysOf(list)
	for _, d := range id.delegations {
		for k, v := range keysOf([]any{d.Map("key")}) {
			if _, isID := idKeys[k]; !isID {
				working[k] = append(working[k], d)
				all[k] = v
			}
		}
	}
	return idKeys, working, all
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func containsStr(a []any, s string) bool { return slices.Contains(a, any(s)) }

// against lists the revocations that apply to a delegation. A revocation reaches
// only delegations whose identity_sequence is not higher than its own (WIR-023).
func (id *identity) against(d *Record) []heldRevocation {
	var out []heldRevocation
	seq := num(d.Str("identity_sequence"))
	for _, rv := range id.revoked[d.Str("delegation_id")] {
		if seq.Cmp(num(rv.rec.Str("identity_sequence"))) <= 0 {
			out = append(out, rv)
		}
	}
	return out
}

// inForce decides whether a verified delegation allows a purpose at an instant
// while the identity is at sequence seq.
func (id *identity) inForce(d *Record, seq int, at time.Time, purpose string) error {
	if err := id.taken(d, seq, at); err != nil {
		return err
	}
	if err := checkNow(d, NotCurrent, at); err != nil {
		return err
	}
	return allows(d, purpose)
}

func allows(d *Record, purpose string) error {
	if !containsStr(d.Arr("purposes"), purpose) {
		return fail(NotAuthorized, "delegation does not list purpose %s", purpose)
	}
	return nil
}

// taken tells whether a newer identity record or a revocation has ended a delegation, whatever its period.
func (id *identity) taken(d *Record, seq int, at time.Time) error {
	ds, _ := strconv.Atoi(d.Str("identity_sequence"))
	if ds > seq {
		return fail(NotAuthorized, "delegation belongs to a later sequence")
	}
	for i := ds + 1; i <= seq; i++ {
		kept, _ := id.chain[i].Map("extensions")[ExtKeepDelegations].([]any)
		if !containsStr(kept, d.digest) {
			return fail(NotAuthorized, "identity record %d ended the delegation", i)
		}
	}
	for _, rv := range id.against(d) {
		if !at.Before(rv.rec.Time("effective_at")) && !at.Before(rv.held) {
			return fail(NotAuthorized, "delegation was revoked at %s", rv.rec.Str("effective_at"))
		}
	}
	return nil
}

// Report is the result of WIR-023 for a stored record.
type Report struct {
	Result string // current, as-of or refused
	AsOf   time.Time
	Code   string
}

// CheckStored reports on a stored record. maxAge is what the policy asks for.
func (s *Store) CheckStored(r *Record, signer string, now time.Time, maxAge time.Duration) Report {
	sg, err := s.Verify(r, signer, now)
	if err == nil {
		at := now
		if x, ok := s.Recorded[r.digest]; ok {
			at = x.At
		}
		err = CheckNow(r, at)
	}
	if err != nil {
		return Report{Result: "refused", Code: CodeOf(err)}
	}
	t := s.Checked[signer]
	if !sg.Recorded && now.Sub(t) <= maxAge {
		return Report{Result: "current"}
	}
	if x, ok := s.Recorded[r.digest]; ok && sg.Recorded {
		t = x.At
	}
	return Report{Result: "as-of", AsOf: t}
}

// signersOf gives the identities that have to sign a record.
func signersOf(r *Record) []string {
	switch r.Type {
	case "wwap.identity":
		return []string{nameOf(r)}
	case "wwap.delegation", "wwap.revocation":
		return []string{r.Str("identity")}
	case "wwap.request", "wwap.acceptance", "wwap.lookup", "wwap.close", "wwap.open-operations":
		return []string{r.Str("caller")}
	case "wwap.obligation":
		return []string{r.Str("debtor")}
	case "wwap.trial":
		return []string{r.Str("underwriter"), r.Str("worker")}
	case "wwap.assisted-action":
		return []string{r.Str("recorder")}
	case "wwap.offline-payment":
		return nil // the key in the allowance signs
	case "wwap.card", "wwap.parcel":
		return nil // never signed (MSH-060)
	}
	return []string{r.Str("issuer")}
}

// SignerOf gives the identity that has to sign a record with one signer.
func SignerOf(r *Record) string {
	if s := signersOf(r); len(s) > 0 {
		return s[0]
	}
	return ""
}

// VerifyRecord checks the signatures of a record of any type. A record with two
// signers is split into the signatures of each.
func (s *Store) VerifyRecord(r *Record, now time.Time) (*Signer, error) {
	who := signersOf(r)
	if len(who) == 1 {
		return s.Verify(r, who[0], now)
	}
	if len(who) == 0 {
		return nil, fail(BindingMismatch, "%s is checked with its allowance", r.Type)
	}
	parts := make([][]any, len(who))
	for _, x := range r.Arr("signatures") {
		kid, done := x.(map[string]any)["key_id"].(string), false
		for i, w := range who {
			if s.hasKey(w, kid) {
				parts[i], done = append(parts[i], x), true
			}
		}
		if !done {
			return nil, fail(SignatureInvalid, "key %s is not a key of a signer", kid)
		}
	}
	var first *Signer
	for i, w := range who {
		o := map[string]any{}
		for k, v := range r.Obj {
			o[k] = v
		}
		o["signatures"] = parts[i]
		sg, err := s.Verify(&Record{r.Type, r.Version, o, r.digest}, w, now)
		if err != nil {
			return nil, err
		}
		if first == nil {
			first = sg
		}
	}
	return first, nil
}

func (s *Store) hasKey(name, kid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.ids[name]
	if id == nil || len(id.chain) == 0 {
		return false
	}
	if _, ok := keysOf(id.chain[len(id.chain)-1].Arr("keys"))[kid]; ok {
		return true
	}
	return slices.ContainsFunc(id.delegations, func(d *Record) bool { return d.Map("key")["key_id"] == kid })
}

// VerifyHolder checks an offline payment with the key named in its allowance.
func VerifyHolder(pay, allowance *Record, pol Policy, now time.Time) error {
	keys := keysOf([]any{allowance.Map("holder")})
	res, err := NewStore(pol).checkSignatures(pay, keys, pol, now)
	if err != nil {
		return err
	}
	return res.need(keys, 1)
}

// CheckRehash is WIR-052 for an implementation that knows the new algorithm.
// earlier are the identity records before r in order of sequence.
func CheckRehash(r *Record, earlier []*Record) error {
	m, ok := r.Map("extensions")[ExtRehash].(map[string]any)
	if !ok || m["algorithm"] != DigestName {
		return nil // not implemented: preserved, without effect
	}
	for i, d := range m["digests"].([]any) {
		if i >= len(earlier) || d != earlier[i].digest {
			return fail(BindingMismatch, "digest %d of rehash/1 is wrong", i)
		}
	}
	return nil
}

// Exposure is what one earlier operation costs its delegation, WIR-022.
type Exposure struct {
	AssetID                    string
	RecordKeeper               string
	Charged, Returned, StillCh *big.Int
}

func (e Exposure) total() *big.Int {
	return new(big.Int).Add(new(big.Int).Sub(e.Charged, e.Returned), e.StillCh)
}

func limitFor(d *Record, money map[string]any, keeper string) map[string]any {
	var any map[string]any
	for _, l := range d.Arr("limits") {
		m := l.(map[string]interface{})
		if !sameAsset(m, money) {
			continue
		}
		if m["record_keeper"] == keeper {
			return m
		}
		if m["record_keeper"] == nil {
			any = m
		}
	}
	return any
}

// CheckSpend applies the limits of a delegation to max_total, WIR-022.
func CheckSpend(d *Record, maxTotal map[string]any, keeper string) error {
	if d == nil || num(maxTotal["amount"]).Sign() == 0 {
		return nil
	}
	l := limitFor(d, maxTotal, keeper)
	if l == nil {
		return fail(NotAuthorized, "no limit applies to asset %v at this record keeper", maxTotal["asset_id"])
	}
	if num(maxTotal["amount"]).Cmp(num(l["max_per_operation"])) > 0 {
		return fail(NotAuthorized, "max_total exceeds max_per_operation")
	}
	return nil
}

// CheckTotal applies max_total of the limit to the price of a new operation and
// the earlier operations under the same delegation to which the same entry applies.
func CheckTotal(d *Record, price map[string]any, keeper string, earlier []Exposure) error {
	if d == nil || num(price["amount"]).Sign() == 0 {
		return nil
	}
	l := limitFor(d, price, keeper)
	if l == nil {
		return fail(NotAuthorized, "no limit applies to asset %v at this record keeper", price["asset_id"])
	}
	sum := num(price["amount"])
	for _, e := range earlier {
		if e.AssetID != price["asset_id"] {
			continue
		}
		o := limitFor(d, price, e.RecordKeeper)
		if o == nil || o["record_keeper"] != l["record_keeper"] {
			continue
		}
		sum.Add(sum, e.total())
	}
	if sum.Cmp(num(l["max_total"])) > 0 {
		return fail(NotAuthorized, "the total %s of the delegation exceeds max_total", sum)
	}
	return nil
}

// CheckLimits applies the limits of all current delegations of one key, WIR-022: the
// lowest max_per_operation and the lowest max_total count, and the operations under
// all of them count together. It returns the first delegation with an entry that
// applies. earlier is nil when another party keeps the total.
func CheckLimits(ds []*Record, maxTotal, price map[string]any, keeper string, earlier []Exposure) (*Record, error) {
	if len(ds) == 0 {
		return nil, nil
	}
	if num(maxTotal["amount"]).Sign() == 0 {
		return ds[0], nil // an amount of zero needs no entry
	}
	var used *Record
	for _, d := range ds {
		if limitFor(d, maxTotal, keeper) == nil {
			continue
		}
		if err := CheckSpend(d, maxTotal, keeper); err != nil {
			return nil, err
		}
		if err := CheckTotal(d, price, keeper, earlier); err != nil && earlier != nil {
			return nil, err
		}
		if used == nil {
			used = d
		}
	}
	if used == nil {
		return nil, fail(NotAuthorized, "no limit applies to asset %v at this record keeper", maxTotal["asset_id"])
	}
	return used, nil
}
