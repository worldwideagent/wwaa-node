package wwap

import (
	"encoding/base64"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Limits of WIR-047.
const (
	MaxRecordBytes  = 262144
	MaxMessageBytes = 4194304
	MessageLevels   = 4
)

// Skew is the largest clock difference of WIR-009.
const Skew = 300 * time.Second

// Record is a parsed record whose structure has been checked.
type Record struct {
	Type    string
	Version int64
	Obj     map[string]any
	digest  string
}

func (r *Record) Digest() string { return r.digest }

func (r *Record) Str(k string) string { s, _ := r.Obj[k].(string); return s }

func (r *Record) Arr(k string) []any { a, _ := r.Obj[k].([]any); return a }

func (r *Record) Map(k string) map[string]any { m, _ := r.Obj[k].(map[string]any); return m }

func (r *Record) Time(k string) time.Time { t, _ := ParseInstant(r.Str(k)); return t }

func (r *Record) Int(k string) int64 { n, _ := r.Obj[k].(int64); return n }

func (r *Record) label() string { return r.Type + "/" + strconv.FormatInt(r.Version, 10) }

// Extension names of the registry that this implementation knows.
const (
	ExtKeepDelegations = "keep-delegations/1"
	ExtRehash          = "rehash/1"
	ExtOrder           = "order/1"
	ExtAvailability    = "subject-to-availability/1"
	ExtReversible      = "reversible-until/1"
	ExtCharge          = "charge/1"
	ExtChargeUntil     = "charge-until/1"
	ExtRecordsLost     = "records-lost/1"
	ExtFilter          = "filter/1"
	ExtPlacement       = "placement/1"
	ExtRelayPins       = "urn:wwap:relay-pins:1"
)

type extRule struct {
	on       []string // record types
	critical bool     // always critical, otherwise never critical
	check    func(v any) error
}

var extRules = map[string]extRule{
	ExtKeepDelegations: {[]string{"wwap.identity"}, true, checkDigestArray},
	ExtRehash:          {[]string{"wwap.identity"}, false, checkRehashForm},
	ExtOrder:           {[]string{"wwap.quote"}, true, checkOrderExt},
	ExtAvailability: {[]string{"wwap.quote"}, true, func(v any) error {
		if v != true {
			return fail(Malformed, "%s has the value true", ExtAvailability)
		}
		return nil
	}},
	ExtReversible:  {[]string{"wwap.receipt"}, false, checkInstantExt},
	ExtChargeUntil: {[]string{"wwap.receipt"}, false, checkInstantExt},
	ExtRecordsLost: {[]string{"wwap.manifest"}, false, checkInstantExt},
	ExtCharge:      {[]string{"wwap.answer"}, true, checkByDef(ExtCharge)},
	ExtFilter:      {[]string{"wwap.find"}, true, CheckFilter},
	ExtPlacement:   {[]string{"wwap.found", "wwap.answer"}, true, checkPlacement},
	ExtRelayPins:   {[]string{"wwap.node"}, false, checkRelayPins},
}

// checkRelayPins: 1 to 8 relays sorted by address, none twice, each with 1 to 4 pins. An address and its pins have the
// form that they have in a locator.
func checkRelayPins(v any) error {
	list, ok := v.([]any)
	if !ok || len(list) < 1 || len(list) > 8 {
		return fail(Malformed, "%s has 1 to 8 relays", ExtRelayPins)
	}
	for _, x := range list {
		m, ok := x.(map[string]any)
		addr, okA := m["address"].(string)
		pins, okP := m["pins"].([]any)
		if !ok || len(m) != 2 || !okA || !okP || len(pins) < 1 || len(pins) > 4 {
			return fail(Malformed, "a relay in %s has the members address and pins, and 1 to 4 pins", ExtRelayPins)
		}
		if !pattern(`^[!-~]{1,512}$`)(addr) {
			return fail(Malformed, "relay address in %s has the wrong form", ExtRelayPins)
		}
		seen := map[string]bool{}
		for _, p := range pins {
			s, ok := p.(string)
			if !ok || seen[s] || !pattern(`^[a-z0-9-]{3,32}:([0-9a-f]{2}){32,128}$`)(s) {
				return fail(Malformed, "a pin in %s has the wrong form or stands there twice", ExtRelayPins)
			}
			if err := CheckDigestText(s); err != nil {
				return err
			}
			seen[s] = true
		}
	}
	if !sortedBy(list, "address") {
		return fail(Malformed, "the relays in %s are not sorted by address, or one stands there twice", ExtRelayPins)
	}
	return nil
}

func checkInstantExt(v any) error {
	s, _ := v.(string)
	_, err := ParseInstant(s)
	return err
}

// checkByDef checks the value of an extension with its entry in the schemas.
func checkByDef(name string) func(any) error {
	return func(v any) error {
		f, err := ValidateDef(name, v)
		if err != nil {
			return err
		}
		return f.check()
	}
}

func checkDigestArray(v any) error {
	a, ok := v.([]any)
	if !ok {
		return fail(Malformed, "an array of digests is expected")
	}
	for _, x := range a {
		s, ok := x.(string)
		if !ok {
			return fail(Malformed, "an array of digests is expected")
		}
		if err := CheckDigestText(s); err != nil {
			return err
		}
	}
	if !sortedStrings(a) {
		return fail(Malformed, "the digests are not sorted without duplicates")
	}
	return nil
}

func checkRehashForm(v any) error {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 2 {
		return fail(Malformed, "rehash/1 has the members algorithm and digests")
	}
	alg, ok1 := m["algorithm"].(string)
	ds, ok2 := m["digests"].([]any)
	if !ok1 || !ok2 || alg == "" {
		return fail(Malformed, "rehash/1 has the members algorithm and digests")
	}
	for _, d := range ds {
		s, ok := d.(string)
		if !ok || !strings.HasPrefix(s, alg+":") {
			return fail(Malformed, "a digest of rehash/1 is not under its algorithm")
		}
	}
	return nil
}

func checkOrderExt(v any) error {
	m, ok := v.(map[string]any)
	d, ok2 := m["order_digest"].(string)
	if !ok || !ok2 || len(m) != 1 {
		return fail(Malformed, "order/1 is an object with order_digest")
	}
	return CheckDigestText(d)
}

// ParseRecord checks size, syntax and structure of one record of the expected
// type. An empty type accepts any type that this implementation knows.
func ParseRecord(b []byte, expect string) (*Record, error) {
	if expect != "wwap.manifest" && expect != "" && len(b) > MaxRecordBytes || len(b) > MaxMessageBytes {
		return nil, fail(TooLarge, "record of %d bytes", len(b))
	}
	if len(b) > MaxRecordBytes {
		own, err := ownSize(b)
		if err != nil {
			return nil, err
		}
		if own > MaxRecordBytes {
			return nil, fail(TooLarge, "record of %d bytes without the records in it", own)
		}
	}
	v, err := ParseStrict(b)
	if err != nil {
		return nil, err
	}
	return CheckRecord(v, expect)
}

// ownSize is the size of a manifest without the records embedded in it.
func ownSize(b []byte) (int, error) {
	m, err := splitObject(b, MaxDepth)
	if err != nil {
		return 0, err
	}
	n := len(b)
	if t := string(m["type"]); t != `"wwap.manifest"` {
		return n, nil
	}
	for _, k := range []string{"identity_records", "delegations", "revocations"} {
		if m[k] == nil {
			continue
		}
		a, err := splitArray(m[k], MaxDepth)
		if err != nil {
			return 0, err
		}
		for _, x := range a {
			if len(x) > MaxRecordBytes {
				return 0, fail(TooLarge, "embedded record of %d bytes", len(x))
			}
			n -= len(x)
		}
	}
	return n, nil
}

// CheckRecord checks the structure of a record that is already parsed.
func CheckRecord(v any, expect string) (*Record, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fail(Malformed, "a record is a JSON object")
	}
	t, ok := m["type"].(string)
	if !ok {
		return nil, fail(Malformed, "member type is missing or not a string")
	}
	ver, ok := m["version"].(int64)
	if !ok || ver < 1 || ver > 65535 {
		return nil, fail(Malformed, "member version is missing or outside 1 to 65535")
	}
	rt, ok := reg().records[t]
	known := ok && t != "wwap.key-set"
	if known && expect != "" && t != expect {
		return nil, fail(BindingMismatch, "%s expected, %s found", expect, t)
	}
	if !known || rt.version != ver {
		return nil, fail(UnsupportedRecord, "%s/%d", t, ver)
	}
	f, err := ValidateDef(t, m)
	if err != nil {
		return nil, err
	}
	r := &Record{Type: t, Version: ver, Obj: m}
	if err := r.structure(f); err != nil {
		return nil, err
	}
	d, err := RecordDigest(m)
	if err != nil {
		return nil, err
	}
	r.digest = d
	return r, nil
}

func (r *Record) structure(f *found) error {
	if !sortedStrings(r.Arr("critical_extensions")) {
		return fail(Malformed, "critical_extensions is not sorted")
	}
	if err := f.checkForm(); err != nil {
		return err
	}
	if err := checkSignatureShape(r.Arr("signatures")); err != nil {
		return err
	}
	if err := r.period(); err != nil {
		return err
	}
	if err := r.byType(); err != nil {
		return err
	}
	if err := f.checkDigests(); err != nil {
		return err
	}
	return r.extensions()
}

// extensions is WIR-005 and the critical column of the extension registry.
func (r *Record) extensions() error {
	ext, crit := r.Map("extensions"), map[string]bool{}
	for _, n := range r.Arr("critical_extensions") {
		name := n.(string)
		crit[name] = true
		if _, ok := ext[name]; !ok {
			return fail(UnsupportedCritical, "critical extension %q is absent from extensions", name)
		}
		if x, ok := extRules[name]; ok && !x.critical && slices.Contains(x.on, r.Type) {
			return fail(Malformed, "extension %s is never critical", name)
		}
		if !slices.Contains(extRules[name].on, r.Type) {
			return fail(UnsupportedCritical, "critical extension %q is not implemented", name)
		}
	}
	for n, v := range ext {
		x, ok := extRules[n]
		if !ok || !slices.Contains(x.on, r.Type) {
			continue // preserved, without effect
		}
		if x.critical != crit[n] {
			return fail(Malformed, "extension %s has the wrong place in critical_extensions", n)
		}
		if err := x.check(v); err != nil {
			return err
		}
	}
	return nil
}

const day = 24 * time.Hour

// MaxDocuments is the most that the documents of a quote and the goods of its
// order have together, WIR-030.
const MaxDocuments = 2097152

// maxPeriod holds the longest period of a record type, where the text has one.
var maxPeriod = map[string]time.Duration{"wwap.delegation": 400 * day, "wwap.manifest": 90 * day, "wwap.quote": 90 * day, "wwap.presentation": 600 * time.Second}

func (r *Record) period() error {
	if r.Str("expires_at") == "" {
		return nil
	}
	b := r.Time("expires_at")
	for _, k := range []string{"issued_at", "not_before"} {
		if r.Str(k) == "" {
			continue
		}
		if !b.After(r.Time(k)) {
			return fail(Malformed, "expires_at is not later than %s", k)
		}
		if d, ok := maxPeriod[r.Type]; ok && b.Sub(r.Time(k)) > d {
			return fail(Malformed, "period longer than %v", d)
		}
	}
	return nil
}

// byType applies the rules that concern one record alone and that its schema does
// not express. A disagreement between two members is BINDING_MISMATCH, a fault of
// form is MALFORMED (order of section 10).
func (r *Record) byType() error {
	switch r.Type {
	case "wwap.identity":
		return r.identityStructure()
	case "wwap.delegation":
		return r.delegationStructure()
	case "wwap.revocation":
		if !sortedStrings(r.Arr("delegation_ids")) {
			return fail(Malformed, "delegation_ids is not sorted")
		}
	case "wwap.manifest":
		return r.manifestStructure()
	case "wwap.request":
		return checkProfiles(r.Arr("required_profiles"), r.Arr("optional_profiles"))
	case "wwap.quote":
		return r.quoteStructure()
	case "wwap.operation":
		return r.operationStructure()
	case "wwap.receipt":
		return r.receiptStructure()
	case "wwap.open-operations-list":
		if !sortedStrings(r.Arr("revocations")) || !sortedBy(r.Arr("operations"), "acceptance_digest") || !sortedBy(r.Arr("other"), "digest") {
			return fail(Malformed, "revocations, operations or other is not sorted")
		}
		if !sortedBalances(r.Arr("balances")) {
			return fail(Malformed, "balances is not sorted or has an amount of 0")
		}
	}
	if done, err := r.meshStructure(); done || err != nil {
		return err
	}
	return r.tradeStructure()
}

func sortedBy(a []any, member string) bool {
	for i := 1; i < len(a); i++ {
		if a[i-1].(map[string]any)[member].(string) >= a[i].(map[string]any)[member].(string) {
			return false
		}
	}
	return true
}

// sortedBalances: one money object for each asset, none with the amount 0.
func sortedBalances(a []any) bool {
	for i, x := range a {
		m := x.(map[string]any)
		if m["amount"] == "0" || i > 0 && a[i-1].(map[string]any)["asset_id"].(string) >= m["asset_id"].(string) {
			return false
		}
	}
	return true
}

// checkRevision: a counter that is not greater than the seconds from 1970 to
// issued_at, WIR-025 and MSH-006.
func (r *Record) checkRevision() error {
	if num(r.Str("revision")).Cmp(big.NewInt(r.Time("issued_at").Unix())) > 0 {
		return fail(Malformed, "revision is above the seconds of issued_at")
	}
	return nil
}

func (r *Record) identityStructure() error {
	if err := checkKeys(r.Arr("keys")); err != nil {
		return err
	}
	if n := r.Map("next"); n != nil && r.Int("threshold")+n["threshold"].(int64) > 16 {
		return fail(Malformed, "the two thresholds are together above 16")
	}
	if r.Int("threshold") > int64(len(r.Arr("keys"))) {
		return fail(Malformed, "threshold is higher than the number of keys")
	}
	first := r.Str("sequence") == "0"
	if first != (r.Obj["identity"] == nil) || first != (r.Obj["previous"] == nil) {
		return fail(BindingMismatch, "identity and previous are null in the first record only")
	}
	if m, ok := r.Map("extensions")[ExtRehash].(map[string]any); ok {
		if a, ok := m["digests"].([]any); ok && num(r.Str("sequence")).Cmp(big.NewInt(int64(len(a)))) != 0 {
			return fail(BindingMismatch, "rehash/1 needs one digest for every earlier identity record")
		}
	}
	return nil
}

func (r *Record) delegationStructure() error {
	if err := checkKeys([]any{r.Obj["key"]}); err != nil {
		return err
	}
	if containsStr(r.Arr("purposes"), "recover") && r.Time("expires_at").Sub(r.Time("not_before")) > 30*day {
		return fail(Malformed, "a delegation with the purpose recover lasts at most 30 days")
	}
	prev := ""
	for i, l := range r.Arr("limits") {
		m := l.(map[string]any)
		k, _ := m["record_keeper"].(string) // null sorts first
		cur := m["asset_id"].(string) + "\x00" + k
		if i > 0 && cur <= prev {
			return fail(Malformed, "limits is not sorted by asset_id and record_keeper without duplicates")
		}
		prev = cur
	}
	return nil
}

func (r *Record) manifestStructure() error {
	if err := checkProfiles(r.Arr("profiles")); err != nil {
		return err
	}
	if num(r.Map("limits")["max_body_bytes"]).Cmp(big.NewInt(1048576)) < 0 {
		return fail(Malformed, "max_body_bytes is below 1048576")
	}
	for list, name := range map[string]string{"services": "service_id", "assets": "asset_id"} {
		seen := map[any]bool{}
		for _, x := range r.Arr(list) {
			n := x.(map[string]any)[name]
			if seen[n] {
				return fail(Malformed, "%s occurs twice in %s", name, list)
			}
			seen[n] = true
		}
	}
	return r.checkRevision()
}

func (r *Record) quoteStructure() error {
	if err := checkProfiles(r.Arr("selected_profiles")); err != nil {
		return err
	}
	price, terms := r.Map("price"), r.Map("terms")
	prev, size := "", new(big.Int)
	for _, d := range terms["documents"].([]any) {
		content := d.(map[string]any)["content"].(map[string]any)
		c := content["digest"].(string)
		size.Add(size, num(content["size"]))
		if c <= prev {
			return fail(Malformed, "documents is not sorted by digest without duplicates")
		}
		prev = c
	}
	if size.Cmp(big.NewInt(MaxDocuments)) > 0 {
		return fail(Malformed, "the documents have more than %d bytes", MaxDocuments)
	}
	if payeeSum(terms["payees"].([]any)).Cmp(num(price["amount"])) != 0 {
		return fail(BindingMismatch, "the amounts of the payees do not add up to the price")
	}
	if num(price["amount"]).Sign() > 0 && terms["retain_seconds"].(int64) < 86400 {
		return fail(Malformed, "retain_seconds is below 86400 for a price above zero")
	}
	if r.Str("rail") == "none" && num(price["amount"]).Sign() != 0 {
		return fail(BindingMismatch, "rail none with a price")
	}
	if reg().rails[r.Str("rail")] == "provider" && r.Str("record_keeper") != r.Str("issuer") {
		return fail(BindingMismatch, "on this rail the provider keeps the payment record")
	}
	return nil
}

func (r *Record) operationStructure() error {
	st := r.Str("state")
	if r.Str("revision") == "0" {
		return fail(Malformed, "the first revision is 1")
	}
	if (st == "ready") != (r.Obj["answer_digest"] != nil) {
		return fail(BindingMismatch, "answer_digest is set in state ready only")
	}
	if (st == "accepted" || st == "ready") && r.Obj["code"] != nil {
		return fail(BindingMismatch, "code is null in state %s", st)
	}
	return nil
}

func (r *Record) receiptStructure() error {
	c, x, s := r.Map("charged"), r.Map("returned"), r.Map("still_chargeable")
	if !sameAsset(c, x) || !sameAsset(c, s) {
		return fail(AssetMismatch, "a receipt with two assets")
	}
	if r.Str("revision") == "0" {
		return fail(Malformed, "the first revision is 1")
	}
	if (r.Str("revision") == "1") != (r.Obj["previous"] == nil) {
		return fail(BindingMismatch, "previous is null in the first revision only")
	}
	if num(x["amount"]).Cmp(num(c["amount"])) > 0 {
		return fail(BindingMismatch, "returned exceeds charged")
	}
	if payeeSum(r.Arr("payees")).Cmp(num(c["amount"])) != 0 {
		return fail(BindingMismatch, "the amounts of the payees do not add up to charged")
	}
	all := num(x["amount"]).Cmp(num(c["amount"])) == 0
	if r.Str("status") == "reversed" && !all || r.Str("status") != "reversed" && all && num(c["amount"]).Sign() > 0 {
		return fail(BindingMismatch, "status is reversed when, and only when, everything was returned")
	}
	return nil
}

func payeeSum(a []any) *big.Int {
	sum := new(big.Int)
	for _, p := range a {
		sum.Add(sum, num(p.(map[string]any)["amount"]))
	}
	return sum
}

var counterRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,37})$`)

// num reads a counter that the schema has checked.
func num(v any) *big.Int {
	s, _ := v.(string)
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return new(big.Int)
	}
	return n
}

var tenTo38 = new(big.Int).Exp(big.NewInt(10), big.NewInt(38), nil)

// counterText writes a result, or refuses one that does not fit (WIR-006).
func counterText(n *big.Int) (string, error) {
	if n.Sign() < 0 || n.Cmp(tenTo38) >= 0 {
		return "", fail(Malformed, "the result does not fit 38 digits")
	}
	return n.String(), nil
}

func sameAsset(a, b map[string]any) bool {
	return a["asset_id"] == b["asset_id"] && a["exponent"] == b["exponent"]
}

// AssetsOf reads the asset list of a manifest.
func AssetsOf(m *Record) map[string]int64 {
	out := map[string]int64{}
	for _, a := range m.Arr("assets") {
		o := a.(map[string]any)
		out[o["asset_id"].(string)] = o["exponent"].(int64)
	}
	return out
}

// checkAsset is WIR-007 against the assets of the provider's manifest.
func checkAsset(m map[string]any, assets map[string]int64) error {
	id, _ := m["asset_id"].(string)
	want, ok := assets[id]
	if !ok {
		return fail(AssetMismatch, "asset %s is not known", id)
	}
	if m["exponent"] != want {
		return fail(AssetMismatch, "asset %s has exponent %d, not %v", id, want, m["exponent"])
	}
	return nil
}

var exactProfile = regexp.MustCompile(`/[1-9][0-9]*$`)

func checkProfiles(lists ...[]any) error {
	for _, a := range lists {
		for _, p := range a {
			if !exactProfile.MatchString(p.(string)) {
				return fail(Malformed, "profile %q does not end with one version number", p)
			}
		}
	}
	return nil
}

const instantLayout = "2006-01-02T15:04:05Z"

// ParseInstant is WIR-008. A day that the month does not have is refused.
func ParseInstant(s string) (time.Time, error) {
	t, err := time.Parse(instantLayout, s)
	if err != nil || len(s) != 20 || t.Format(instantLayout) != s {
		return time.Time{}, fail(Malformed, "%q is not an instant", s)
	}
	return t, nil
}

// FormatInstant writes an instant in whole seconds.
func FormatInstant(t time.Time) string { return t.UTC().Format(instantLayout) }

// B64Decode is base64url without padding and without unused non-zero bits.
func B64Decode(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n=") {
		return nil, fail(Malformed, "base64url with padding or line breaks")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fail(Malformed, "not base64url without padding: %v", err)
	}
	return b, nil
}

// checkKeys checks a list of key objects: order, form, length and key_id.
func checkKeys(keys []any) error {
	prev := ""
	for _, k := range keys {
		m := k.(map[string]any)
		id, suite := m["key_id"].(string), m["suite"].(string)
		if id <= prev {
			return fail(Malformed, "keys are not sorted by key_id without duplicates")
		}
		prev = id
		pk, err := B64Decode(m["public_key"].(string))
		if err != nil {
			return err
		}
		if s, ok := reg().suites[suite]; ok && s.pk != len(pk) {
			return fail(Malformed, "public key of %d bytes for %s", len(pk), suite)
		}
		if KeyID(suite, pk) != id {
			return fail(Malformed, "key_id %s is not derived from its public key", id)
		}
	}
	return nil
}

func checkSignatureShape(sigs []any) error {
	for _, s := range sigs {
		m := s.(map[string]any)
		v, err := B64Decode(m["value"].(string))
		if err != nil {
			return err
		}
		if i, ok := reg().suites[m["suite"].(string)]; ok && i.sig != len(v) {
			return fail(Malformed, "signature of %d bytes for %s", len(v), m["suite"])
		}
	}
	return nil
}

// CheckNow applies the period of a record to the clock of the party that decides,
// WIR-009. A record without expires_at has only a start.
func CheckNow(r *Record, now time.Time) error { return checkNow(r, NotCurrent, now) }

func checkNow(r *Record, expiredCode string, now time.Time) error {
	from := "not_before"
	if r.Str(from) == "" {
		from = "issued_at"
	}
	if r.Str(from) != "" && r.Time(from).After(now.Add(Skew)) {
		return fail(NotCurrent, "%s is more than 300 seconds in the future", from)
	}
	if r.Str("expires_at") != "" && !now.Before(r.Time("expires_at")) {
		return fail(expiredCode, "%s expired at %s", r.Type, r.Str("expires_at"))
	}
	return nil
}
