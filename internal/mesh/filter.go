package mesh

import (
	"crypto/sha256"
	"encoding/base64"
	"slices"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// offer holds the properties of a listing that filter/1 can ask for. They stay in
// memory, so a filter reads no record. Long texts are there as in short.
type offer struct {
	Kind         string          `json:"kind"`
	Availability string          `json:"availability"`
	Places       []string        `json:"places,omitempty"`
	Languages    []string        `json:"languages,omitempty"`
	Evidence     []string        `json:"evidence,omitempty"`
	Price        *price          `json:"price,omitempty"`
	Facts        map[string]fact `json:"facts,omitempty"`
}

type price struct {
	Asset    string `json:"asset_id"`
	Exponent int64  `json:"exponent"`
	Amount   string `json:"amount"`
}

// fact is an integer, or a text when T is set.
type fact struct {
	N int64   `json:"n,omitempty"`
	T *string `json:"t,omitempty"`
}

// short gives a text of up to 43 bytes itself, and for a longer one 44 bytes with its
// hash. A stranger can write texts of any length, and they would all be in memory. Two
// different texts have different short forms, because the lengths differ or the hashes.
func short(s string) string {
	if len(s) < 44 {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return "#" + base64.RawURLEncoding.EncodeToString(sum[:])
}

func shorts(v any) []string {
	out := texts(v)
	for i, s := range out {
		out[i] = short(s)
	}
	return out
}

func factOf(v any) fact {
	if s, ok := v.(string); ok {
		s = short(s)
		return fact{T: &s}
	}
	n, _ := v.(int64)
	return fact{N: n}
}

func priceOf(m map[string]any) *price {
	if m == nil {
		return nil
	}
	p := &price{}
	p.Asset, _ = m["asset_id"].(string)
	p.Exponent, _ = m["exponent"].(int64)
	p.Amount, _ = m["amount"].(string)
	p.Asset = short(p.Asset)
	return p
}

func texts(v any) []string {
	a, _ := v.([]any)
	var out []string
	for _, x := range a {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func offerOf(r *wwap.Record) *offer {
	o := &offer{Kind: short(r.Str("kind")), Availability: r.Str("availability"), Places: shorts(r.Obj["places"]),
		Languages: shorts(r.Obj["languages"]), Price: priceOf(r.Map("price"))}
	for _, e := range r.Arr("evidence") {
		o.Evidence = append(o.Evidence, short(e.(map[string]any)["kind"].(string)))
	}
	if f := r.Map("facts"); len(f) > 0 {
		o.Facts = map[string]fact{}
		for name, v := range f {
			o.Facts[short(name)] = factOf(v)
		}
	}
	return o
}

// Filter is filter/1 in a form that is quick to apply (MSH-040).
type Filter struct {
	kinds, availability, places, languages, evidence, issuers []string
	maxPrice                                                  *price
	facts                                                     []factTest
}

type factTest struct {
	name, op string
	value    fact
}

// NewFilter reads the value of filter/1. nil gives nil, which matches everything.
func NewFilter(v any) (*Filter, error) {
	if v == nil {
		return nil, nil
	}
	if err := wwap.CheckFilter(v); err != nil {
		return nil, err
	}
	m := v.(map[string]any)
	f := &Filter{kinds: shorts(m["kinds"]), availability: texts(m["availability"]), places: shorts(m["places"]),
		languages: shorts(m["languages"]), evidence: shorts(m["evidence"]), issuers: texts(m["issuers"])}
	if p, ok := m["max_price"].(map[string]any); ok {
		f.maxPrice = priceOf(p)
	}
	tests, _ := m["facts"].([]any)
	for _, x := range tests {
		t := x.(map[string]any)
		f.facts = append(f.facts, factTest{short(t["name"].(string)), t["op"].(string), factOf(t["value"])})
	}
	return f, nil
}

// Matches tells whether a listing has all the properties (MSH-040).
func (f *Filter) Matches(r *wwap.Record) bool {
	return f == nil || r.Type == "wwap.listing" && f.match(r.Str("issuer"), offerOf(r))
}

// match: every member has to match, and inside an array one value is enough. What
// the listing leaves out does not match.
func (f *Filter) match(issuer string, o *offer) bool {
	one := func(wanted []string, has ...string) bool {
		return wanted == nil || slices.ContainsFunc(has, func(s string) bool { return slices.Contains(wanted, s) })
	}
	return one(f.kinds, o.Kind) && one(f.availability, o.Availability) && one(f.issuers, issuer) &&
		one(f.places, o.Places...) && one(f.languages, o.Languages...) && one(f.evidence, o.Evidence...) &&
		f.affordable(o.Price) && !slices.ContainsFunc(f.facts, func(t factTest) bool { return !t.holds(o.Facts) })
}

// affordable: another asset or exponent does not match and is never converted.
func (f *Filter) affordable(p *price) bool {
	m := f.maxPrice
	return m == nil || p != nil && p.Asset == m.Asset && p.Exponent == m.Exponent && !lessNumber(m.Amount, p.Amount)
}

// lessNumber compares two decimal numbers without leading zeros.
func lessNumber(a, b string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}

func (t factTest) holds(facts map[string]fact) bool {
	has, ok := facts[t.name]
	if !ok || (has.T == nil) != (t.value.T == nil) {
		return false
	}
	if has.T != nil {
		return t.op == "eq" && *has.T == *t.value.T
	}
	switch t.op {
	case "eq":
		return has.N == t.value.N
	case "le":
		return has.N <= t.value.N
	case "ge":
		return has.N >= t.value.N
	}
	return false
}
