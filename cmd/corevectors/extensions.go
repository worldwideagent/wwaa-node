package main

import (
	"slices"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The WIR-005 exercises use shortened, already verified records. In these
// inputs alone, a critical name stands for the extension it names.
type purchase struct {
	name, quote, acceptance, order string
	applies                        bool
}

func (p purchase) carries(r M) bool {
	return slices.Contains(strs(r["critical_extensions"]), p.name)
}

func purchaseOf(c M) purchase {
	q, a := c["quote"].(M), c["acceptance"].(M)
	extensions, _ := q["extensions"].(M)
	order, _ := extensions["order/1"].(M)
	p := purchase{
		name:  c["extension"].(string),
		quote: must(w.RecordDigest(q)), acceptance: must(w.RecordDigest(a)),
		order: s(order["order_digest"]),
	}
	p.applies = a["quote_digest"] == p.quote && (p.carries(q) || p.carries(a))
	return p
}

// Identify a direct link to this purchase. A list is separate, even if
// its only row mentions this acceptance.
func (p purchase) link(r M) (ref string, belongs bool) {
	switch r["type"] {
	case "wwap.order":
		return "", must(w.RecordDigest(r)) == p.order
	case "wwap.order-consent":
		return p.order, p.order != "" && r["order_digest"] == p.order
	case "wwap.operation", "wwap.receipt":
		return p.acceptance, r["acceptance_digest"] == p.acceptance
	}
	return "", false
}

func reaches(_ env, c M) any {
	p, r := purchaseOf(c), c["record"].(M)
	if _, belongs := p.link(r); belongs && p.applies {
		return "purchase"
	}
	if p.carries(r) {
		return "record"
	}
	return "nothing"
}

func agreements(_ env, c M) any {
	deny := M{"allowed": false, "error": "NOT_AUTHORIZED"}
	p := purchaseOf(c)
	if !p.applies {
		return deny
	}
	// Record all carriers before resolving references. Consent cannot
	// depend on the order of delivery or pass through a chain of signers.
	carriers, agreed := map[string]bool{}, map[string]bool{}
	references := make(map[string][]string)
	signed := func(r M, signer, ref string) {
		if p.carries(r) {
			carriers[must(w.RecordDigest(r))] = true
			agreed[signer] = true
		} else if ref != "" {
			references[ref] = append(references[ref], signer)
		}
	}
	q, a := c["quote"].(M), c["acceptance"].(M)
	signed(q, q["issuer"].(string), p.order)
	signed(a, a["caller"].(string), p.quote)
	for _, item := range c["signed"].([]any) {
		r := item.(M)
		if ref, belongs := p.link(r); belongs {
			signed(r, r["issuer"].(string), ref)
		}
	}
	for digest := range carriers {
		for _, signer := range references[digest] {
			agreed[signer] = true
		}
	}
	for _, party := range strs(c["loses"]) {
		if !agreed[party] {
			return deny
		}
	}
	return M{"allowed": true}
}
