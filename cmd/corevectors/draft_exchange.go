package main

import (
	"maps"
	"math/big"
	"slices"
	"strings"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

func init() {
	draftGroups["core/quotes"] = draftQuotes
	draftGroups["core/lists"] = draftLists
	draftGroups["core/bodies"] = draftBodies
	draftGroups["core/replies"] = draftReplies
	draftGroups["core/set-aside"] = draftSetAside
}

// The bundled edition checks the request, price, terms and payment pair.
// In the newer WIR-029 registry a clearing rail also requires a third party.
func draftQuotes(e env, c M) any {
	result := groups["core/quotes"](e, c).(M)
	if result["accepted"] == true {
		q := e.recs[c["quote"].(string)].(M)
		if q["rail"] == "clearing" && (q["record_keeper"] == q["caller"] || q["record_keeper"] == q["issuer"]) {
			return M{"error": w.BindingMismatch}
		}
	}
	return result
}

// WIR-055. A signed list cannot speak for another issuer's operations.
func draftLists(e env, c M) any {
	if draftImplements(c, draftTestAlgorithm) {
		name := s(c["list"])
		page := maps.Clone(e.recs[name].(M))
		names, err := draftRevocations(e, c, page)
		if err != nil {
			return refused(err)
		}
		// CheckOpenList needs just the required revocations that this page names.
		// Keep the original page and all pagination digests intact.
		page["revocations"] = anys(names)
		e.recs = maps.Clone(e.recs)
		e.recs[name] = page
	}
	result := groups["core/lists"](e, c).(M)
	if result["error"] != nil {
		return result
	}
	list := e.recs[c["list"].(string)].(M)
	for _, x := range list["operations"].([]any) {
		row := x.(M)
		if list["issuer"] != row["provider"] && list["issuer"] != row["record_keeper"] {
			return M{"error": w.BindingMismatch}
		}
		if row["order_digest"] == nil && list["caller"] != row["provider"] && list["caller"] != row["caller"] {
			return M{"error": w.BindingMismatch}
		}
	}
	return result
}

// Check the original array before looking up either name of a required record.
// Changing the prefix alone would compare the wrong signed bytes (WIR-013).
func draftRevocations(e env, c, page M) ([]string, error) {
	if err := w.CheckCoreShape(draftDefs, "wwap.open-operations-list", page); err != nil {
		return nil, err
	}
	listed := strs(page["revocations"])
	for i, name := range listed {
		if i > 0 && listed[i-1] >= name {
			return nil, w.Refuse(w.Malformed, "revocations must be in increasing order")
		}
		if suffix, ok := strings.CutPrefix(name, draftTestAlgorithm+":"); ok {
			name = w.DigestName + ":" + suffix
		}
		if err := w.CheckDigestText(name); err != nil {
			return nil, err
		}
	}
	var found []string
	for _, key := range strs(c["revocations"]) {
		r := e.ok(key, "wwap.revocation")
		_, primary := slices.BinarySearch(listed, r.Digest())
		_, other := slices.BinarySearch(listed, draftDigest(r.Obj, draftTestAlgorithm))
		if primary || other {
			found = append(found, r.Digest())
		}
	}
	slices.Sort(found)
	return slices.Compact(found), nil
}

// The body checker already checks that the document and goods bytes are
// present. WIR-030 additionally requires the exact order named in the quote.
func draftBodies(e env, c M) any {
	result := groups["core/bodies"](e, c).(M)
	if c["operation"] != "quote" || c["reply"] != true || result["body"] != "success" {
		return result
	}
	body := c["body"].(M)
	quote, _ := body["record"].(M)
	extensions, _ := quote["extensions"].(M)
	order, ok := extensions[w.ExtOrder].(M)
	if !ok {
		return result
	}
	for _, raw := range body["with"].([]any) {
		r, _ := raw.(M)
		if r["type"] != "wwap.order" {
			continue
		}
		digest, err := w.RecordDigest(r)
		if err != nil || digest != order["order_digest"] {
			continue
		}
		terms, _ := quote["terms"].(M)
		docs, _ := terms["documents"].([]any)
		goods, _ := r["goods"].(M)
		if s(goods["digest"]) == "" {
			return M{"error": w.BindingMismatch}
		}
		if !counterPattern.MatchString(s(goods["size"])) {
			return M{"error": w.Malformed}
		}
		size := bi(goods["size"])
		for _, doc := range docs {
			d, _ := doc.(M)
			content, _ := d["content"].(M)
			if !counterPattern.MatchString(s(content["size"])) {
				return M{"error": w.Malformed}
			}
			size.Add(size, bi(content["size"]))
		}
		if size.Cmp(big.NewInt(w.MaxDocuments)) > 0 {
			return M{"error": w.Malformed}
		}
		return result
	}
	return M{"error": w.BindingMismatch}
}
