package main

import (
	_ "embed"
	"maps"
	"math/big"
	"slices"
	"strings"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

//go:embed core.schema.json
var coreSchema []byte

var draftDefs = must(w.ParseStrictDepth(coreSchema, 300)).(M)["$defs"].(M)

func init() {
	draftGroups["core/forms"] = draftForms
}

func draftForms(e env, c M) any {
	raw := formBytes(c)
	expect := s(c["expected_type"])
	parsed, err := w.ParseStrict(raw)
	if err != nil {
		return refused(err)
	}
	record, ok := parsed.(M)
	if !ok {
		return M{"error": w.Malformed}
	}
	typ := s(record["type"])
	// Use the bundled parser for general errors such as unknown types,
	// unsupported versions and the manifest size exception.
	if draftDefs[typ] != nil && typ != expect && expect != "" {
		return M{"error": w.BindingMismatch}
	}
	if draftDefs[typ] == nil || record["version"] != int64(1) || len(raw) > w.MaxRecordBytes {
		_, err = w.ParseRecord(raw, expect)
		if err != nil || typ != "wwap.manifest" {
			return accepted(err)
		}
	}
	if err := w.CheckCoreShape(draftDefs, typ, record); err != nil {
		return refused(err)
	}
	projected, code := draftExtensions(c, record)
	if code != "" {
		return M{"error": code}
	}
	switch typ {
	case "wwap.paid-in", "wwap.paid-out":
		return outsidePayment(projected)
	case "wwap.answer":
		content := record["content"].(M)
		if bi(content["size"]).Cmp(big.NewInt(2097152)) > 0 {
			return M{"error": w.Malformed}
		}
	}
	_, err = w.CheckRecord(projected, expect)
	return accepted(err)
}

// Compare the complete signed fields before passing the remaining rules to
// the older structural validator. The projection is never verified or saved.
func draftExtensions(c, record M) (M, string) {
	ext, _ := record["extensions"].(M)
	crit := strs(record["critical_extensions"])
	implemented, _ := c["implements"].(M)
	var remaining []any
	for i, name := range crit {
		if i > 0 && crit[i-1] >= name {
			return nil, w.Malformed
		}
		val, ok := ext[name]
		if !ok {
			return nil, w.UnsupportedCritical
		}
		rule, known := implemented[name].(M)
		if !known || !strings.Contains(name, ":") {
			remaining = append(remaining, name)
			continue
		}
		// A URI extension that replaces nothing may carry arbitrary data.
		if len(strs(rule["replaces"])) > 0 {
			obj, _ := val.(M)
			if !w.Equal(obj["replaces"], rule["replaces"]) || obj["definition"] != rule["definition"] {
				return nil, w.Malformed
			}
		}
	}
	m := maps.Clone(record)
	if len(crit) > 0 {
		m["critical_extensions"] = remaining
	}
	if value, ok := ext[w.ExtRehash]; ok && record["type"] == "wwap.identity" {
		if slices.Contains(crit, w.ExtRehash) || w.CheckCoreShape(draftDefs, w.ExtRehash, value) != nil {
			return nil, w.Malformed
		}
		// WIR-052 checks the digests against earlier records only when
		// evaluating an identity history. Forms contain no earlier records.
		rest := maps.Clone(ext)
		delete(rest, w.ExtRehash)
		m["extensions"] = rest
	}
	return m, ""
}

// WIR-059. The schema checks amounts, names and the required members.
// Only a book has a missing account or an account for another book.
func outsidePayment(m M) M {
	account := s(m["account"])
	missing := account == "missing"
	if (m["book"] == nil && (missing || strings.HasPrefix(account, "book:"))) ||
		(m["type"] == "wwap.paid-out" && (m["for"] == nil) != missing) {
		return M{"error": w.BindingMismatch}
	}
	if len(strs(m["critical_extensions"])) > 0 {
		return M{"error": w.UnsupportedCritical}
	}
	for _, key := range []string{"issuer", "book", "for"} {
		if m[key] != nil {
			if err := w.CheckDigestText(s(m[key])); err != nil {
				return refused(err)
			}
		}
	}
	return M{"accepted": true}
}
