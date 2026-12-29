package main

import (
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

// WIR-012 and WIR-013. The second name is for the draft exercises only.
// It changes the name inside the input, not just the displayed prefix.
const draftTestAlgorithm = "test-shake256-512"

func init() {
	draftGroups["core/digests"] = draftDigests
}

func draftDigests(e env, c M) any {
	algorithm := s(c["algorithm"])
	if algorithm == "" {
		return groups["core/digests"](e, c)
	}
	if !draftImplements(c, algorithm) {
		return M{"error": w.UnsupportedSuite}
	}
	return M{"digest": draftDigest(c["record"].(M), algorithm)}
}

func draftImplements(c M, algorithm string) bool {
	if c["algorithms"] == nil {
		return algorithm == w.DigestName
	}
	return (algorithm == w.DigestName || algorithm == draftTestAlgorithm) && slices.Contains(strs(c["algorithms"]), algorithm)
}

func draftDigest(record M, algorithm string) string {
	switch algorithm {
	case w.DigestName:
		return must(w.RecordDigest(record))
	case draftTestAlgorithm:
		p := must(w.SignedBytes(fmt.Sprintf("%s/%d", record["type"], record["version"]), record))
		sum := sha3.SumSHAKE256(append([]byte(algorithm+"\x00"), p...), 64)
		return algorithm + ":" + hex.EncodeToString(sum)
	default:
		panic("draftDigest: unknown algorithm " + algorithm)
	}
}

// draftRecord is for exercises that explicitly add the test algorithm.
// Check a separate copy with the existing schema, which accepts only the
// standard algorithm's prefix but checks the same 128 lowercase hex digits.
// All comparisons and signature checks use the original, unmodified bytes.
func draftRecord(e env, name any, typ string) (*w.Record, error) {
	r, err := e.rec(name, typ)
	if w.CodeOf(err) != w.UnsupportedSuite {
		return r, err
	}
	obj, ok := e.recs[s(name)].(M)
	if !ok {
		return nil, err
	}
	raw := must(w.Canonical(obj))
	check := must(w.ParseStrict(raw)).(M)
	project := func(m M, k string) {
		if suffix, found := strings.CutPrefix(s(m[k]), draftTestAlgorithm+":"); found {
			m[k] = w.DigestName + ":" + suffix
		}
	}
	switch check["type"] {
	case "wwap.close":
		project(check, "acceptance_digest")
	case "wwap.acceptance":
		project(check, "quote_digest")
	case "wwap.answer", "wwap.receipt", "wwap.operation":
		for _, field := range []string{"acceptance_digest", "answer_digest", "receipt_digest", "previous"} {
			project(check, field)
		}
	case "wwap.identity":
		project(check, "previous")
		next, _ := check["next"].(M)
		project(next, "keys_digest")
	default:
		return nil, err
	}
	checked, err := w.CheckRecord(check, typ)
	if err != nil {
		return nil, err
	}
	return w.Trusted(raw, checked.Type, must(w.RecordDigest(obj)))
}
