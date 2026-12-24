package mesh

import (
	"slices"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// mostSignatures is the limit of WIR-014.
const mostSignatures = 16

// signatureKeys lists the keys of the signatures in a copy.
func signatureKeys(r *wwap.Record) []string {
	var out []string
	for _, s := range r.Arr("signatures") {
		out = append(out, s.(map[string]any)["key_id"].(string))
	}
	return out
}

// brings tells whether a copy has a signature by a key that is not in keys.
func brings(r *wwap.Record, keys []string) bool {
	return slices.ContainsFunc(signatureKeys(r), func(k string) bool { return !slices.Contains(keys, k) })
}

// JoinCopies puts the signatures of two copies of one record together (MSH-001).
// Both have been checked. The signatures of the first stay in front, and one key
// signs once. It gives nil when the second copy adds nothing. Copies of two different
// records are never joined.
func JoinCopies(held, other *wwap.Record) (*wwap.Record, error) {
	if held.Digest() != other.Digest() {
		return nil, wwap.Refuse(wwap.BindingMismatch, "these are copies of two records")
	}
	all, keys := slices.Clone(held.Arr("signatures")), signatureKeys(held)
	for i, k := range signatureKeys(other) {
		if len(all) == mostSignatures {
			break
		}
		if !slices.Contains(keys, k) {
			all, keys = append(all, other.Arr("signatures")[i]), append(keys, k)
		}
	}
	if len(all) == len(held.Arr("signatures")) {
		return nil, nil
	}
	joined := held.WithSignatures(all)
	if raw, err := wwap.Canonical(joined.Obj); err != nil || len(raw) > wwap.MaxRecordBytes {
		return nil, nil
	}
	return joined, nil
}
