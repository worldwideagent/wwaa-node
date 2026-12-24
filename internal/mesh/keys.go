package mesh

import (
	"crypto/sha3"
	"slices"
	"strings"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// ListKey is one of the names under which a record can be looked up (MSH-002).
type ListKey struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Key is the point of the key space.
func (k ListKey) Key() Key { return KeyOf(k.Kind, k.Value) }

// KeyOf is the first 64 bytes of SHAKE256 over the algorithm, the label, the kind
// and the value (MSH-002).
func KeyOf(kind, value string) Key {
	h := sha3.NewSHAKE256()
	h.Write([]byte(strings.Join([]string{wwap.DigestName, "wwap.key/1", kind, value}, "\x00")))
	var k Key
	h.Read(k[:])
	return k
}

// maxWitnessKeys: a witness with more subjects is not listed (MSH-014).
const maxWitnessKeys = 16

// KeysOf gives the keys under which a record is listed, each once (MSH-002). A
// record without a key cannot be looked up. A parcel has its key only at a mailbox,
// so the caller has to know whether this node is one.
func KeysOf(r *wwap.Record) []ListKey {
	var keys []ListKey
	add := func(kind, value string) {
		if k := (ListKey{kind, value}); value != "" && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	switch r.Type {
	case "wwap.identity":
		add("id", IdentityOf(r))
	case "wwap.delegation", "wwap.revocation":
		add("id", r.Str("identity"))
	case "wwap.node", "wwap.listing", "wwap.feed", "wwap.notice", "wwap.sealing-key":
		add("id", r.Str("issuer"))
	}
	switch r.Type {
	case "wwap.node":
		for _, role := range r.Arr("roles") {
			t := "/wwap/" + role.(string)
			if strings.Count(t, "/") == 2 && CheckTopic(t) == nil { // a URI is no component of MSH-011
				add("topic", t)
			}
		}
	case "wwap.listing":
		for _, t := range r.Arr("topics") {
			for _, p := range prefixes(t.(string)) {
				add("topic", p)
			}
		}
	case "wwap.held":
		of := r.Map("of")
		name, _ := of["name"].(string)
		if name == "" {
			name = r.Str("root")
		}
		add("object", name)
	case "wwap.notice":
		add("object", r.Str("subject"))
	case "wwap.witness":
		if len(r.Arr("subjects")) <= maxWitnessKeys {
			for _, s := range r.Arr("subjects") {
				add("object", s.(string))
			}
		}
	case "wwap.checkpoint", "wwap.cosign", "wwap.book", "wwap.turn":
		add("object", bookOf(r))
	case "wwap.parcel":
		add("to", r.Str("to"))
	}
	return keys
}

// KeysDropped gives the keys of earlier that current no longer has, in their
// original order. MSH-035 keeps reading them back until the earlier revision ends.
func KeysDropped(earlier, current *wwap.Record) []ListKey {
	now := KeysOf(current)
	var out []ListKey
	for _, k := range KeysOf(earlier) {
		if !slices.Contains(now, k) {
			out = append(out, k)
		}
	}
	return out
}

// bookOf is the name of the book of a record. The first wwap.book record is that name.
func bookOf(r *wwap.Record) string {
	if b := r.Str("book"); b != "" || r.Type != "wwap.book" {
		return b
	}
	return r.Digest()
}

// KeysOfConsent gives the key of a wwap.book-consent, which does not contain the name
// of its book. The holder knows it from the wwap.book record that it accepts.
func KeysOfConsent(book string) []ListKey { return []ListKey{{"object", book}} }

// prefixes gives every prefix of 2 or more components of a topic, shortest first. They
// share the memory of the topic.
func prefixes(topic string) []string {
	var out []string
	for i, n := 1, 1; i <= len(topic); i++ {
		if i == len(topic) || topic[i] == '/' {
			if n++; n > 2 {
				out = append(out, topic[:i])
			}
		}
	}
	return out
}

// IdentityOf is the name of the identity that an identity record belongs to.
func IdentityOf(r *wwap.Record) string {
	if r.Str("sequence") == "0" {
		return r.Digest()
	}
	return r.Str("identity")
}

// CheckTopic is the form of MSH-011 for a topic that a person typed.
func CheckTopic(t string) error {
	parts := strings.Split(t, "/")
	if len(parts) < 3 || len(parts) > 9 || parts[0] != "" {
		return wwap.Refuse(wwap.Malformed, "a topic has 2 to 8 components, each after a solidus")
	}
	for _, c := range parts[1:] {
		if len(c) < 1 || len(c) > 63 || strings.Trim(c, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" || c[0] == '-' || c[len(c)-1] == '-' {
			return wwap.Refuse(wwap.Malformed, "%.70q is not a component of a topic", c)
		}
	}
	return nil
}

// --- names (MSH-001) ---

// CheckName tells whether bytes that were fetched have this name (MSH-001). The
// name is that of a record when the bytes are C(record), and otherwise the
// raw-bytes digest.
func CheckName(name string, b []byte) error {
	if err := wwap.CheckDigestText(name); err != nil {
		return err
	}
	if len(b) == 0 {
		return wwap.Refuse(wwap.Malformed, "an object has at least 1 byte")
	}
	if len(b) > wwap.PieceBytes {
		return wwap.Refuse(wwap.TooLarge, "an object of %d bytes", len(b))
	}
	if wwap.RawDigest(b) == name {
		return nil
	}
	if n, ok := recordName(b); ok && n == name {
		return nil
	}
	return wwap.Refuse(wwap.BindingMismatch, "the bytes have another name")
}

// recordName is the record digest of bytes that are exactly C(record).
func recordName(b []byte) (string, bool) {
	v, err := wwap.ParseStrict(b)
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return "", false
	}
	c, err := wwap.Canonical(m)
	if err != nil || string(c) != string(b) {
		return "", false
	}
	n, err := wwap.RecordDigest(m)
	return n, err == nil
}
