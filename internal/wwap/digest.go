package wwap

import (
	"crypto/sha3"
	"encoding/hex"
	"strconv"
	"strings"
)

// DigestName is the one digest algorithm for new records.
const DigestName = "shake256-512"

// SignedBytes is P of WIR-011 for the label "type/version" that the verifier expects.
func SignedBytes(label string, obj map[string]any) ([]byte, error) {
	m := make(map[string]any, len(obj))
	for k, v := range obj {
		if k != "signatures" {
			m[k] = v
		}
	}
	c, err := Canonical(m)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(label), 0), c...), nil
}

// DigestP is the digest of WIR-012 over P.
func DigestP(p []byte) string {
	h := sha3.NewSHAKE256()
	h.Write([]byte(DigestName))
	h.Write([]byte{0})
	h.Write(p)
	out := make([]byte, 64)
	h.Read(out)
	return DigestName + ":" + hex.EncodeToString(out)
}

// RawDigest is the digest of raw bytes, label "wwap.raw/1".
func RawDigest(b []byte) string {
	return DigestP(append([]byte("wwap.raw/1\x00"), b...))
}

// RecordDigest is the digest of a record under its own type and version.
func RecordDigest(obj map[string]any) (string, error) {
	t, _ := obj["type"].(string)
	v, ok := obj["version"].(int64)
	if t == "" || !ok {
		return "", fail(Malformed, "record without type and version")
	}
	p, err := SignedBytes(t+"/"+strconv.FormatInt(v, 10), obj)
	if err != nil {
		return "", err
	}
	return DigestP(p), nil
}

// CheckDigestText is WIR-013: an algorithm that is not implemented is
// UNSUPPORTED_SUITE, a wrong form of a known one is MALFORMED.
func CheckDigestText(s string) error {
	name, h, ok := strings.Cut(s, ":")
	if !ok {
		return fail(Malformed, "digest without an algorithm name")
	}
	if name != DigestName {
		return fail(UnsupportedSuite, "digest algorithm %s", name)
	}
	if len(h) != 128 || strings.Trim(h, "0123456789abcdef") != "" {
		return fail(Malformed, "%s needs 128 lowercase hexadecimal characters", name)
	}
	return nil
}

// KeyID is WIR-015.
func KeyID(suite string, publicKey []byte) string {
	b := append(append([]byte(suite), 0), publicKey...)
	return "k" + strings.TrimPrefix(RawDigest(b), DigestName+":")[:32]
}

// KeySetDigest is keys_digest of WIR-018.
func KeySetDigest(keys []any, threshold int64) (string, error) {
	return RecordDigest(map[string]any{"type": "wwap.key-set", "version": int64(1), "keys": keys, "threshold": threshold})
}
