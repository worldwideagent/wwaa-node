package onion

import (
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"strings"
	"testing"
)

// TestReviewParseRejectsVersion2WithValidChecksum constructs a 56-character base32
// address with version byte 2 and a matching SHA3-256 checksum for version 2, so the
// version check (decoded[34] != 3) is tested independently of the checksum check.
func TestReviewParseRejectsVersion2WithValidChecksum(t *testing.T) {
	var pub [32]byte
	for i := range pub {
		pub[i] = byte(i + 7)
	}
	const badVersion byte = 2
	in := make([]byte, 0, len(".onion checksum")+32+1)
	in = append(in, ".onion checksum"...)
	in = append(in, pub[:]...)
	in = append(in, badVersion)
	sum := sha3.Sum256(in)
	raw := make([]byte, 0, 35)
	raw = append(raw, pub[:]...)
	raw = append(raw, sum[0], sum[1], badVersion)
	host := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)) + ".onion"
	if _, err := Parse("https://" + host); !errors.Is(err, ErrInvalidAddress) {
		t.Fatalf("Parse(valid-checksum v2 %q) = %v, want ErrInvalidAddress", host, err)
	}
}
