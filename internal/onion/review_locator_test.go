package onion

import (
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"strings"
	"testing"
)

// TestReviewParseMutationAndEdgeCases covers parser rules that the original tests
// left unchecked (second checksum byte, bracketed hosts, control bytes, limits).
func TestReviewParseMutationAndEdgeCases(t *testing.T) {
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(testOnion[:56]))
	if err != nil {
		t.Fatal(err)
	}
	// Flip only the second checksum byte (decoded[33]); decoded[32] stays valid.
	badSecondChecksum := append([]byte(nil), decoded...)
	badSecondChecksum[33] ^= 0x01
	badSecondHost := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(badSecondChecksum)) + ".onion"

	// Build a synthetic valid v3 onion with a different public key and verify checksum computation.
	var pub [32]byte
	for i := range pub {
		pub[i] = byte(i + 1)
	}
	in := append([]byte(".onion checksum"), pub[:]...)
	in = append(in, 3)
	sum := sha3.Sum256(in)
	raw := append(append([]byte(nil), pub[:]...), sum[0], sum[1], 3)
	syntheticOnion := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)) + ".onion"

	loc, err := Parse("https://" + syntheticOnion + ":8443/a/b")
	if err != nil {
		t.Fatalf("Parse synthetic valid v3 onion: %v", err)
	}
	if loc.PublicKey != pub || loc.Port != 8443 || loc.Path != "/a/b" {
		t.Fatalf("unexpected parsed locator: %+v", loc)
	}

	invalid := []struct {
		name    string
		address string
	}{
		{"second checksum byte flipped", "https://" + badSecondHost},
		{"bracketed onion host", "https://[" + testOnion + "]"},
		{"bracketed onion with port", "https://[" + testOnion + "]:443"},
		{"uppercase onion suffix", "https://" + testOnion[:56] + ".ONION"},
		{"subdomain of onion", "https://sub." + testOnion},
		{"empty user part", "https://@" + testOnion},
		{"root slash path", testURL + "/"},
		{"percent encoded trailing slash", testURL + "/mesh%2f"},
		{"NUL byte", testURL + "/a\x00b"},
		{"DEL byte", testURL + "/a\x7fb"},
		{"newline", testURL + "/a\nb"},
		{"tab", testURL + "/a\tb"},
		{"negative port", testURL + ":-1"},
		{"double colon port", testURL + "::443"},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(tt.address); !errors.Is(err, ErrInvalidAddress) {
				t.Fatalf("Parse(%q) = %v, want ErrInvalidAddress", tt.address, err)
			}
		})
	}
}

// TestReviewParseRejectsEmptyFragment covers url.Parse leaving Fragment empty
// for a trailing '#'.
func TestReviewParseRejectsEmptyFragment(t *testing.T) {
	for _, address := range []string{testURL + "#", testURL + "/mesh#"} {
		if _, err := Parse(address); !errors.Is(err, ErrInvalidAddress) {
			t.Errorf("Parse(%q) accepted trailing '#' (err = %v); want ErrInvalidAddress", address, err)
		}
	}
}
