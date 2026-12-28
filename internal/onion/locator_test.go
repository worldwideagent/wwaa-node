package onion

import (
	"encoding/base32"
	"errors"
	"strings"
	"testing"
)

const (
	testOnion = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"
	testURL   = "https://" + testOnion
)

func TestParseValid(t *testing.T) {
	longPath := "/" + strings.Repeat("a", AddressLimit-len(testURL)-1)
	tests := []struct {
		name    string
		address string
		port    uint16
		path    string
	}{
		{"default port", testURL, 443, ""},
		{"port one", testURL + ":1", 1, ""},
		{"largest port", testURL + ":65535", 65535, ""},
		{"path", testURL + ":443/mesh/node", 443, "/mesh/node"},
		{"escaped path", testURL + "/mesh%20node", 443, "/mesh%20node"},
		{"address length limit", testURL + longPath, 443, longPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loc, err := Parse(tt.address)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if loc.Address != tt.address || loc.Host != testOnion || loc.Port != tt.port || loc.Path != tt.path {
				t.Fatalf("unexpected locator: %+v", loc)
			}
			if len(loc.PublicKey) != 32 {
				t.Fatalf("public key length %d", len(loc.PublicKey))
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(testOnion[:56]))
	if err != nil {
		t.Fatal(err)
	}
	decoded[34] = 2
	version2 := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(decoded)) + ".onion"
	badChecksum := []byte(testURL)
	if badChecksum[8] == 'a' {
		badChecksum[8] = 'b'
	} else {
		badChecksum[8] = 'a'
	}
	tests := []struct {
		name    string
		address string
	}{
		{"empty", ""},
		{"too long", testURL + "/" + strings.Repeat("a", AddressLimit-len(testURL))},
		{"uppercase scheme", "HTTPS://" + testOnion},
		{"http", "http://" + testOnion},
		{"uppercase host", testURL[:8] + strings.ToUpper(testOnion)},
		{"short onion", "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"},
		{"long onion", "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"},
		{"version two form", "https://aaaaaaaaaaaaaaaa.onion"},
		{"wrong version byte", "https://" + version2},
		{"wrong checksum", string(badChecksum)},
		{"user part", "https://user@" + testOnion},
		{"query", testURL + "/mesh?x=1"},
		{"empty query", testURL + "/mesh?"},
		{"fragment", testURL + "/mesh#part"},
		{"trailing slash", testURL + "/mesh/"},
		{"space", testURL + "/mesh node"},
		{"non ASCII", testURL + "/mæsh"},
		{"zero port", testURL + ":0"},
		{"port beyond limit", testURL + ":65536"},
		{"empty port", testURL + ":"},
		{"nonnumeric port", testURL + ":https"},
		{"clearnet host", "https://example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(tt.address); !errors.Is(err, ErrInvalidAddress) {
				t.Fatalf("Parse(%q) error = %v", tt.address, err)
			}
		})
	}
}
