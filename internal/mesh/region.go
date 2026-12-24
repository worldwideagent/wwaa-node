package mesh

import (
	"encoding/hex"
	"math/bits"
	"strconv"
	"strings"
)

// Key is a point of the key space (MSH-002).
type Key = [64]byte

// KeyBits is the length of a key.
const KeyBits = 512

// Region is all keys that begin with the same bits (MSH-003). The bits of Head
// after the first Bits are zero, so two equal regions are equal with ==.
type Region struct {
	Bits int
	Head Key
}

// ParseRegion reads `<hex>/<bits>`. Every other form is MALFORMED.
func ParseRegion(s string) (Region, error) {
	digits, count, ok := strings.Cut(s, "/")
	n, err := strconv.Atoi(count)
	if !ok || err != nil || n < 0 || n > KeyBits || strconv.Itoa(n) != count {
		return Region{}, netMalformed("a region ends with a solidus and 0 to 512")
	}
	if len(digits) != (n+3)/4 || strings.Trim(digits, "0123456789abcdef") != "" {
		return Region{}, netMalformed("%d bits need %d lowercase hexadecimal digits", n, (n+3)/4)
	}
	if len(digits)%2 == 1 {
		digits += "0"
	}
	var head Key
	if _, err := hex.Decode(head[:], []byte(digits)); err != nil {
		return Region{}, netMalformed("a region has hexadecimal digits")
	}
	r := Region{n, head}
	if r != OfKey(head).First(n) {
		return Region{}, netMalformed("the unused bits of a region are zero")
	}
	return r, nil
}

// String is the form of MSH-003.
func (r Region) String() string {
	return hex.EncodeToString(r.Head[:])[:(r.Bits+3)/4] + "/" + strconv.Itoa(r.Bits)
}

// MarshalText and UnmarshalText give a region its text form in JSON.
func (r Region) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

func (r *Region) UnmarshalText(b []byte) (err error) {
	*r, err = ParseRegion(string(b))
	return err
}

// OfKey is the region of 512 bits that is one key.
func OfKey(k Key) Region { return Region{KeyBits, k} }

// First is the region of the first n bits of r, or r when it has fewer.
func (r Region) First(n int) Region {
	if n >= r.Bits {
		return r
	}
	n = max(n, 0)
	var head Key
	copy(head[:], r.Head[:n/8])
	if n%8 != 0 {
		head[n/8] = r.Head[n/8] &^ (0xff >> (n % 8))
	}
	return Region{n, head}
}

// Contains tells whether all keys of o lie in r.
func (r Region) Contains(o Region) bool { return Shared(r, o) == r.Bits }

// Shared is the number of leading bits on which two regions agree, at most the
// bits of the wider one (MSH-003).
func Shared(a, b Region) int {
	most := min(a.Bits, b.Bits)
	for i := 0; i*8 < most; i++ {
		if x := a.Head[i] ^ b.Head[i]; x != 0 {
			return min(most, i*8+bits.LeadingZeros8(x))
		}
	}
	return most
}

// Neighbour is N(i) of MSH-032: the first i bits of r and the opposite bit
// after them. i is from 0 to Bits-1.
func (r Region) Neighbour(i int) Region {
	n := r.First(i + 1)
	n.Head[i/8] ^= 0x80 >> (i % 8)
	return n
}

// half is one of the two regions with one bit more than r.
func (r Region) half(one bool) Region {
	h := Region{r.Bits + 1, r.Head}
	if one {
		h.Head[r.Bits/8] |= 0x80 >> (r.Bits % 8)
	}
	return h
}
