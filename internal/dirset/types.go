package dirset

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	DigestSize    = 64
	TileFanout    = 16
	MaxRegionBits = mesh.KeyBits
	DigestPrefix  = wwap.DigestName + ":"
)

var (
	ErrDisabled         = errors.New("dirset: directory is off")
	ErrMalformed        = errors.New("dirset: MALFORMED")
	ErrBindingMismatch  = errors.New("dirset: BINDING_MISMATCH")
	ErrNotCurrent       = errors.New("dirset: NOT_CURRENT")
	ErrNotWanted        = errors.New("dirset: NOT_WANTED")
	ErrTooLarge         = errors.New("dirset: TOO_LARGE")
	ErrTooManyNames     = errors.New("dirset: BUSY (too many names)")
	ErrHeadTooSoon      = errors.New("dirset: head signed too recently")
	ErrHeadBlocked      = errors.New("dirset: head signing blocked")
	ErrSecondWriter     = errors.New("dirset: second writer detected")
	ErrInvalidSignature = errors.New("dirset: SIGNATURE_INVALID")
	ErrRecordRejected   = errors.New("dirset: record check failed")
	ErrSnapshotExpired  = errors.New("dirset: snapshot expired or unknown")
)

// Outcome is the typed result of a directory audit. It records verifiable
// conduct and never asserts intent or global nonexistence.
type Outcome string

const (
	OutcomeBrokenPromise Outcome = "broken_promise"
	OutcomeEquivocation  Outcome = "equivocation"
	OutcomeInconclusive  Outcome = "inconclusive"
)

// Digest is a 64-byte SHAKE256-512 digest matching mesh.Key (MSH-001, MSH-004).
type Digest [DigestSize]byte

// EmptyRoot is the MSH-004 root of an empty list: raw("").
var EmptyRoot = mustParseDigest(wwap.RawDigest(nil))

// RawDigest computes the WWAP raw-bytes digest via internal/wwap.RawDigest.
func RawDigest(parts ...[]byte) Digest {
	if len(parts) == 0 {
		return EmptyRoot
	}
	buf := parts[0]
	if len(parts) > 1 {
		buf = bytes.Join(parts, nil)
	}
	if len(buf) == 0 {
		return EmptyRoot
	}
	return mustParseDigest(wwap.RawDigest(buf))
}

func mustParseDigest(s string) Digest {
	d, err := ParseDigest(s)
	if err != nil {
		panic("dirset: invalid internal digest: " + s)
	}
	return d
}

func (d Digest) String() string           { return DigestPrefix + hex.EncodeToString(d[:]) }
func (d Digest) Compare(other Digest) int { return bytes.Compare(d[:], other[:]) }

// ParseDigest parses a strict "shake256-512:<128 lowercase hex>" digest string.
func ParseDigest(s string) (Digest, error) {
	var d Digest
	if err := wwap.CheckDigestText(s); err != nil {
		return d, ErrMalformed
	}
	if _, err := hex.Decode(d[:], []byte(s[len(DigestPrefix):])); err != nil {
		return d, ErrMalformed
	}
	return d, nil
}

// Region aliases internal/mesh.Region (MSH-003).
type Region = mesh.Region

// WholeSpace is the MSH-003 region "/0".
var WholeSpace = mesh.Region{Bits: 0}

func ParseRegion(s string) (Region, error) {
	r, err := mesh.ParseRegion(s)
	if err != nil {
		return Region{}, ErrMalformed
	}
	return r, nil
}

func RegionContains(r Region, d Digest) bool {
	return r.Bits >= 0 && r.Bits <= MaxRegionBits && r.Contains(mesh.OfKey(mesh.Key(d)))
}

// Split16 cuts a nibble-aligned MSH-003 region into its 16 child regions (Bits + 4).
func Split16(r Region) ([16]Region, error) {
	var out [16]Region
	if r.Bits < 0 || r.Bits%4 != 0 || r.Bits+4 > MaxRegionBits {
		return out, ErrMalformed
	}
	nibIdx := r.Bits / 4
	for nib := range 16 {
		c := r
		c.Bits = r.Bits + 4
		if nibIdx%2 == 0 {
			c.Head[nibIdx/2] = (c.Head[nibIdx/2] & 0x0f) | byte(nib<<4)
		} else {
			c.Head[nibIdx/2] = (c.Head[nibIdx/2] & 0xf0) | byte(nib)
		}
		out[nib] = c
	}
	return out, nil
}

func digestStrings(names []Digest) []string {
	out := make([]string, len(names))
	for i, d := range names {
		out[i] = d.String()
	}
	return out
}

// TreeRoot computes the MSH-004 root via internal/mesh.Root.
func TreeRoot(names []Digest) Digest {
	if len(names) == 0 {
		return EmptyRoot
	}
	return mustParseDigest(mesh.Root(digestStrings(names)))
}

// BuildPath constructs bottom-first MSH-004 tiles for index via internal/mesh.Path.
func BuildPath(names []Digest, index uint64) ([]byte, error) {
	if index >= uint64(len(names)) {
		return nil, ErrBindingMismatch
	}
	if tiles := mesh.Path(digestStrings(names), index); tiles != nil {
		return tiles, nil
	}
	return nil, ErrBindingMismatch
}

// CheckPath verifies an MSH-004 path via internal/mesh.CheckPath.
func CheckPath(name Digest, index, count uint64, tiles []byte, root Digest) error {
	if count == 0 || index >= count || mesh.CheckPath(name.String(), index, count, tiles, root.String()) != nil {
		return ErrBindingMismatch
	}
	return nil
}

// Slot identifies a listing slot (issuer, listing_id) per MSH-006.
type Slot struct {
	Issuer    string `json:"issuer"`
	ListingID string `json:"listing_id"`
}

func validField(s string) bool { return len(s) > 0 && len(s) <= MaxSlotFieldLen && utf8.ValidString(s) }

func (s Slot) Validate() error {
	if !validField(s.Issuer) || !validField(s.ListingID) {
		return ErrMalformed
	}
	return nil
}

// Hash returns slot_hash = H(C([issuer, listing_id])) (64 bytes).
func (s Slot) Hash() (Digest, error) {
	if err := s.Validate(); err != nil {
		return Digest{}, err
	}
	b, err := wwap.Canonical([]any{s.Issuer, s.ListingID})
	if err != nil {
		return Digest{}, err
	}
	return RawDigest(b), nil
}

// EntryLeaf computes leaf = H(slot_hash || record_name) (64 bytes).
func EntryLeaf(slotHash, recordName Digest) Digest {
	var entry [DigestSize * 2]byte
	copy(entry[:DigestSize], slotHash[:])
	copy(entry[DigestSize:], recordName[:])
	return RawDigest(entry[:])
}

// ValidateTopic enforces MSH-011 topic syntax and rejects reserved /wwap/ topics.
func ValidateTopic(topic string) error {
	if strings.HasPrefix(topic, "/wwap/") || topic == "/wwap" || mesh.CheckTopic(topic) != nil {
		return ErrMalformed
	}
	return nil
}

// TopicMatches reports whether listingTopic matches filterTopic component by component (MSH-011).
func TopicMatches(listingTopic, filterTopic string) bool {
	return listingTopic == filterTopic || strings.HasPrefix(listingTopic, filterTopic+"/")
}
