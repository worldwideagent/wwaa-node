package mesh

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// FilePieces cuts a file into its pieces (MSH-005). A file of up to 262,144 bytes
// is one piece.
func FilePieces(b []byte) [][]byte {
	var out [][]byte
	for len(b) > wwap.PieceBytes {
		out = append(out, b[:wwap.PieceBytes])
		b = b[wwap.PieceBytes:]
	}
	return append(out, b)
}

// File is what a reader needs to know of a file. Root, Count and Size come from a
// record that the publisher signed, or from one holder (MSH-005).
type File struct {
	Name, Root  string
	Count, Size uint64
}

// FileOf describes a file of at least 1 byte.
func FileOf(b []byte) (File, [][]byte) {
	pieces := FilePieces(b)
	return File{Name: wwap.RawDigest(b), Root: Root(pieceNames(pieces)), Count: uint64(len(pieces)), Size: uint64(len(b))}, pieces
}

func pieceNames(pieces [][]byte) []string {
	names := make([]string, len(pieces))
	for i, p := range pieces {
		names[i] = wwap.RawDigest(p)
	}
	return names
}

// PieceSize is the number of bytes of one piece.
func (f File) PieceSize(index uint64) uint64 {
	if index+1 == f.Count {
		return f.Size - index*wwap.PieceBytes
	}
	return wwap.PieceBytes
}

// CheckPiece checks one piece alone, with the tiles of its path.
func (f File) CheckPiece(index uint64, piece, tiles []byte) error {
	if index >= f.Count {
		return wwap.Refuse(wwap.BindingMismatch, "the file has %d pieces", f.Count)
	}
	if uint64(len(piece)) != f.PieceSize(index) {
		return wwap.Refuse(wwap.BindingMismatch, "piece %d has %d bytes", index, len(piece))
	}
	return CheckPath(wwap.RawDigest(piece), index, f.Count, tiles, f.Root)
}

// CheckWhole checks the digest of the whole file at the end. When it does not
// match, the reader drops root, count and size and uses none of the identities
// that announced them for this file any more.
func (f File) CheckWhole(b []byte) error {
	if uint64(len(b)) != f.Size || wwap.RawDigest(b) != f.Name {
		return wwap.Refuse(wwap.BindingMismatch, "the file does not match its name")
	}
	return nil
}

// Copy is what one holder announces about a file.
type Copy struct {
	Holder   string
	Of       File
	From, To uint64
}

// CopyOf reads a wwap.held record of the kind file.
func CopyOf(r *wwap.Record) Copy {
	n := func(k string) uint64 { v, _ := strconv.ParseUint(r.Str(k), 10, 64); return v }
	name, _ := r.Map("of")["name"].(string)
	return Copy{Holder: r.Str("issuer"), Of: File{Name: name, Root: r.Str("root"), Count: n("count"), Size: n("size")}, From: n("from"), To: n("to")}
}

// SameFile keeps the copies whose holders state the same root, count and size as
// the first of them, because pieces of holders that differ are never mixed
// (MSH-005). bad holds the identities that announced a wrong file before.
func SameFile(copies []Copy, bad []string) []Copy {
	var out []Copy
	for _, c := range copies {
		if !slices.Contains(bad, c.Holder) && (len(out) == 0 || c.Of == out[0].Of) {
			out = append(out, c)
		}
	}
	return out
}

// RarestFirst gives the pieces that are missing and that a holder has, the one with
// the fewest holders first, and equal ones in the order of the file (MSH-005).
func RarestFirst(copies []Copy, have func(uint64) bool, most int) []uint64 {
	if len(copies) == 0 {
		return nil
	}
	count := copies[0].Of.Count
	// Between two ends of ranges the number of holders does not change, so the work
	// depends on the number of copies and not on the size of the file.
	cuts := []uint64{0, count}
	for _, c := range copies {
		cuts = append(cuts, min(c.From, count), min(c.To, count))
	}
	slices.Sort(cuts)
	cuts = slices.Compact(cuts)
	type part struct {
		from, to uint64
		holders  int
	}
	var parts []part
	for i := 1; i < len(cuts); i++ {
		p := part{from: cuts[i-1], to: cuts[i]}
		for _, c := range copies {
			if c.From <= p.from && p.to <= c.To {
				p.holders++
			}
		}
		if p.holders > 0 {
			parts = append(parts, p)
		}
	}
	slices.SortStableFunc(parts, func(a, b part) int { return cmp.Compare(a.holders, b.holders) })
	var out []uint64
	for _, p := range parts {
		for i := p.from; i < p.to && len(out) < most; i++ {
			if !have(i) {
				out = append(out, i)
			}
		}
	}
	return out
}

// lowCopies: a keeper goes on until so many live holders have each part (MSH-043).
const lowCopies = 3

// PartToKeep is the part of a file that a new keeper SHOULD take: the pieces with
// the fewest live holders, at most `most` in one run, while they have fewer than 3.
// groups counts the address groups of the holders of one piece, because three
// copies in one network are one copy.
func PartToKeep(copies []Copy, group func(holder string) string, count, most uint64) (from, to uint64, ok bool) {
	best := lowCopies
	cuts := []uint64{0, count}
	for _, c := range copies {
		cuts = append(cuts, min(c.From, count), min(c.To, count))
	}
	slices.Sort(cuts)
	cuts = slices.Compact(cuts)
	for i := 1; i < len(cuts); i++ {
		groups := map[string]bool{}
		for _, c := range copies {
			if c.From <= cuts[i-1] && cuts[i] <= c.To {
				groups[group(c.Holder)] = true
			}
		}
		if len(groups) < best {
			best, from, to, ok = len(groups), cuts[i-1], min(cuts[i], cuts[i-1]+most), true
		}
	}
	return from, to, ok
}
