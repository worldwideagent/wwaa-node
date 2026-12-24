package mesh

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// tileNames is the number of names in a full tile (MSH-004).
const tileNames = 16

// nameBytes is the size of one digest inside a tile.
const nameBytes = 64

// Root is the root over a list of names (MSH-004). It is "" when a name is no
// digest of the one algorithm that this program knows.
func Root(names []string) string {
	level, err := digests(names)
	if err != nil {
		return ""
	}
	if len(level) == 0 {
		return wwap.RawDigest(nil)
	}
	for {
		level = tileDigests(level)
		if len(level) == nameBytes {
			return textOf(level)
		}
	}
}

// Path gives the tiles from the name at index up to the root, bottom first. It
// is nil when there is no such position.
func Path(names []string, index uint64) []byte {
	level, err := digests(names)
	if err != nil || index >= uint64(len(names)) {
		return nil
	}
	var out []byte
	for {
		index /= tileNames
		from := index * tileNames * nameBytes
		out = append(out, level[from:min(from+tileNames*nameBytes, uint64(len(level)))]...)
		level = tileDigests(level)
		if len(level) == nameBytes {
			return out
		}
	}
}

// CheckPath is check_path of MSH-004. The depth comes from count alone.
func CheckPath(name string, index, count uint64, tiles []byte, root string) error {
	_, err := walkPath(name, index, count, tiles, root)
	return err
}

// EarlierRoot is earlier_root of MSH-004: the root over the first old names of
// a longer list. tiles is the path of position old-1 in the longer list. It is
// checked against the root of that list first, and needed for old > 0 only.
func EarlierRoot(old, count uint64, tiles []byte, root string) (string, error) {
	if old > count {
		return "", netMismatch("%d names are more than the %d of the longer list", old, count)
	}
	if old == 0 {
		return wwap.RawDigest(nil), nil
	}
	first, err := tileAt(tiles, (old-1)/tileNames, count)
	if err != nil {
		return "", err
	}
	place := (old - 1) % tileNames * nameBytes
	path, err := walkPath(textOf(first[place:place+nameBytes]), old-1, count, tiles, root)
	if err != nil {
		return "", err
	}
	var carry string
	for level, n := 0, old; ; level++ {
		group := (n - 1) / tileNames
		names := bytes.Clone(path[level][:(n-tileNames*group)*nameBytes])
		if carry != "" {
			last, err := digestBytes(carry)
			if err != nil {
				return "", err
			}
			copy(names[len(names)-nameBytes:], last)
		}
		carry = wwap.RawDigest(names)
		if group == 0 {
			return carry, nil
		}
		n = group + 1
	}
}

// Continues is the last sentence of MSH-004: the longer list continues the
// shorter one when its earlier root is the root of the shorter one.
func Continues(old uint64, oldRoot string, count uint64, tiles []byte, root string) error {
	have, err := EarlierRoot(old, count, tiles, root)
	if err != nil {
		return err
	}
	if have != oldRoot {
		return netMismatch("the longer list does not continue the shorter one")
	}
	return nil
}

// walkPath checks a path and returns its tiles, bottom first.
func walkPath(name string, index, count uint64, tiles []byte, root string) ([][]byte, error) {
	if index >= count {
		return nil, netMismatch("position %d in a list of %d", index, count)
	}
	var path [][]byte
	for {
		group, place := index/tileNames, index%tileNames
		tile, err := tileAt(tiles, group, count)
		if err != nil {
			return nil, err
		}
		tiles = tiles[len(tile):]
		if textOf(tile[place*nameBytes:(place+1)*nameBytes]) != name {
			return nil, netMismatch("the tile does not hold the name at its place")
		}
		path = append(path, tile)
		name, index, count = wwap.RawDigest(tile), group, tilesFor(count)
		if count == 1 {
			break
		}
	}
	if len(tiles) != 0 || name != root {
		return nil, netMismatch("the path does not lead to the root")
	}
	return path, nil
}

// tileAt cuts the tile of a group from the front of tiles.
func tileAt(tiles []byte, group, count uint64) ([]byte, error) {
	size := min(tileNames, count-tileNames*group) * nameBytes
	if uint64(len(tiles)) < size {
		return nil, netMismatch("the path is too short")
	}
	return tiles[:size], nil
}

// tilesFor is the number of tiles over count names, without an overflow.
func tilesFor(count uint64) uint64 {
	if count%tileNames == 0 {
		return count / tileNames
	}
	return count/tileNames + 1
}

// tileDigests is one level up: the joined digests of the tiles of level.
func tileDigests(level []byte) []byte {
	var up []byte
	for from := 0; from < len(level); from += tileNames * nameBytes {
		d, _ := digestBytes(wwap.RawDigest(level[from:min(from+tileNames*nameBytes, len(level))]))
		up = append(up, d...)
	}
	return up
}

// digests joins the 64 bytes of each name.
func digests(names []string) ([]byte, error) {
	out := make([]byte, 0, len(names)*nameBytes)
	for _, name := range names {
		d, err := digestBytes(name)
		if err != nil {
			return nil, err
		}
		out = append(out, d...)
	}
	return out, nil
}

func digestBytes(name string) ([]byte, error) {
	if err := wwap.CheckDigestText(name); err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimPrefix(name, wwap.DigestName+":"))
}

func textOf(digest []byte) string {
	return wwap.DigestName + ":" + hex.EncodeToString(digest)
}

func netMismatch(format string, a ...any) error {
	return &wwap.Error{Code: wwap.BindingMismatch, Msg: fmt.Sprintf(format, a...)}
}

func netMalformed(format string, a ...any) error {
	return &wwap.Error{Code: wwap.Malformed, Msg: fmt.Sprintf(format, a...)}
}
