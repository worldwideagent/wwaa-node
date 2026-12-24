package mesh

import (
	"bytes"
	"cmp"
	"slices"
	"sort"
)

// listing is one key with the records under it, for each type in the order of
// arrival.
type listing struct {
	key   Key
	at    ListKey
	types []typeList
}

type typeList struct {
	name  string
	items []*item
}

func (l *listing) of(recordType string) []*item {
	for i := range l.types {
		if l.types[i].name == recordType {
			return l.types[i].items
		}
	}
	return nil
}

func (l *listing) add(it *item, atEnd bool) {
	for i := range l.types {
		if t := &l.types[i]; t.name == it.Type {
			t.items = insertByPos(t.items, it, atEnd)
			return
		}
	}
	l.types = append(l.types, typeList{it.Type, []*item{it}})
}

func (l *listing) remove(it *item) {
	for i := range l.types {
		t := &l.types[i]
		if t.name != it.Type {
			continue
		}
		if j := slices.Index(t.items, it); j >= 0 {
			t.items = slices.Delete(t.items, j, j+1)
		}
		if len(t.items) == 0 {
			l.types = slices.Delete(l.types, i, i+1)
		}
		return
	}
}

func sortByPos(list []*item) {
	slices.SortFunc(list, func(a, b *item) int { return cmp.Compare(a.Pos, b.Pos) })
}

// insertByPos keeps a list in the order of arrival. New records come last, and all
// do while the file is read, because the list is sorted after that.
func insertByPos(list []*item, it *item, atEnd bool) []*item {
	if atEnd {
		return append(list, it)
	}
	i := len(list)
	for i > 0 && list[i-1].Pos > it.Pos {
		i--
	}
	return slices.Insert(list, i, it)
}

// keyIndex holds the listings sorted by key. It is a list of short sorted lists,
// so an insertion moves a few hundred pointers and never the whole index.
type keyIndex struct {
	exact  map[Key]*listing
	chunks [][]*listing
}

const chunkMax = 512

func newKeyIndex() *keyIndex { return &keyIndex{exact: map[Key]*listing{}} }

func (x *keyIndex) get(k Key) *listing { return x.exact[k] }

func compareKey(l *listing, k Key) int { return bytes.Compare(l.key[:], k[:]) }

// chunkOf is the number of the chunk in which a key stands or would stand.
func (x *keyIndex) chunkOf(k Key) int {
	i := sort.Search(len(x.chunks), func(i int) bool { return compareKey(x.chunks[i][0], k) > 0 })
	return max(i-1, 0)
}

// ensure gives the listing of a key and makes it when it is new.
func (x *keyIndex) ensure(at ListKey) *listing {
	k := at.Key()
	if l := x.exact[k]; l != nil {
		return l
	}
	l := &listing{key: k, at: at}
	x.exact[k] = l
	if len(x.chunks) == 0 {
		x.chunks = [][]*listing{{l}}
		return l
	}
	c := x.chunkOf(k)
	i, _ := slices.BinarySearchFunc(x.chunks[c], k, compareKey)
	x.chunks[c] = slices.Insert(x.chunks[c], i, l)
	if n := len(x.chunks[c]); n > chunkMax {
		rest := slices.Clone(x.chunks[c][n/2:])
		x.chunks[c] = slices.Clip(x.chunks[c][:n/2])
		x.chunks = slices.Insert(x.chunks, c+1, rest)
	}
	return l
}

func (x *keyIndex) remove(l *listing) {
	delete(x.exact, l.key)
	c := x.chunkOf(l.key)
	if i, ok := slices.BinarySearchFunc(x.chunks[c], l.key, compareKey); ok {
		x.chunks[c] = slices.Delete(x.chunks[c], i, i+1)
	}
	if len(x.chunks[c]) == 0 {
		x.chunks = slices.Delete(x.chunks, c, c+1)
	}
}

// within calls f for the listings in a region in the order of their keys, until f
// says no.
func (x *keyIndex) within(r Region, f func(*listing) bool) {
	if r.Bits == KeyBits {
		if l := x.exact[r.Head]; l != nil {
			f(l)
		}
		return
	}
	if len(x.chunks) == 0 {
		return
	}
	c := x.chunkOf(r.Head)
	i, _ := slices.BinarySearchFunc(x.chunks[c], r.Head, compareKey)
	for ; c < len(x.chunks); c, i = c+1, 0 {
		for ; i < len(x.chunks[c]); i++ {
			if l := x.chunks[c][i]; !r.Contains(OfKey(l.key)) || !f(l) {
				return
			}
		}
	}
}

// few tells whether a region holds at most n listings.
func (x *keyIndex) few(r Region, n int) bool {
	left := n
	x.within(r, func(*listing) bool { left--; return left >= 0 })
	return left >= 0
}
