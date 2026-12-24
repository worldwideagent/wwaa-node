package carrier

import (
	"bytes"
	"maps"
	"slices"
	"strconv"
)

const (
	maxWireBytes = 64 * 1024
	maxDepth     = 16
	maxValues    = 4096
)

type bkind byte

const (
	bstring bkind = 's'
	bint    bkind = 'i'
	blist   bkind = 'l'
	bdict   bkind = 'd'
)

type bvalue struct {
	kind bkind
	str  []byte
	num  int64
	list []bvalue
	dict map[string]bvalue
}

func bstr(s []byte) bvalue { return bvalue{kind: bstring, str: s} }
func bnum(n int64) bvalue  { return bvalue{kind: bint, num: n} }

func parseBencode(data []byte) (bvalue, error) {
	if len(data) == 0 || len(data) > maxWireBytes {
		return bvalue{}, ErrMalformed
	}
	p := bparser{data: data, left: maxValues}
	v, err := p.value(0)
	if err != nil || p.at != len(data) {
		return bvalue{}, ErrMalformed
	}
	return v, nil
}

type bparser struct {
	data     []byte
	at, left int
}

func (p *bparser) value(depth int) (bvalue, error) {
	if depth > maxDepth || p.at >= len(p.data) || p.left == 0 {
		return bvalue{}, ErrMalformed
	}
	p.left--
	var v bvalue
	var err error
	switch c := p.data[p.at]; {
	case c >= '0' && c <= '9':
		v.kind = bstring
		v.str, err = p.string()
	case c == 'i':
		v.kind = bint
		v.num, err = p.integer()
	case c == 'l':
		v.kind = blist
		for p.at++; p.at < len(p.data) && p.data[p.at] != 'e'; {
			child, err := p.value(depth + 1)
			if err != nil {
				return bvalue{}, err
			}
			v.list = append(v.list, child)
		}
		if p.at >= len(p.data) {
			return bvalue{}, ErrMalformed
		}
		p.at++
	case c == 'd':
		v.kind, v.dict = bdict, make(map[string]bvalue)
		last := ""
		for p.at++; p.at < len(p.data) && p.data[p.at] != 'e'; {
			key, err := p.string()
			if err != nil || (len(v.dict) != 0 && bytes.Compare([]byte(last), key) >= 0) {
				return bvalue{}, ErrMalformed
			}
			last = string(key)
			child, err := p.value(depth + 1)
			if err != nil {
				return bvalue{}, err
			}
			v.dict[last] = child
		}
		if p.at >= len(p.data) {
			return bvalue{}, ErrMalformed
		}
		p.at++
	default:
		return bvalue{}, ErrMalformed
	}
	if err != nil {
		return bvalue{}, err
	}
	return v, nil
}

func (p *bparser) string() ([]byte, error) {
	start := p.at
	for p.at < len(p.data) && p.data[p.at] >= '0' && p.data[p.at] <= '9' {
		p.at++
	}
	if p.at == start || p.at >= len(p.data) || p.data[p.at] != ':' {
		return nil, ErrMalformed
	}
	digits := p.data[start:p.at]
	if len(digits) > 1 && digits[0] == '0' || len(digits) > 9 {
		return nil, ErrMalformed
	}
	n, err := strconv.ParseUint(string(digits), 10, 31)
	if err != nil || uint64(len(p.data)-p.at-1) < n {
		return nil, ErrMalformed
	}
	p.at++
	s := p.data[p.at : p.at+int(n)]
	p.at += int(n)
	return s, nil
}

func (p *bparser) integer() (int64, error) {
	p.at++
	start := p.at
	for p.at < len(p.data) && p.data[p.at] != 'e' {
		p.at++
	}
	if p.at >= len(p.data) || p.at == start || p.at-start > 20 {
		return 0, ErrMalformed
	}
	raw := p.data[start:p.at]
	p.at++
	if raw[0] == '-' && len(raw) == 1 || raw[0] == '0' && len(raw) > 1 || raw[0] == '-' && raw[1] == '0' {
		return 0, ErrMalformed
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != string(raw) {
		return 0, ErrMalformed
	}
	return n, nil
}

func encode(v bvalue) []byte {
	var out bytes.Buffer
	writeBvalue(&out, v)
	return out.Bytes()
}

func writeBvalue(out *bytes.Buffer, v bvalue) {
	switch v.kind {
	case bstring:
		out.WriteString(strconv.Itoa(len(v.str)))
		out.WriteByte(':')
		out.Write(v.str)
	case bint:
		out.WriteByte('i')
		out.WriteString(strconv.FormatInt(v.num, 10))
		out.WriteByte('e')
	case blist:
		out.WriteByte('l')
		for _, child := range v.list {
			writeBvalue(out, child)
		}
		out.WriteByte('e')
	case bdict:
		out.WriteByte('d')
		for _, key := range slices.Sorted(maps.Keys(v.dict)) {
			writeBvalue(out, bstr([]byte(key)))
			writeBvalue(out, v.dict[key])
		}
		out.WriteByte('e')
	}
}

func dictString(dict map[string]bvalue, key string) ([]byte, bool) {
	v, ok := dict[key]
	return v.str, ok && v.kind == bstring
}

func dictInt(dict map[string]bvalue, key string) (int64, bool) {
	v, ok := dict[key]
	return v.num, ok && v.kind == bint
}
