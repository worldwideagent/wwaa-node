package wwap

import (
	"math"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxDepth is the nesting limit of WIR-001. The outermost value is level 1.
const MaxDepth = 64

// MaxSafe is the largest JSON integer of WIR-001.
const MaxSafe = 9007199254740991

// Value types: nil, bool, int64, string, []any, map[string]any.

type parser struct {
	b        []byte
	i        int
	maxDepth int
}

// ParseStrict parses one JSON value under WIR-001. Objects and arrays each
// count as one level.
func ParseStrict(b []byte) (any, error) { return ParseStrictDepth(b, MaxDepth) }

// ParseStrictDepth is ParseStrict with another nesting limit, for wrappers that
// carry records below the outermost object.
func ParseStrictDepth(b []byte, maxDepth int) (any, error) {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return nil, fail(Malformed, "byte order mark")
	}
	if !utf8.Valid(b) {
		return nil, fail(Malformed, "invalid UTF-8")
	}
	p := &parser{b: b, maxDepth: maxDepth}
	p.ws()
	v, err := p.value(1)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.b) {
		return nil, fail(Malformed, "data after the JSON value at byte %d", p.i)
	}
	return v, nil
}

func (p *parser) ws() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) lit(s string) bool {
	if len(p.b)-p.i >= len(s) && string(p.b[p.i:p.i+len(s)]) == s {
		p.i += len(s)
		return true
	}
	return false
}

func (p *parser) value(depth int) (any, error) {
	if p.i >= len(p.b) {
		return nil, fail(Malformed, "unexpected end of JSON")
	}
	switch c := p.b[p.i]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.str()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case c == 't' && p.lit("true"):
		return true, nil
	case c == 'f' && p.lit("false"):
		return false, nil
	case c == 'n' && p.lit("null"):
		return nil, nil
	}
	return nil, fail(Malformed, "unexpected byte at %d", p.i)
}

func (p *parser) object(depth int) (any, error) {
	if depth > p.maxDepth {
		return nil, fail(Malformed, "nesting deeper than %d levels", p.maxDepth)
	}
	p.i++
	m := map[string]any{}
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return m, nil
	}
	for {
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return nil, fail(Malformed, "member name expected at byte %d", p.i)
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := m[k]; dup {
			return nil, fail(Malformed, "duplicate member name %q", k)
		}
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return nil, fail(Malformed, "colon expected at byte %d", p.i)
		}
		p.i++
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		m[k] = v
		p.ws()
		if p.i >= len(p.b) {
			return nil, fail(Malformed, "unexpected end of JSON")
		}
		c := p.b[p.i]
		p.i++
		if c == '}' {
			return m, nil
		}
		if c != ',' {
			return nil, fail(Malformed, "comma expected at byte %d", p.i-1)
		}
	}
}

func (p *parser) array(depth int) (any, error) {
	if depth > p.maxDepth {
		return nil, fail(Malformed, "nesting deeper than %d levels", p.maxDepth)
	}
	p.i++
	a := []any{}
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return a, nil
	}
	for {
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
		p.ws()
		if p.i >= len(p.b) {
			return nil, fail(Malformed, "unexpected end of JSON")
		}
		c := p.b[p.i]
		p.i++
		if c == ']' {
			return a, nil
		}
		if c != ',' {
			return nil, fail(Malformed, "comma expected at byte %d", p.i-1)
		}
	}
}

func (p *parser) hex4() (rune, bool) {
	if p.i+4 > len(p.b) {
		return 0, false
	}
	var r rune
	for _, c := range p.b[p.i : p.i+4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	p.i += 4
	return r, true
}

func (p *parser) str() (string, error) {
	p.i++ // opening quote
	if n := plain(p.b[p.i:]); p.i+n < len(p.b) && p.b[p.i+n] == '"' {
		s := string(p.b[p.i : p.i+n])
		p.i += n + 1
		return s, nil
	}
	var out []byte
	for {
		if p.i >= len(p.b) {
			return "", fail(Malformed, "unterminated string")
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return string(out), nil
		case c < 0x20:
			return "", fail(Malformed, "control character in a string")
		case c != '\\':
			out = append(out, c)
			p.i++
			continue
		}
		p.i++
		if p.i >= len(p.b) {
			return "", fail(Malformed, "unterminated escape")
		}
		e := p.b[p.i]
		p.i++
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := p.hex4()
			if !ok {
				return "", fail(Malformed, "bad \\u escape")
			}
			if r >= 0xDC00 && r <= 0xDFFF {
				return "", fail(Malformed, "unpaired surrogate")
			}
			if r >= 0xD800 && r <= 0xDBFF {
				if !p.lit(`\u`) {
					return "", fail(Malformed, "unpaired surrogate")
				}
				lo, ok := p.hex4()
				if !ok {
					return "", fail(Malformed, "bad \\u escape")
				}
				if lo < 0xDC00 || lo > 0xDFFF {
					return "", fail(Malformed, "unpaired surrogate")
				}
				r = utf16.DecodeRune(r, lo)
			}
			out = utf8.AppendRune(out, r)
		default:
			return "", fail(Malformed, "bad escape")
		}
	}
}

func (p *parser) number() (any, error) {
	start := p.i
	neg := false
	if p.b[p.i] == '-' {
		neg = true
		p.i++
	}
	d := p.i
	for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
		p.i++
	}
	n := p.i - d
	if n == 0 {
		return nil, fail(Malformed, "bad number")
	}
	if n > 1 && p.b[d] == '0' {
		return nil, fail(Malformed, "number with a leading zero")
	}
	if p.i < len(p.b) && (p.b[p.i] == '.' || p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		return nil, fail(Malformed, "number with a fraction or an exponent")
	}
	if neg && p.b[d] == '0' {
		return nil, fail(Malformed, "number -0")
	}
	if n > 16 {
		return nil, fail(Malformed, "integer outside the safe range")
	}
	v, err := strconv.ParseInt(string(p.b[start:p.i]), 10, 64)
	if err != nil || v > MaxSafe || v < -MaxSafe {
		return nil, fail(Malformed, "integer outside the safe range")
	}
	return v, nil
}

// Canonical is C(x) of WIR-002: RFC 8785 restricted to the integers of WIR-001.
func Canonical(v any) ([]byte, error) { return appendCanonical(nil, v) }

func appendCanonical(out []byte, v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return append(out, "null"...), nil
	case bool:
		return strconv.AppendBool(out, x), nil
	case int:
		return appendCanonical(out, int64(x))
	case int64:
		if x > MaxSafe || x < -MaxSafe {
			return nil, fail(Malformed, "integer outside the safe range")
		}
		return strconv.AppendInt(out, x, 10), nil
	case float64:
		if x != math.Trunc(x) || math.Abs(x) > MaxSafe {
			return nil, fail(Malformed, "number is not a safe integer")
		}
		return strconv.AppendInt(out, int64(x), 10), nil
	case string:
		return appendString(out, x)
	case []any:
		out = append(out, '[')
		for i, e := range x {
			if i > 0 {
				out = append(out, ',')
			}
			var err error
			if out, err = appendCanonical(out, e); err != nil {
				return nil, err
			}
		}
		return append(out, ']'), nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b string) int {
			if lessUTF16(a, b) {
				return -1
			}
			return 1 // two members never have one name
		})
		out = append(out, '{')
		for i, k := range keys {
			if i > 0 {
				out = append(out, ',')
			}
			var err error
			if out, err = appendString(out, k); err != nil {
				return nil, err
			}
			out = append(out, ':')
			if out, err = appendCanonical(out, x[k]); err != nil {
				return nil, err
			}
		}
		return append(out, '}'), nil
	}
	return nil, fail(Malformed, "value of type %T has no JSON form", v)
}

// lessUTF16 orders member names by UTF-16 code units, RFC 8785 section 3.2.3.
func lessUTF16(a, b string) bool {
	if ascii(a) && ascii(b) {
		return a < b
	}
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// plain is the number of bytes at the start of s that stand in JSON as they are.
func plain[T string | []byte](s T) int {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= utf8.RuneSelf || c == '"' || c == '\\' {
			return i
		}
	}
	return len(s)
}

func appendString(out []byte, s string) ([]byte, error) {
	if plain(s) == len(s) {
		return append(append(append(out, '"'), s...), '"'), nil
	}
	if !utf8.ValidString(s) {
		return nil, fail(Malformed, "invalid UTF-8")
	}
	const hexd = "0123456789abcdef"
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			out = append(out, '\\', c)
		case c == '\b':
			out = append(out, '\\', 'b')
		case c == '\t':
			out = append(out, '\\', 't')
		case c == '\n':
			out = append(out, '\\', 'n')
		case c == '\f':
			out = append(out, '\\', 'f')
		case c == '\r':
			out = append(out, '\\', 'r')
		case c < 0x20:
			out = append(out, '\\', 'u', '0', '0', hexd[c>>4], hexd[c&15])
		default:
			out = append(out, c)
		}
	}
	return append(out, '"'), nil
}

// splitObject checks a whole JSON object strictly and returns the received
// bytes of each member, so that a record inside a message keeps its own size and
// nesting (WIR-047).
func splitObject(b []byte, maxDepth int) (map[string][]byte, error) {
	if _, err := ParseStrictDepth(b, maxDepth); err != nil {
		return nil, err
	}
	p := &parser{b: b, maxDepth: maxDepth}
	p.ws()
	if p.b[p.i] != '{' {
		return nil, fail(Malformed, "a JSON object is expected")
	}
	p.i++
	out := map[string][]byte{}
	for {
		p.ws()
		if p.b[p.i] == '}' {
			return out, nil
		}
		if p.b[p.i] == ',' {
			p.i++
			continue
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		p.ws()
		p.i++ // colon
		p.ws()
		start := p.i
		if _, err := p.value(2); err != nil {
			return nil, err
		}
		out[k] = b[start:p.i]
	}
}

// splitArray does the same for the elements of an array.
func splitArray(b []byte, maxDepth int) ([][]byte, error) {
	if _, err := ParseStrictDepth(b, maxDepth); err != nil {
		return nil, err
	}
	p := &parser{b: b, maxDepth: maxDepth}
	p.ws()
	if p.b[p.i] != '[' {
		return nil, fail(Malformed, "a JSON array is expected")
	}
	p.i++
	var out [][]byte
	for {
		p.ws()
		if p.b[p.i] == ']' {
			return out, nil
		}
		if p.b[p.i] == ',' {
			p.i++
			continue
		}
		start := p.i
		if _, err := p.value(2); err != nil {
			return nil, err
		}
		out = append(out, b[start:p.i])
	}
}
