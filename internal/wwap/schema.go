package wwap

import (
	"embed"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

//go:embed data
var dataFS embed.FS

func mustData(name string) map[string]any {
	b, err := dataFS.ReadFile("data/" + name)
	if err != nil {
		panic(err)
	}
	v, err := ParseStrict(b)
	if err != nil {
		panic(name + ": " + err.Error())
	}
	return v.(map[string]any)
}

const coreURN = "urn:wwap:schema:core:1"

// schemaDocs holds the $defs of the schema files by their $id.
var schemaDocs = sync.OnceValue(func() map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, f := range []string{"core", "bodies", "mesh", "trade", "ledger"} {
		d := mustData("schemas/" + f + ".schema.json")
		out[d["$id"].(string)] = d["$defs"].(map[string]any)
	}
	return out
})

type matcher func(string) bool

var patterns sync.Map

// oneClass is a pattern that repeats one class of ASCII characters.
var oneClass = regexp.MustCompile(`^\^(\[[^\]]+\])(?:\{(\d+),(\d+)\}|\+)\$$`)

// pattern gives the matcher for an ECMA pattern that the schema uses. The form of a
// record is checked before the rate (MSH-023), so whoever sends one pays nothing for
// it. Go's regexp takes 0.2 microseconds for a byte of some patterns. Those that a
// text of any length can meet are therefore matched here. Go also limits a repeat
// count to 1000.
func pattern(p string) matcher {
	if m, ok := patterns.Load(p); ok {
		return m.(matcher)
	}
	var m matcher
	if g := oneClass.FindStringSubmatch(p); g != nil {
		lo, hi := 1, math.MaxInt
		if g[2] != "" {
			lo, _ = strconv.Atoi(g[2])
			hi, _ = strconv.Atoi(g[3])
		}
		m = repeated(regexp.MustCompile("^"+g[1]+"$"), lo, hi)
	} else if p == namePattern {
		m = isName
	} else {
		m = regexp.MustCompile(p).MatchString
	}
	patterns.Store(p, m)
	return m
}

// repeated matches lo to hi characters of one class.
func repeated(class *regexp.Regexp, lo, hi int) matcher {
	var in [utf8.RuneSelf]bool // a class of the schema has ASCII characters only
	for c := range in {
		in[c] = class.MatchString(string(rune(c)))
	}
	return func(s string) bool {
		if len(s) < lo || len(s) > hi {
			return false
		}
		for i := range len(s) {
			if s[i] >= utf8.RuneSelf || !in[s[i]] {
				return false
			}
		}
		return true
	}
}

const namePattern = `^([a-z0-9]+([.:/-][a-z0-9]+)*|[a-z][a-z0-9+.-]*:[!-~]{1,250})$`

func nameLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

// isName is namePattern: words with one separator between two of them, or a URI with
// at most 250 characters behind its scheme.
func isName(s string) bool {
	plain, before := s != "", false
	for i := 0; i < len(s) && plain; i++ {
		is := nameLetter(s[i])
		plain, before = is || before && strings.IndexByte(".:/-", s[i]) >= 0, is
	}
	if plain && before {
		return true
	}
	return isURIName(s)
}

func isURIName(s string) bool {
	scheme, rest, found := strings.Cut(s, ":")
	if !found || scheme == "" || scheme[0] < 'a' || scheme[0] > 'z' || len(rest) < 1 || len(rest) > 250 {
		return false
	}
	for i := range len(scheme) {
		if !nameLetter(scheme[i]) && strings.IndexByte("+.-", scheme[i]) < 0 {
			return false
		}
	}
	for i := range len(rest) {
		if rest[i] < '!' || rest[i] > '~' {
			return false
		}
	}
	return true
}

// found collects the values that need a check after the schema has passed.
type found struct {
	instants, digests []string
	unsorted          string
}

// check runs the checks that the schema leaves open.
func (f *found) check() error {
	if err := f.checkForm(); err != nil {
		return err
	}
	return f.checkDigests()
}

// checkForm: sorted lists of names, and dates that exist.
func (f *found) checkForm() error {
	if f.unsorted != "" {
		return fail(Malformed, "%s is not sorted", f.unsorted)
	}
	for _, s := range f.instants {
		if _, err := ParseInstant(s); err != nil {
			return err
		}
	}
	return nil
}

func (f *found) checkDigests() error {
	for _, s := range f.digests {
		if err := CheckDigestText(s); err != nil {
			return err
		}
	}
	return nil
}

// defDoc says in which schema file a record type, a body or an extension stands.
var defDoc = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	for doc, defs := range schemaDocs() {
		for name := range defs {
			if strings.HasPrefix(name, "wwap.") || strings.HasPrefix(name, "body.") || strings.HasSuffix(name, "/1") ||
				name == "mesh.refusal" || name == "mesh.about" {
				out[name] = doc
			}
		}
	}
	return out
})

// ValidateDef checks v against the entry of $defs with the name of a record type,
// a body or an extension.
func ValidateDef(name string, v any) (*found, error) {
	doc, ok := defDoc()[name]
	if !ok {
		return nil, fail(UnsupportedRecord, "no schema for %q", name)
	}
	f := &found{}
	w := &walker{doc: doc, f: f}
	if msg := w.validate(schemaDocs()[doc][name].(map[string]any), v, "$"); msg != "" {
		return nil, fail(Malformed, "%s", msg)
	}
	return f, nil
}

// CheckCoreShape applies a separately pinned Core schema for an offline
// comparison. Only the caller's trusted definitions are used for local
// references. This never replaces the node's schema or registry.
func CheckCoreShape(defs map[string]any, name string, v any) error {
	definition, ok := defs[name].(map[string]any)
	if !ok {
		return fail(UnsupportedRecord, "no Core schema for %q", name)
	}
	f := &found{}
	w := &walker{doc: coreURN, f: f, core: defs}
	if msg := w.validate(definition, v, "$"); msg != "" {
		return fail(Malformed, "%s", msg)
	}
	if err := f.checkForm(); err != nil {
		return err
	}
	for _, instant := range f.instants {
		if strings.HasPrefix(instant, "0000-") {
			return fail(Malformed, "year zero")
		}
	}
	return nil
}

type walker struct {
	core map[string]any
	doc  string
	f    *found
}

var knownKeywords = map[string]bool{"type": true, "const": true, "enum": true, "pattern": true, "minLength": true, "maxLength": true,
	"minimum": true, "maximum": true, "items": true, "minItems": true, "maxItems": true, "uniqueItems": true, "properties": true,
	"required": true, "additionalProperties": true, "anyOf": true, "$ref": true, "description": true,
	"propertyNames": true, "minProperties": true, "maxProperties": true}

func refName(r string) string { return r[strings.LastIndex(r, "/")+1:] }

func (w *walker) validate(s map[string]any, v any, path string) string {
	for k := range s {
		if !knownKeywords[k] {
			panic("schema keyword not supported: " + k)
		}
	}
	if r, ok := s["$ref"].(string); ok {
		doc, name, ok := strings.Cut(r, "#/$defs/")
		if !ok {
			panic("schema reference not supported: " + r)
		}
		if doc == "" {
			doc = w.doc
		}
		defs := schemaDocs()[doc]
		if doc == coreURN && w.core != nil {
			defs = w.core
		}
		child := walker{doc: doc, f: w.f, core: w.core}
		if m := child.validate(defs[name].(map[string]any), v, path); m != "" {
			return m
		}
		if str, ok := v.(string); ok && doc == coreURN {
			switch name {
			case "instant":
				w.f.instants = append(w.f.instants, str)
			case "digest":
				w.f.digests = append(w.f.digests, str)
			}
		}
	}
	if a, ok := s["anyOf"].([]any); ok {
		first, pass := "", false
		for _, x := range a {
			m := w.validate(x.(map[string]any), v, path)
			if m == "" {
				pass = true
				break
			}
			if first == "" {
				first = m
			}
		}
		if !pass {
			return first
		}
	}
	if c, ok := s["const"]; ok && !Equal(c, v) {
		return path + ": not the constant value"
	}
	if e, ok := s["enum"].([]any); ok {
		pass := false
		for _, x := range e {
			pass = pass || Equal(x, v)
		}
		if !pass {
			return path + ": not one of the listed values"
		}
	}
	if t, ok := s["type"].(string); ok && typeName(v) != t {
		return fmt.Sprintf("%s: %s expected, %s found", path, t, typeName(v))
	}
	switch x := v.(type) {
	case string:
		n := int64(utf8.RuneCountInString(x))
		if m, ok := s["minLength"].(int64); ok && n < m {
			return path + ": too short"
		}
		if m, ok := s["maxLength"].(int64); ok && n > m {
			return path + ": too long"
		}
		if p, ok := s["pattern"].(string); ok && !pattern(p)(x) {
			return fmt.Sprintf("%s: does not match %s", path, p)
		}
	case int64:
		if m, ok := s["minimum"].(int64); ok && x < m {
			return path + ": too small"
		}
		if m, ok := s["maximum"].(int64); ok && x > m {
			return path + ": too large"
		}
	case []any:
		return w.validateArray(s, x, path)
	case map[string]any:
		return w.validateObject(s, x, path)
	}
	return ""
}

func (w *walker) validateArray(s map[string]any, x []any, path string) string {
	if m, ok := s["minItems"].(int64); ok && int64(len(x)) < m {
		return path + ": too few items"
	}
	if m, ok := s["maxItems"].(int64); ok && int64(len(x)) > m {
		return path + ": too many items"
	}
	if u, _ := s["uniqueItems"].(bool); u {
		seen := map[string]bool{}
		for _, e := range x {
			c, err := Canonical(e)
			if err != nil || seen[string(c)] {
				return path + ": duplicate item"
			}
			seen[string(c)] = true
		}
	}
	if it, ok := s["items"].(map[string]any); ok {
		// Every array of registered names is sorted (core.md 3.1).
		if r, _ := it["$ref"].(string); refName(r) == "name" && !sortedStrings(x) && w.f.unsorted == "" {
			w.f.unsorted = path
		}
		for i, e := range x {
			if m := w.validate(it, e, fmt.Sprintf("%s[%d]", path, i)); m != "" {
				return m
			}
		}
	}
	return ""
}

func (w *walker) validateObject(s, x map[string]any, path string) string {
	if r, ok := s["required"].([]any); ok {
		for _, k := range r {
			if _, ok := x[k.(string)]; !ok {
				return fmt.Sprintf("%s: member %s is missing", path, k)
			}
		}
	}
	if m, ok := s["minProperties"].(int64); ok && int64(len(x)) < m {
		return path + ": too few members"
	}
	if m, ok := s["maxProperties"].(int64); ok && int64(len(x)) > m {
		return path + ": too many members"
	}
	props, _ := s["properties"].(map[string]any)
	names, _ := s["propertyNames"].(map[string]any)
	for k, e := range x {
		if names != nil {
			if m := w.validate(names, k, path+" name"); m != "" {
				return m
			}
		}
		if p, ok := props[k]; ok {
			if m := w.validate(p.(map[string]any), e, path+"."+k); m != "" {
				return m
			}
			continue
		}
		switch ap := s["additionalProperties"].(type) {
		case bool:
			if !ap {
				return fmt.Sprintf("%s: unknown member %q", path, k)
			}
		case map[string]any:
			if m := w.validate(ap, e, path+"."+k); m != "" {
				return m
			}
		}
	}
	return ""
}

func sortedStrings(a []any) bool {
	for i := 1; i < len(a); i++ {
		p, ok1 := a[i-1].(string)
		q, ok2 := a[i].(string)
		if ok1 && ok2 && p >= q {
			return false
		}
	}
	return true
}

func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case int64:
		return "integer"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("%T", v)
}

// Equal compares two JSON values by their canonical bytes.
func Equal(a, b any) bool {
	if typeName(a) != typeName(b) { // a large value is not written out for each name of a list
		return false
	}
	x, e1 := Canonical(a)
	y, e2 := Canonical(b)
	return e1 == nil && e2 == nil && string(x) == string(y)
}

// CheckForm checks a body or another part of a message against its schema: members,
// order, instants and digests. It reads no record inside it.
func CheckForm(name string, v any) error {
	f, err := ValidateDef(name, v)
	if err != nil {
		return err
	}
	return f.check()
}
