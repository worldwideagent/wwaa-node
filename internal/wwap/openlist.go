package wwap

import (
	"slices"
	"time"
)

// The list of open operations, WIR-055, for the one that writes it and for the one
// that asked for it.

// cutLists sorts the rows of operations and of other by their digests, leaves out
// what does not sort after after, and cuts both at the same digest when there is no
// room for all. room 0 means that there is room.
func cutLists(ops, other []map[string]any, after string, room int) (o, x []any, more bool) {
	type row struct {
		digest string
		other  bool
		m      map[string]any
	}
	var all []row
	for _, m := range ops {
		all = append(all, row{m["acceptance_digest"].(string), false, m})
	}
	for _, m := range other {
		all = append(all, row{m["digest"].(string), true, m})
	}
	all = slices.DeleteFunc(all, func(r row) bool { return r.digest <= after })
	slices.SortFunc(all, func(a, b row) int { return cmpString(a.digest, b.digest) })
	if room > 0 && len(all) > room {
		all, more = all[:room], true
	}
	o, x = []any{}, []any{}
	for _, r := range all {
		if r.other {
			x = append(x, r.m)
		} else {
			o = append(o, r.m)
		}
	}
	return o, x, more
}

// recentSince says whether a record of recordedAt is asked for with since.
func recentSince(o *Record, recordedAt time.Time) bool {
	s, ok := o.Obj["since"].(string)
	if !ok {
		return false
	}
	t, err := ParseInstant(s)
	return err == nil && !recordedAt.Before(t)
}

// CheckOpenList compares a list of open operations with the question. revocations
// and sequence are the last change of the caller's own keys. applied says that the
// issuer of the list already applies it: before that the caller buys no replacement.
// next is the digest for the member after of the next question, empty when the list
// was not cut.
func CheckOpenList(question, list *Record, revocations []*Record, sequence string) (applied bool, next string, err error) {
	if err := bindAll(list, "issuer", question.Str("audience"), "caller", question.Str("caller"), "nonce", question.Str("nonce")); err != nil {
		return false, "", err
	}
	after := question.Str("after")
	last := after
	for member, name := range map[string]string{"operations": "acceptance_digest", "other": "digest"} {
		for _, x := range list.Arr(member) {
			d := obj(x)[name].(string)
			if d <= after {
				return false, "", fail(BindingMismatch, "a digest in %s does not sort after the one in the question", member)
			}
			last = max(last, d)
		}
	}
	applied = num(list.Str("identity_sequence")).Cmp(num(sequence)) >= 0
	for _, r := range revocations {
		// An effective_at after the list says that the change still has to come.
		applied = applied && containsStr(list.Arr("revocations"), r.digest) && !r.Time("effective_at").After(list.Time("recorded_at"))
	}
	if list.Obj["more"] == true {
		if last == after {
			return false, "", fail(BindingMismatch, "the list was cut and shows nothing new")
		}
		next = last
	}
	return applied, next, nil
}
