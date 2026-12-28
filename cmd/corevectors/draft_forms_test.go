package main

import (
	"bytes"
	w "github.com/worldwideagent/wwaa-node/internal/wwap"
	"strings"
	"testing"
)

func TestDraftPaymentReferences(t *testing.T) {
	digest := w.RawDigest([]byte("book"))
	for _, tc := range []struct {
		book    any
		account string
		ref     any
		ok      bool
	}{
		{digest, "missing", nil, true}, {nil, "missing", nil, false},
		{digest, "missing", digest, false}, {digest, "book:" + digest, digest, true},
		{nil, "book:" + digest, digest, false}, {nil, digest, digest, true}, {digest, digest, nil, false},
	} {
		m := M{"type": "wwap.paid-out", "book": tc.book, "account": tc.account, "for": tc.ref, "issuer": digest}
		got := outsidePayment(m)
		if (got["accepted"] == true) != tc.ok || (!tc.ok && got["error"] != w.BindingMismatch) {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}
func TestDraftExtensionChecksBeforeProjection(t *testing.T) {
	const name = "urn:example:local"
	rules := []any{"TRD-019", "WIR-034"}
	digest := w.RawDigest([]byte("agreement"))
	c := M{"implements": M{name: M{"replaces": rules, "definition": digest}}}
	v := M{"replaces": rules, "definition": digest}
	r := M{"extensions": M{name: v}, "critical_extensions": []any{name}}
	before := must(w.Canonical(r))
	checked, code := draftExtensions(c, r)
	if code != "" || len(strs(checked["critical_extensions"])) != 0 || !bytes.Equal(before, must(w.Canonical(r))) {
		t.Fatal("invalid projection", code)
	}
	v["replaces"] = []any{"WIR-034", "TRD-019"}
	if _, code = draftExtensions(c, r); code != w.Malformed {
		t.Fatal("unsorted rules accepted")
	}
	v["replaces"] = rules
	v["definition"] = w.RawDigest([]byte("different"))
	if _, code = draftExtensions(c, r); code != w.Malformed {
		t.Fatal("changed definition accepted")
	}
}
func TestDraftUsesPinnedShape(t *testing.T) {
	for _, size := range []int{256, 257} {
		if (w.CheckCoreShape(draftDefs, "name", strings.Repeat("a", size)) == nil) != (size == 256) {
			t.Fatal(size)
		}
	}
}
func TestDraftRejectsAttachedAnswers(t *testing.T) {
	var out bytes.Buffer
	if _, err := run([]string{"-draft", "-stdin"}, strings.NewReader(`{"core/forms":{"cases":[{"id":"a","expect":null}]}}`), &out); err == nil || out.Len() != 0 {
		t.Fatal("expected answers reached the handler")
	}
}
