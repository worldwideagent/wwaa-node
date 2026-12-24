package mesh

import (
	"bytes"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestOfferPanicConsentAndObject(t *testing.T) {
	h := openTest(t, countAsChecked)
	defer h.Close()
	keeper := nameFor("keeper")
	know(t, h, keeper, 0)
	book := nameFor("book")
	shelf := &Shelf{Book: book, Terms: map[string]*BookPaper{
		book: {Type: "wwap.book", Name: book, Members: []string{keeper}, Quorum: 1},
	}}
	consent := obj{"type": "wwap.book-consent", "version": int64(1), "issuer": keeper,
		"book_record": book, "issued_at": wwap.FormatInstant(testStart), "signatures": carrySignature()}
	marked, _ := wwap.Canonical(consent)
	var logged []string
	h.Panic = func(kind, group string, raw []byte, _ any) {
		logged = append(logged, kind+" "+group)
	}
	OfferTestHook = func(_ string, raw []byte, changing bool) {
		if !changing && (bytes.Equal(raw, marked) || bytes.Equal(raw, []byte("marked"))) {
			panic("marked")
		}
	}
	defer func() { OfferTestHook = nil }()
	got := h.OfferConsent(Put{Evidence: newEvidence(), Records: []obj{consent}}, shelf, "consent-group", testStart)[0]
	wantResult(t, "consent panic", got, "refused", wwap.NotWanted)
	if len(shelf.Consents) != 0 {
		t.Fatal("a refused consent changed the shelf")
	}
	results := h.Offer(Put{Objects: [][]byte{[]byte("good"), []byte("marked")}}, "object-group", testStart)
	wantResult(t, "ordinary object", results[0], "kept", "")
	wantResult(t, "object panic", results[1], "refused", wwap.NotWanted)
	if b, ok := h.Get(wwap.RawDigest([]byte("good"))); !ok || !bytes.Equal(b, []byte("good")) {
		t.Fatal("the ordinary object was not kept")
	}
	if len(logged) != 2 || logged[0] != "wwap.book-consent consent-group" || logged[1] != "object object-group" {
		t.Fatalf("panic reports: %v", logged)
	}
	// A panic after a store change begins re-panics as StorePanic and does not call h.Panic.
	OfferTestHook = func(kind string, _ []byte, changing bool) {
		if changing && kind == "commit" {
			panic("mid-store")
		}
	}
	var caught any
	func() {
		defer func() { caught = recover() }()
		h.Offer(Put{Objects: [][]byte{[]byte("fatal-obj")}}, "fatal-group", testStart)
	}()
	sp, ok := caught.(StorePanic)
	if !ok || sp.Kind != "object" || sp.Group != "fatal-group" || !bytes.Equal(sp.Raw, []byte("fatal-obj")) {
		t.Fatalf("changing panic: %#v", caught)
	}
	if len(logged) != 2 {
		t.Fatalf("fatal panic called h.Panic: %v", logged)
	}
}
