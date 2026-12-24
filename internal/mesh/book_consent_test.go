package mesh

import (
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestShelfStoresOneConsentPerSignerAndTerm(t *testing.T) {
	first := &BookPaper{
		Type: "wwap.book", Name: "book0", Signer: "w1",
		Writers: []string{"w1"}, Members: []string{"m1", "m2", "m3"}, Quorum: 3,
	}
	s := &Shelf{Book: "book0"}
	if err := s.Admit(first, nil); err != nil {
		t.Fatal(err)
	}
	one := &BookPaper{Type: "wwap.book-consent", Name: "consent-1", Of: "book0", Signer: "m1"}
	two := &BookPaper{Type: "wwap.book-consent", Name: "consent-2", Of: "book0", Signer: "m1"}
	if err := s.Admit(one, nil); err != nil {
		t.Fatalf("first consent: %v", err)
	}
	carryCode(t, "second consent", wwap.Busy, s.Admit(two, nil))

	// A consent cannot take the place of the preceding wwap.book record (LDG-020).
	s.Terms[one.Name] = one
	forged := &BookPaper{
		Type: "wwap.book", Name: "forged-t1", Book: "book0", Previous: one.Name,
		Term: 1, Signer: "attacker", Writers: []string{"attacker"}, Members: []string{"attacker"}, Quorum: 1,
	}
	if err := s.Admit(forged, nil); err == nil {
		t.Fatal("a consent served as the previous term")
	}
}

func TestOfferConsentUsesTheSameSignerLimit(t *testing.T) {
	h := openTest(t, countAsChecked)
	defer h.Close()
	keeper := nameFor("keeper")
	know(t, h, keeper, 0)
	book := nameFor("book")
	shelf := &Shelf{Book: book, Terms: map[string]*BookPaper{
		book: {Type: "wwap.book", Name: book, Members: []string{keeper}, Quorum: 1},
	}}
	consent := func(at time.Time) map[string]any {
		return obj{
			"type": "wwap.book-consent", "version": int64(1), "issuer": keeper,
			"book_record": book, "issued_at": wwap.FormatInstant(at), "signatures": carrySignature(),
		}
	}
	first := h.OfferConsent(Put{Evidence: newEvidence(), Records: []map[string]any{consent(testStart)}}, shelf, "", testStart)[0]
	wantResult(t, "first consent", first, "kept", "")
	second := h.OfferConsent(Put{Evidence: newEvidence(), Records: []map[string]any{consent(testStart.Add(time.Second))}}, shelf, "", testStart.Add(time.Second))[0]
	wantResult(t, "second consent", second, "refused", wwap.Busy)
}

func TestCoveredChecksBookWriterAndCosigns(t *testing.T) {
	book := &BookPaper{Type: "wwap.book", Name: "book", Book: "", Term: 0, Writers: []string{"writer"}, Members: []string{"member"}, Quorum: 1}
	s := &Shelf{Book: "book", Terms: map[string]*BookPaper{"book": book}}
	point := &BookPaper{Type: "wwap.checkpoint", Name: "point", Book: "book", Signer: "writer"}
	sign := &BookPaper{Type: "wwap.cosign", Kind: "checkpoint", Subject: "point", Book: "book", Signer: "member"}
	if !s.Covered(point, []*BookPaper{sign}) {
		t.Fatal("a writer and one member cover the checkpoint")
	}
	for _, change := range []func(*BookPaper, *BookPaper){
		func(p, _ *BookPaper) { p.Type = "wwap.turn" },
		func(p, _ *BookPaper) { p.Book = "other" },
		func(p, _ *BookPaper) { p.Signer = "member" },
		func(_, c *BookPaper) { c.Book = "other" },
	} {
		p, c := *point, *sign
		change(&p, &c)
		if s.Covered(&p, []*BookPaper{&c}) {
			t.Fatalf("covered after changing checkpoint %+v or cosign %+v", p, c)
		}
	}
}
