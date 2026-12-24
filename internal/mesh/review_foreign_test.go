package mesh

import (
	"bytes"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// TestReviewOfferChangingSites verifies that StorePanic is raised when h.changing
// is set by shelf.Admit or h.party even when commit is never reached, and that a
// pre-change panic in a multi-record batch leaves subsequent records of the same
// identity unaffected.
func TestReviewOfferChangingSites(t *testing.T) {
	t.Run("shelf_admit", func(t *testing.T) {
		h := openTest(t, countAsChecked)
		defer h.Close()
		keeper := nameFor("keeper")
		know(t, h, keeper, 0)
		book := nameFor("book")
		shelf := &Shelf{
			Book:     book,
			Terms:    map[string]*BookPaper{book: {Type: "wwap.book", Name: book, Members: []string{keeper}, Quorum: 1}},
			Consents: map[string]map[string]string{book: {keeper: nameFor("earlier-consent")}},
		}
		consent := obj{"type": "wwap.book-consent", "version": int64(1), "issuer": keeper,
			"book_record": book, "issued_at": wwap.FormatInstant(testStart), "signatures": carrySignature()}
		OfferTestHook = func(kind string, _ []byte, changing bool) {
			if changing && kind == "shelf.Admit" {
				panic("shelf-admit")
			}
		}
		defer func() { OfferTestHook = nil }()
		var caught any
		func() {
			defer func() { caught = recover() }()
			h.OfferConsent(Put{Evidence: newEvidence(), Records: []obj{consent}}, shelf, "consent-group", testStart)
		}()
		sp, ok := caught.(StorePanic)
		if !ok || sp.Kind != "wwap.book-consent" || sp.Group != "consent-group" {
			t.Fatalf("expected StorePanic from shelf.Admit, got %#v", caught)
		}
	})

	t.Run("party_alloc", func(t *testing.T) {
		h := openTest(t, countAsChecked)
		defer h.Close()
		h.Limits.Records = 0
		p := newPerson(t, "review-party")
		OfferTestHook = func(kind string, _ []byte, changing bool) {
			if changing && kind == "party" {
				panic("party-alloc")
			}
		}
		defer func() { OfferTestHook = nil }()
		var caught any
		func() {
			defer func() { caught = recover() }()
			h.Offer(Put{Evidence: newEvidence(), Records: []obj{p.first}}, "party-group", testStart.Add(time.Hour))
		}()
		sp, ok := caught.(StorePanic)
		if !ok || sp.Kind != "wwap.identity" || sp.Group != "party-group" {
			t.Fatalf("expected StorePanic from party allocation, got %#v", caught)
		}
	})

	t.Run("rights", func(t *testing.T) { // the evidence is kept already, so this is no harmless place
		h := openTest(t, countAsChecked)
		defer h.Close()
		p := newPerson(t, "review-rights")
		OfferTestHook = func(kind string, _ []byte, _ bool) {
			if kind == "rights" {
				panic("rights")
			}
		}
		defer func() { OfferTestHook = nil }()
		var caught any
		func() {
			defer func() { caught = recover() }()
			h.Offer(Put{Evidence: newEvidence(), Records: []obj{p.first}}, "rights-group", testStart.Add(time.Hour))
		}()
		if sp, ok := caught.(StorePanic); !ok || sp.Group != "rights-group" || !h.Changing() {
			t.Fatalf("expected StorePanic from the rights, got %#v", caught)
		}
	})

	t.Run("batch_continues_same_issuer", func(t *testing.T) {
		h := openTest(t, countAsChecked)
		defer h.Close()
		p := newPerson(t, "review-batch")
		now := testStart.Add(time.Hour)
		r1 := signWith(t, plainListing(p.id, "one", "/lab/one", holdNode, testStart), p.work)
		r2 := signWith(t, plainListing(p.id, "two", "/lab/two", holdNode, testStart), p.work)
		r3 := signWith(t, plainListing(p.id, "three", "/lab/three", holdNode, testStart), p.work)
		r2Raw, _ := wwap.Canonical(r2)
		OfferTestHook = func(_ string, raw []byte, changing bool) {
			if !changing && bytes.Equal(raw, r2Raw) {
				panic("second-record")
			}
		}
		defer func() { OfferTestHook = nil }()
		res := h.Offer(Put{Evidence: p.evidence(true), Records: []obj{r1, r2, r3}}, "batch-group", now)
		if len(res) != 3 {
			t.Fatalf("got %d results", len(res))
		}
		wantResult(t, "first", res[0], "kept", "")
		wantResult(t, "second", res[1], "refused", wwap.NotWanted)
		wantResult(t, "third", res[2], "kept", "")
	})
}

func TestReviewDigestPanicDuringRecovery(t *testing.T) {
	h := openTest(t, countAsChecked)
	defer h.Close()
	p := newPerson(t, "review-digest")
	r := signWith(t, plainListing(p.id, "digest", "/lab/digest", holdNode, testStart), p.work)
	raw, _ := wwap.Canonical(r)
	OfferTestHook = func(kind string, got []byte, changing bool) {
		if !changing && bytes.Equal(got, raw) && (kind == "wwap.listing" || kind == "digest") {
			panic(kind)
		}
	}
	defer func() { OfferTestHook = nil }()
	got := h.Offer(Put{Evidence: p.evidence(true), Records: []obj{r}}, "digest-group", testStart.Add(time.Hour))
	if len(got) != 1 {
		t.Fatalf("got %d results", len(got))
	}
	wantResult(t, "digest panic", got[0], "refused", wwap.NotWanted)
	wantName, _ := wwap.RecordDigest(r)
	if got[0].Name != wantName {
		t.Fatalf("fallback name=%q, want %q", got[0].Name, wantName)
	}
}

func TestReviewOfferedAgainBeforeVerifyPanic(t *testing.T) {
	h := openTest(t, countAsChecked)
	defer h.Close()
	p := newPerson(t, "review-offered-again")
	put := Put{Evidence: p.evidence(true), Records: []obj{p.first}}
	if got := h.Offer(put, "first", testStart)[0]; got.Status != "kept" {
		t.Fatalf("first offer: %v", got.JSON())
	}
	it := h.items[p.id]
	b := &batch{h: h, group: "second"}
	got := b.safe(put, 0, "wwap.identity", p.first, nil, func() Result {
		h.offeredAgain(it, testStart.Add(25*time.Hour))
		panic("verify")
	})
	wantResult(t, "verification panic", got, "refused", wwap.NotWanted)
	if h.changing {
		t.Fatal("offeredAgain left changing set")
	}
}
