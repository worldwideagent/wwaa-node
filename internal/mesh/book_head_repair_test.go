package mesh

import (
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestShelfConsentAndStatementRules(t *testing.T) {
	book := &BookPaper{Name: "book", Type: "wwap.book", Term: 0, Writers: []string{"writer"}, Members: []string{"member"}, Keeper: "keeper", Quorum: 1}
	s := &Shelf{Book: "book", Terms: map[string]*BookPaper{"book": book}}
	consent := &BookPaper{Type: "wwap.book-consent", Name: "one", Of: "book", Signer: "keeper"}
	if err := s.Admit(consent, nil); err != nil {
		t.Fatalf("keeper: %v", err)
	}
	s.Terms[consent.Name] = consent
	second := &BookPaper{Type: "wwap.book-consent", Name: "two", Of: "book", Signer: "keeper"}
	carryCode(t, "second consent", wwap.Busy, s.Admit(second, nil))
	checkpoint := &BookPaper{Type: "wwap.checkpoint", Name: "point", Book: "book", Term: 0, Signer: "member"}
	carryCode(t, "member is no writer", wwap.NotAuthorized, s.Admit(checkpoint, nil))
	cosign := &BookPaper{Type: "wwap.cosign", Name: "sign", Book: "book", Term: 0, Signer: "member"}
	if err := s.Admit(cosign, nil); err != nil {
		t.Fatalf("member cosign: %v", err)
	}
}

func TestHeadTileLengthAndEndedTerm(t *testing.T) {
	names := carryNames(40)
	wrong := make([]byte, 7*nameBytes)
	root := wwap.RawDigest(wrong)
	tiles := func(string) ([]byte, bool) { return wrong, true }
	a := &Checkpoint{Size: 17, Root: Root(names[:17])}
	b := &Checkpoint{Size: 40, Root: root}
	if rel, _ := Compare(a, b, tiles); rel != HistoryConflict {
		t.Fatalf("wrong root tile length gives %v", rel)
	}

	empty := func(string) ([]byte, bool) { return nil, false }
	h := &Heads{Main: &Checkpoint{Name: "next", Term: 1, Size: 50, Root: Root(names)}, Term: 1}
	other := &Checkpoint{Name: "other", Term: 0, Size: 40, Root: Root(names[:40]), Group: "other"}
	third := &Checkpoint{Name: "third", Term: 0, Size: 40, Root: Root(carryNames(39)), Group: "third"}
	if _, _, err := h.Offer(other, empty); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Offer(third, empty); err != nil || !h.FaultEnded {
		t.Fatalf("fault of ended term: %v, %+v", err, h)
	}
	if _, _, err := h.Offer(&Checkpoint{Name: "later", Term: 1, Size: 101, Root: Root(carryNames(101)), Group: "later"}, empty); err != nil {
		t.Fatalf("later term stopped: %v", err)
	}
	if _, _, err := h.Offer(&Checkpoint{Name: "old again", Term: 0, Size: 40, Root: Root(names[:40])}, empty); wwap.CodeOf(err) != wwap.BookConflict {
		t.Fatalf("ended term accepted another record: %v", err)
	}

	early := &Heads{Main: other}
	if _, _, err := early.Offer(third, nil); err != nil || early.FaultEnded {
		t.Fatalf("early fault: %v, %+v", err, early)
	}
	early.BeginTerm(1)
	if _, _, err := early.Offer(&Checkpoint{Name: "too late", Term: 1}, nil); wwap.CodeOf(err) != wwap.BookConflict {
		t.Fatalf("fault before the end was known did not stop the book: %v", err)
	}
}

func TestHeadHiddenUsesFirstReceipt(t *testing.T) {
	seen := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	h := &Heads{Loose: []*Checkpoint{{Name: "loose", Seen: seen}}}
	if h.Hidden(nil, seen.Add(24*time.Hour-time.Second)) {
		t.Fatal("warning before 24 hours")
	}
	if !h.Hidden(nil, seen.Add(24*time.Hour)) {
		t.Fatal("no warning at 24 hours")
	}
	h.Loose = nil
	if h.Hidden(nil, seen.Add(24*time.Hour)) {
		t.Fatal("connected checkpoint still warns")
	}
}
