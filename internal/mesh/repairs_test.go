package mesh

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestCoveredRequiresWriterOfEpoch(t *testing.T) {
	book := &BookPaper{
		Type: "wwap.book", Name: "book", Term: 0,
		Writers: []string{"writer-0", "writer-1"},
		Members: []string{"member"}, Quorum: 1,
	}
	turn := &BookPaper{
		Type: "wwap.turn", Name: "epoch-1", Book: "book", Term: 0, Epoch: 1,
		Signer: "writer-1",
	}
	s := &Shelf{Book: "book", Terms: map[string]*BookPaper{
		book.Name: book,
		turn.Name: turn,
	}}
	checkpoint := &BookPaper{
		Type: "wwap.checkpoint", Name: "point", Book: "book", Term: 0, Epoch: 1,
		Signer: "writer-0",
	}
	cosign := &BookPaper{
		Type: "wwap.cosign", Kind: "checkpoint", Subject: checkpoint.Name,
		Book: "book", Term: 0, Signer: "member",
	}
	if s.Covered(checkpoint, []*BookPaper{cosign}) {
		t.Fatal("writer-0 was accepted for epoch 1, whose turn selected writer-1")
	}
	if checkpoint.Signer = "writer-1"; !s.Covered(checkpoint, []*BookPaper{cosign}) {
		t.Fatal("the writer of the epoch was refused")
	}
	if checkpoint.Epoch = 0; s.Covered(checkpoint, []*BookPaper{cosign}) {
		t.Fatal("epoch 0 belongs to the first writer")
	}
	if checkpoint.Epoch = 2; !s.Covered(checkpoint, []*BookPaper{cosign}) {
		t.Fatal("a quorum proves the writer when no turn of the epoch is listed")
	}
}

func TestRememberedRevocationOutlivesFutureDelegation(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	p := newPerson(t, "future-delegation-expiry")
	start := testStart.Add(wwap.Skew)
	p.d1["not_before"] = wwap.FormatInstant(start)
	p.d1["expires_at"] = wwap.FormatInstant(start.Add(400 * day))
	signWith(t, p.d1, p.keys[0])

	first := signWith(t, plainListing(p.id, "first", "/ops/cryo", holdNode, testStart), p.work)
	wantResult(t, "initial listing", putOne(h, first, p.evidence(true), testStart), "kept", "")
	rv := p.revoke(t, wwap.FormatInstant(testStart))
	wantResult(t, "revocation", putOne(h, rv, p.evidence(false), testStart), "kept", "")
	if err := h.Drop(digestOf(t, rv)); err != nil {
		t.Fatal(err)
	}

	later := testStart.Add(400*day + time.Second)
	if !later.Before(p.firstEnd(t)) {
		t.Fatal("test did not reach the valid tail of the delegation")
	}
	h.Expire(later)
	second := signWith(t, plainListing(p.id, "second", "/ops/cryo", holdNode, later), p.work)
	got := putOne(h, second, p.evidence(true), later)
	wantResult(t, "revoked working key during the delegation tail", got, "refused", wwap.NotAuthorized)
}

func (p *person) firstEnd(t *testing.T) time.Time {
	t.Helper()
	at, err := wwap.ParseInstant(p.d1["expires_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func TestMailboxAcceptsTileBelowRoot(t *testing.T) {
	names := make([]string, 17)
	for i := range names {
		names[i] = wwap.RawDigest([]byte(fmt.Sprintf("piece-%d", i)))
	}
	path := Path(names, 0)
	bottom := path[:16*nameBytes]
	root := path[16*nameBytes:]
	rootName := Root(names)
	if len(root) != 2*nameBytes {
		t.Fatalf("root tile has %d bytes", len(root))
	}
	w := &Waiting{File: &File{Count: 17, Size: 17 * wwap.PieceBytes, Root: rootName}}
	level, index, ok := w.accepts(root, rootName, nil)
	if !ok || level != 2 || index != 0 {
		t.Fatalf("root: level=%d index=%d ok=%v", level, index, ok)
	}
	objects := map[string]*ParcelObject{
		rootName: {Data: root, Level: level, Index: index},
	}
	level, index, ok = w.accepts(bottom, wwap.RawDigest(bottom), objects)
	if !ok || level != 1 || index != 0 {
		t.Fatalf("valid 16-name child tile: level=%d index=%d ok=%v", level, index, ok)
	}
}

func TestEndedTurnFaultRetainsBothTurns(t *testing.T) {
	h := &Heads{}
	a := &Checkpoint{Name: "turn-a", Term: 0, Epoch: 1, Root: Root(nil)}
	b := &Checkpoint{Name: "turn-b", Term: 0, Epoch: 1, Root: Root(nil)}
	if err := h.OfferTurn(a); err != nil {
		t.Fatal(err)
	}
	h.BeginTerm(1)
	if err := h.OfferTurn(b); err != nil {
		t.Fatal(err)
	}
	if !h.FaultEnded || len(h.Fault) != 2 {
		t.Fatalf("fault was not recorded: %+v", h)
	}
	turns := slices.Concat(h.EarlierTurns, []*Checkpoint{h.Turn})
	for _, name := range []string{a.Name, b.Name} {
		if !slices.ContainsFunc(turns, func(turn *Checkpoint) bool { return turn != nil && turn.Name == name }) {
			t.Errorf("contradiction evidence %s is not retained", name)
		}
	}
}

func TestFailedConsentDoesNotConsumeSignerPlace(t *testing.T) {
	h := openTest(t, countAsChecked)
	keeper := nameFor("keeper-failed-write")
	know(t, h, keeper, 0)
	book := nameFor("book-failed-write")
	shelf := &Shelf{Book: book, Terms: map[string]*BookPaper{
		book: {Type: "wwap.book", Name: book, Members: []string{keeper}, Quorum: 1},
	}}
	consent := func(at time.Time) map[string]any {
		return obj{
			"type": "wwap.book-consent", "version": int64(1), "issuer": keeper,
			"book_record": book, "issued_at": wwap.FormatInstant(at), "signatures": carrySignature(),
		}
	}
	h.Limits.Records = h.records
	first := h.OfferConsent(Put{Evidence: newEvidence(), Records: []map[string]any{consent(testStart)}}, shelf, "", testStart)[0]
	wantResult(t, "first consent without room", first, "refused", wwap.Busy)
	h.Limits.Records = h.records + 10
	second := h.OfferConsent(Put{Evidence: newEvidence(), Records: []map[string]any{consent(testStart.Add(time.Second))}}, shelf, "", testStart.Add(time.Second))[0]
	wantResult(t, "different consent after room returns", second, "kept", "")
}

func TestShrinkRunsAfterNextExpiryWasScheduled(t *testing.T) {
	s := newHalfStore(t, 2, 0)
	for i, record := range s.foreign {
		wantResult(t, "guest", s.offer(record, testStart.Add(time.Duration(i)*time.Second)), "kept", "")
	}
	s.Expire(testStart)
	if !testStart.Add(2 * time.Minute).Before(s.due) {
		t.Fatal("test did not schedule a future expiry")
	}
	s.Limits.Records = s.records - 1
	s.Expire(testStart.Add(2 * time.Minute))
	if s.records > s.Limits.Records {
		t.Fatalf("store has %d records after limit was lowered to %d", s.records, s.Limits.Records)
	}
}
