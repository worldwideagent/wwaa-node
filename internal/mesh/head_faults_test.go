package mesh

import (
	"fmt"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func headTileSource(names []string) TileSource {
	store := map[string][]byte{}
	for i := range names {
		path := Path(names, uint64(i))
		count, index := uint64(len(names)), uint64(i)
		for len(path) > 0 {
			group := index / tileNames
			size := min(uint64(tileNames), count-tileNames*group) * nameBytes
			tile := path[:size]
			store[wwap.RawDigest(tile)] = tile
			path = path[size:]
			index = group
			count = tilesFor(count)
		}
	}
	return func(name string) ([]byte, bool) {
		tile, ok := store[name]
		return tile, ok
	}
}

func noHeadTiles(string) ([]byte, bool) { return nil, false }

func TestEndedCheckpointFaultAllowsLaterHistory(t *testing.T) {
	honest := carryNames(55)
	rogue := append([]string(nil), honest[:40]...)
	rogue[39] = wwap.RawDigest([]byte("different entry"))
	h := &Heads{Main: &Checkpoint{Name: "t1-main", Term: 1, Size: 50, Root: Root(honest[:50])}, Term: 1}
	old := &Checkpoint{Name: "t0-honest", Term: 0, Size: 40, Root: Root(honest[:40]), Group: "g1"}
	other := &Checkpoint{Name: "t0-rogue", Term: 0, Size: 40, Root: Root(rogue), Group: "g2"}
	if _, _, err := h.Offer(old, noHeadTiles); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Offer(other, noHeadTiles); err != nil {
		t.Fatal(err)
	}
	if !h.FaultEnded || h.FaultTerm != 0 {
		t.Fatalf("fault term %d, ended %v", h.FaultTerm, h.FaultEnded)
	}
	later := &Checkpoint{Name: "t1-next", Term: 1, Size: 55, Root: Root(honest), Group: "g3"}
	if _, _, err := h.Offer(later, headTileSource(honest)); err != nil {
		t.Fatal(err)
	}
	if h.Main != later || !h.FaultEnded {
		t.Fatalf("main %+v, fault term %d, ended %v", h.Main, h.FaultTerm, h.FaultEnded)
	}
}

func TestCrossTermAndRecheckedFaultsBelongToEndedTerm(t *testing.T) {
	honest := carryNames(55)
	rogue := append([]string(nil), honest[:40]...)
	rogue[0] = wwap.RawDigest([]byte("different first entry"))

	h := &Heads{Main: &Checkpoint{Name: "t1-main", Term: 1, Size: 40, Root: Root(honest[:40])}, Term: 1}
	old := &Checkpoint{Name: "t0-bad", Term: 0, Size: 40, Root: Root(rogue), Group: "g1"}
	if _, _, err := h.Offer(old, noHeadTiles); err != nil {
		t.Fatal(err)
	}
	if h.FaultTerm != 0 || !h.FaultEnded {
		t.Fatalf("cross-term fault term %d, ended %v", h.FaultTerm, h.FaultEnded)
	}

	h = &Heads{Main: &Checkpoint{Name: "t1-main", Term: 1, Size: 50, Root: Root(honest[:50])}, Term: 1}
	a := &Checkpoint{Name: "t0-a", Term: 0, Size: 20, Root: Root(honest[:20]), Group: "g1"}
	b := &Checkpoint{Name: "t0-b", Term: 0, Size: 40, Root: Root(rogue), Group: "g2"}
	if _, _, err := h.Offer(a, noHeadTiles); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Offer(b, noHeadTiles); err != nil {
		t.Fatal(err)
	}
	h.Recheck(headTileSource(rogue))
	if h.FaultTerm != 0 || !h.FaultEnded {
		t.Fatalf("rechecked fault term %d, ended %v", h.FaultTerm, h.FaultEnded)
	}
	later := &Checkpoint{Name: "t1-next", Term: 1, Size: 55, Root: Root(honest), Group: "g3"}
	if _, _, err := h.Offer(later, noHeadTiles); err != nil {
		t.Fatal(err)
	}
	h.Recheck(headTileSource(honest))
	if h.Main != later {
		t.Fatalf("recheck did not advance the later term: %+v", h.Main)
	}
}

func TestEarlierEpochTurnEquivocationIsFault(t *testing.T) {
	h := &Heads{}
	root := Root(nil)
	one := &Checkpoint{Name: "turn-e1-a", Epoch: 1, Root: root, IssuedAt: carryNow}
	two := &Checkpoint{Name: "turn-e2", Epoch: 2, Root: root, IssuedAt: carryNow.Add(time.Minute)}
	otherOne := &Checkpoint{Name: "turn-e1-b", Epoch: 1, Root: root, IssuedAt: carryNow.Add(2 * time.Minute)}
	for _, turn := range []*Checkpoint{one, two, otherOne} {
		if err := h.OfferTurn(turn); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.Fault) != 2 {
		t.Fatalf("no proof for two turns of epoch 1: %+v", h)
	}
}

func TestTurnChecksEmptyHistoryRoot(t *testing.T) {
	record := func(root string) map[string]any {
		return map[string]any{
			"type": "wwap.turn", "version": int64(1), "term": "0", "epoch": "1",
			"start": map[string]any{"size": "0", "root": root}, "issued_at": wwap.FormatInstant(carryNow),
		}
	}
	if _, err := TurnOf(record(carryID(1)), ""); wwap.CodeOf(err) != wwap.BindingMismatch {
		t.Fatalf("wrong empty root: %v", err)
	}
	if _, err := TurnOf(record(Root(nil)), ""); err != nil {
		t.Fatalf("empty history: %v", err)
	}
}

func TestContinuedRefusedCheckpointIsNotHidden(t *testing.T) {
	names := carryNames(50)
	h := &Heads{Main: &Checkpoint{Name: "m1", Size: 10, Root: Root(names[:10])}}
	loose := &Checkpoint{Name: "l1", Size: 20, Root: Root(names[:20]), Group: "g1", Seen: carryNow}
	refused := &Checkpoint{Name: "l2", Size: 30, Root: Root(names[:30]), Group: "g1", Seen: carryNow}
	if _, _, err := h.Offer(loose, noHeadTiles); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Offer(refused, noHeadTiles); wwap.CodeOf(err) != wwap.Busy {
		t.Fatalf("second loose checkpoint: %v", err)
	}
	next := &Checkpoint{Name: "m2", Size: 50, Root: Root(names), Group: "g2", Seen: carryNow.Add(time.Hour)}
	if _, _, err := h.Offer(next, headTileSource(names)); err != nil {
		t.Fatal(err)
	}
	if h.Hidden(nil, carryNow.Add(25*time.Hour)) {
		t.Fatal("connected history is reported as hidden")
	}
}

// A book that goes on for long keeps the newest turns, and the next writer is never refused for the number of them.
func TestManyTurnsDropTheOldest(t *testing.T) {
	h := &Heads{}
	for epoch := range uint64(3 * headMaxTurns) {
		if err := h.OfferTurn(&Checkpoint{Name: fmt.Sprint("turn-", epoch), Epoch: epoch, Root: Root(nil), IssuedAt: carryNow}); err != nil {
			t.Fatal(epoch, err)
		}
	}
	if n := len(h.EarlierTurns) + 1; n > headMaxTurns || h.Turn.Epoch != 3*headMaxTurns-1 {
		t.Fatalf("%d turns, the newest is %d", n, h.Turn.Epoch)
	}
	if h.OfferTurn(&Checkpoint{Name: "another", Epoch: 3*headMaxTurns - 100, Root: Root(nil), IssuedAt: carryNow}); len(h.Fault) != 2 {
		t.Fatal("two turns of a recent epoch are no proof")
	}
}
