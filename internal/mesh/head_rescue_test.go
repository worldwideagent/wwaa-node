package mesh

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestRescueAcrossRestart(t *testing.T) {
	history := carryNames(28)
	book := &BookPaper{Type: "wwap.book", Term: 2, Name: "recovery", Rescue: &BookRescue{Size: 20, Root: Root(history[:20])}}
	checkpoint := &Checkpoint{Term: 1, Name: "checkpoint", Size: 23, Root: Root(history[:23])}
	for _, order := range []string{"rescue first", "checkpoint first"} {
		t.Run(order, func(t *testing.T) {
			var h Heads
			rescue := func() {
				if err := h.BeginRescue(book, 20, book.Rescue.Root, noHeadTiles); err != nil {
					t.Fatal(err)
				}
			}
			offer := func() {
				if dropped, known, err := h.Offer(checkpoint, noHeadTiles); err != nil || known != "" || len(dropped) != 0 {
					t.Fatalf("offered: %v %s %v", dropped, known, err)
				}
			}
			if order == "rescue first" {
				rescue()
			} else {
				offer()
			}
			data, err := json.Marshal(&h)
			if err != nil {
				t.Fatal(err)
			}
			h = Heads{}
			if err := json.Unmarshal(data, &h); err != nil {
				t.Fatal(err)
			}
			if order == "rescue first" {
				offer()
			} else {
				rescue()
			}
			rescue()
			if len(h.Listed()) != 1 || h.Main.Name != checkpoint.Name || !slices.Equal(h.Fault, []string{checkpoint.Name, book.Name}) || h.FaultEnded || h.FaultTerm != 1 {
				t.Fatalf("%+v", h)
			}
			h.BeginTerm(3)
			if err := h.OfferTurn(&Checkpoint{Name: "next", Term: 3}); wwap.CodeOf(err) != wwap.BookConflict {
				t.Fatal(err)
			}
		})
	}
}

func TestRescueChecksMissingTiles(t *testing.T) {
	history := carryNames(40)
	book := &BookPaper{Type: "wwap.book", Name: "completed", Term: 1}
	for _, ok := range []bool{true, false} {
		names := slices.Clone(history[:21])
		if !ok {
			names[11] = wwap.RawDigest([]byte("different entry"))
		}
		h := Heads{Main: &Checkpoint{Term: 0, Name: "old", Size: 21, Root: Root(names)}}
		if err := h.BeginRescue(book, 40, Root(history), noHeadTiles); err != nil {
			t.Fatal(err)
		}
		dropped, wanted := h.Recheck(noHeadTiles)
		if len(h.Fault) != 0 || len(dropped) != 0 || !slices.Equal(wanted, []string{Root(history)}) {
			t.Fatalf("before tiles: %v %v %+v", dropped, wanted, h)
		}
		dropped, wanted = h.Recheck(headTileSource(history))
		if len(dropped) != 0 || len(wanted) != 0 || ok != (len(h.Fault) == 0) || h.FaultEnded {
			t.Fatalf("with tiles: %v %v %+v", dropped, wanted, h)
		}
	}
}

func TestRescueBindingsAndDuplicates(t *testing.T) {
	var h Heads
	history := carryNames(3)
	book := &BookPaper{Type: "wwap.book", Name: "one", Term: 2, Rescue: &BookRescue{Size: 3, Root: Root(history)}}
	if err := h.BeginRescue(book, 2, Root(history[:2]), noHeadTiles); wwap.CodeOf(err) != wwap.BindingMismatch || h.Term != 0 || len(h.Rescues) != 0 {
		t.Fatalf("different start: %v %+v", err, h)
	}
	for range 2 {
		if err := h.BeginRescue(book, 3, Root(history), noHeadTiles); err != nil || h.Term != 2 || len(h.Fault) != 0 {
			t.Fatalf("same rescue: %v %+v", err, h)
		}
	}
	book.Name = "two"
	if err := h.BeginRescue(book, 3, Root(history), noHeadTiles); err != nil || h.FaultEnded || h.FaultTerm != 1 || !slices.Equal(h.Fault, []string{"one", "two"}) {
		t.Fatalf("two rescues: %v %+v", err, h)
	}
}
