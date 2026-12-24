package mesh

import (
	"testing"
	"time"
)

func TestPlaceChoiceUsesFewestCopiesAndCountsContradictionOnce(t *testing.T) {
	h := openTest(t, countAsChecked)
	k := ListKey{Kind: "object", Value: "x"}
	at := func(slot string, pos uint64, groups ...string) *item {
		return &item{Name: slot, Type: "wwap.node", Slot: slot, Issuer: "one", Keys: []ListKey{k}, Pos: pos,
			Since: testStart.Add(time.Duration(pos) * time.Second), Offered: testStart, Right: foreverForTest(), Brought: groups}
	}
	h.drawn = func(slot string) uint64 { return map[string]uint64{"s1": 1, "s2": 2, "s3": 3, "s4": 4, "s5": 5}[slot] }
	list := []*item{at("s1", 1, "x"), at("s2", 2, "x"), at("s3", 3, "x"), at("s4", 4, "x", "a")}
	newcomer := at("s5", 5, "c")
	if got := h.loser(list, newcomer, k, testStart.Add(5*time.Second), false); got != list[2] {
		t.Fatalf("loser is %v, want s3", got)
	}

	h.keyPlaces = 40
	second := at("s4", 6, "a")
	second.Name = "s4#second"
	for _, it := range append(list, second) {
		h.insert(it)
	}
	for i := 5; i <= 15; i++ {
		h.insert(at("s"+string(rune('a'+i-5)), uint64(i+10), "g"))
	}
	last := at("s16", 30, "g")
	if _, ok := h.placeAt(last, nil, k, testStart); !ok {
		t.Fatal("two records of a contradiction count twice toward the issuer limit")
	}
}

func foreverForTest() time.Time { return testStart.Add(1000 * day) }
