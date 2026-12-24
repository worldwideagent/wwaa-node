package mesh

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

// The present MSH-032 is off unless Now is set. These tests fail when that path
// is missing: a contact without a region then has a list of 16, a third of an
// address group can push out a younger one, and an answer at the failure itself
// still counts.

func nowOwned(t *testing.T) *Table {
	t.Helper()
	table := NewTable("self", "public", netRegion(t, "68/5"), rand.New(rand.NewPCG(5, 6)))
	table.Now = true
	return table
}

func proveAt(t *testing.T, table *Table, id string, g int, region string, since int64) bool {
	t.Helper()
	var r *Region
	if region != "" {
		r = netRegion(t, region)
	}
	c := netProof(netPeer(id, g, 1, r), "card")
	c.Known = netAt(since)
	return table.Proven(c, netAt(since))
}

func mustHave(t *testing.T, table *Table, id string) {
	t.Helper()
	if table.Get(id) == nil {
		t.Fatalf("%s has no place", id)
	}
}

func mustMiss(t *testing.T, table *Table, id string) {
	t.Helper()
	if table.Get(id) != nil {
		t.Fatalf("%s still has a place", id)
	}
}

func TestNowMSH032(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		table := NewTable("self", "public", netRegion(t, "68/5"), netRnd())
		for i := range barePlaces {
			proveAt(t, table, fmt.Sprint("c", i), i, "", int64(i))
			mustHave(t, table, fmt.Sprint("c", i))
		}
		proveAt(t, table, "c16", 16, "", 16)
		mustMiss(t, table, "c16")
		mustHave(t, table, "c0")
	})

	t.Run("no-region", func(t *testing.T) {
		table := nowOwned(t)
		for i := range barePlaces + 1 {
			id := fmt.Sprint("c", i)
			if !proveAt(t, table, id, i, "", int64(i)) {
				t.Fatalf("%s got no place in the own list", id)
			}
		}
		if n := len(table.Contacts()); n != barePlaces+1 {
			t.Fatalf("own list holds %d contacts without a region", n)
		}
	})

	t.Run("gives-way", func(t *testing.T) {
		table := nowOwned(t)
		for i := range ownPlaces - 2 {
			id := fmt.Sprint("f", i)
			if !proveAt(t, table, id, i+2, "68/5", 100+int64(i)) {
				t.Fatal(id)
			}
		}
		if !proveAt(t, table, "bare-old", 0, "", 1) || !proveAt(t, table, "bare-new", 1, "", 50) {
			t.Fatal("a contact without a region got no place")
		}
		if !proveAt(t, table, "newcomer", 60, "68/5", 1000) {
			t.Fatal("a contact with a region took no place from one without a region")
		}
		mustMiss(t, table, "bare-new")
		mustHave(t, table, "bare-old")
		mustHave(t, table, fmt.Sprint("f", ownPlaces-3))
	})

	t.Run("seven", func(t *testing.T) {
		table := nowOwned(t)
		if !proveAt(t, table, "g-old", 1, "8/1", 100) || !proveAt(t, table, "g-young", 1, "8/1", 200) {
			t.Fatal("pair")
		}
		for i := range 6 {
			if !proveAt(t, table, fmt.Sprint("o", i), i+2, "8/1", 10+int64(i)) {
				t.Fatal("fill")
			}
		}
		if !proveAt(t, table, "g-third", 1, "8/1", 50) {
			t.Fatal("with seven groups a third of a group was refused")
		}
		mustHave(t, table, "g-old")
		mustHave(t, table, "g-young")
	})

	t.Run("third", func(t *testing.T) {
		table := nowOwned(t)
		if !proveAt(t, table, "g-old", 1, "8/1", 100) || !proveAt(t, table, "g-young", 1, "8/1", 200) {
			t.Fatal("pair")
		}
		for i := range 7 {
			if !proveAt(t, table, fmt.Sprint("o", i), i+2, "8/1", 10+int64(i)) {
				t.Fatal("fill")
			}
		}
		if proveAt(t, table, "g-third", 1, "8/1", 50) {
			t.Fatal("a third of the group was kept")
		}
		mustHave(t, table, "g-old")
		mustHave(t, table, "g-young")
	})

	t.Run("above", func(t *testing.T) {
		table := nowOwned(t)
		for i := range 3 {
			if !proveAt(t, table, fmt.Sprint("v", i), 0, "8/1", int64(i+1)) {
				t.Fatal("village")
			}
		}
		for i := range neighbourPlaces - 3 {
			if !proveAt(t, table, fmt.Sprint("n", i), i+1, "8/1", 100+int64(i)) {
				t.Fatal("fill")
			}
		}
		mustHave(t, table, "v2")
		if !proveAt(t, table, "newcomer", 40, "8/1", 1000) {
			t.Fatal("nobody above the group limit gave up a place")
		}
		mustMiss(t, table, "v2")
		mustHave(t, table, "v0")
		mustHave(t, table, "v1")
		mustHave(t, table, fmt.Sprint("n", neighbourPlaces-4))
	})

	t.Run("not-tried", func(t *testing.T) {
		table := nowOwned(t)
		for i := range ownPlaces {
			if !proveAt(t, table, fmt.Sprint("p", i), i, "68/5", 0) {
				t.Fatal("fill")
			}
		}
		now := netAt(1000)
		if !table.Introduce(netPeer("human", 80, 1, nil), "card", now) {
			t.Fatal("the person was not stored")
		}
		if p, ok := table.NextCandidate(now); ok {
			t.Fatalf("tried %s though the own list has no place for it", p.ID)
		}
		if table.Candidates() != 1 {
			t.Fatal("the person left the list")
		}
	})

	t.Run("lost", func(t *testing.T) {
		lost := func() *Table {
			t.Helper()
			table := nowOwned(t)
			if !proveAt(t, table, "a", 1, "68/5", 0) || !proveAt(t, table, "b", 2, "68/5", 0) {
				t.Fatal("pair")
			}
			return table
		}
		table := lost()
		table.Failed("a", netAt(0))
		table.Failed("a", netAt(300))
		table.Answered("b", netAt(500))
		if !table.Failed("a", netAt(600)) {
			t.Fatal("three failures over 10 minutes, with an answer between the last two, kept the place")
		}

		table = lost()
		table.Failed("a", netAt(0))
		table.Failed("a", netAt(300))
		table.Answered("b", netAt(400))
		if table.Failed("a", netAt(599)) {
			t.Fatal("three failures in under 10 minutes lost the place")
		}

		table = lost()
		table.Failed("a", netAt(0))
		table.Failed("a", netAt(300))
		table.Answered("b", netAt(600))
		if table.Failed("a", netAt(600)) {
			t.Fatal("an answer at the same instant as the last failure is between the last two")
		}

		table = lost()
		table.Failed("a", netAt(0))
		table.Failed("a", netAt(300))
		table.Get("a").Answered = netAt(500)
		if table.Failed("a", netAt(600)) {
			t.Fatal("the contact's own answer counted as another contact")
		}

		table = lost()
		table.Failed("a", netAt(0))
		table.Failed("a", netAt(300))
		table.Code("a")
		table.Failed("a", netAt(900))
		table.Answered("b", netAt(1000))
		if table.Failed("a", netAt(1200)) {
			t.Fatal("an error code did not begin the row of failures again")
		}
		table.Answered("b", netAt(1500))
		if !table.Failed("a", netAt(1800)) {
			t.Fatal("three failures after an error code kept the place")
		}
	})
}
