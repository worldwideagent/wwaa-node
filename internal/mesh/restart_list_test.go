package mesh

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// A contact without a region is read from the disk before the table knows which rules hold. It moves to the list of the
// own region then, and can leave it when it states a region or is proven again.
func TestAStoredContactWithoutARegionCanMove(t *testing.T) {
	for _, neighbours := range []int{0, 2} {
		table := nowOwned(t)
		proveAt(t, table, "bare", 0, "", 1)
		for i := range neighbours {
			proveAt(t, table, fmt.Sprint("n", i), i+1, "0/1", int64(i+2))
		}
		b, err := json.Marshal(table)
		if err != nil {
			t.Fatal(err)
		}
		for name, move := range map[string]func(*Table){
			"states": func(x *Table) { x.States("bare", netRegion(t, "68/5")) },
			"proven": func(x *Table) { proveAt(t, x, "bare", 0, "68/5", 9) },
			"fails": func(x *Table) {
				for i := range 4 {
					x.Failed("bare", testStart.Add(time.Duration(i+1)*time.Hour))
				}
			},
		} {
			again, err := LoadTable(b, netRnd())
			if err != nil {
				t.Fatal(err)
			}
			again.UseNow()
			if again.places[bareList] != nil || again.places[ownList] == nil || again.Get("bare") == nil {
				t.Fatalf("%d others: the contact is not in the list of the own region after the start", neighbours)
			}
			move(again)
			total := 0
			for list, l := range again.places {
				total += len(l.contacts)
				for _, c := range l.contacts {
					if again.listOf(c.Region) != list {
						t.Errorf("%d others, %s: %s stands in list %d and belongs in %d", neighbours, name, c.ID, list, again.listOf(c.Region))
					}
				}
			}
			if total != len(again.Contacts()) {
				t.Errorf("%d others, %s: %d places for %d contacts", neighbours, name, total, len(again.Contacts()))
			}
		}
	}
}

// A contact that changes its list is still one of the 8 address groups while it looks for a place, as with a change of
// the own region.
func TestAContactThatMovesStillCountsForTheGroupLimit(t *testing.T) {
	table := nowOwned(t)
	for i := range 16 { // the list is full with 7 groups, so some of it are above the limit of a group
		if !proveAt(t, table, fmt.Sprint("n", i), i%7, "8/1", int64(i+1)) {
			t.Fatal(i)
		}
	}
	if !proveAt(t, table, "mover", 7, "68/5", 100) {
		t.Fatal("the eighth group found no place")
	}
	table.States("mover", netRegion(t, "8/1"))
	if table.Get("mover") == nil {
		t.Error("it lost its place although others in the list are above the group limit")
	}
	groups := map[string]int{}
	for _, c := range table.Contacts() {
		groups[c.Group]++
	}
	if fmt.Sprint(groups) != fmt.Sprint(table.groups) {
		t.Errorf("the table counts %v, and its contacts are %v", table.groups, groups)
	}
}

// A panic after evidence that found no room leaves nothing half done, so it must not end the node.
func TestNothingStoredIsNoStoreChange(t *testing.T) {
	for _, full := range []bool{true, false} {
		h := openTest(t, countAsChecked)
		p, now := newPerson(t, "no-room"), testStart.Add(time.Hour)
		one := signWith(t, plainListing(p.id, "one", "/lab/one", holdNode, testStart), p.work)
		if got := h.Offer(Put{Evidence: p.evidence(true), Records: []obj{one}}, "g", now); got[0].Status != "kept" {
			t.Fatal(got[0].JSON())
		}
		if full {
			h.Limits.Records, h.Limits.Marks, h.Limits.Bytes = 0, 0, 0
		}
		two := signWith(t, plainListing(p.id, "two", "/lab/two", holdNode, testStart), p.work)
		ev := p.evidence(true)
		ev["revocations"] = []any{p.revoke(t, wwap.FormatInstant(now.Add(-time.Minute)))}
		OfferTestHook = func(kind string, _ []byte, _ bool) {
			if kind == "rights" {
				panic("rights")
			}
		}
		var caught any
		func() {
			defer func() { caught = recover(); OfferTestHook = nil }()
			h.Offer(Put{Evidence: ev, Records: []obj{two}}, "g", now)
		}()
		if _, fatal := caught.(StorePanic); fatal == full {
			t.Errorf("no room: %v, and the panic ends the node: %v", full, fatal)
		}
		h.Close()
	}
}
