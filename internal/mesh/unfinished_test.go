package mesh

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// panicsAt runs work, panics where the store reaches this place, and gives what came out of work.
func panicsAt(t *testing.T, place string, work func()) (caught any) {
	t.Helper()
	reached := false
	OfferTestHook = func(kind string, _ []byte, _ bool) {
		if kind == place {
			reached = true
			panic("test at " + place)
		}
	}
	defer func() {
		OfferTestHook = nil
		if caught = recover(); !reached {
			t.Fatalf("%s was not reached", place)
		}
	}()
	work()
	return nil
}

// A delegation that is offered as a record renews the rights too. A panic there comes after the delegation was stored.
func TestAPanicWhileRightsAreRenewedAfterAnOfferedDelegation(t *testing.T) {
	h := openTest(t, countAsChecked)
	p := newPerson(t, "offered-delegation")
	now := testStart.Add(time.Hour)
	if got := h.Offer(Put{Evidence: newEvidence(), Records: []obj{p.first}}, "a", now)[0]; got.Status != "kept" {
		t.Fatal(got.JSON())
	}
	caught := panicsAt(t, "rights", func() { h.Offer(Put{Evidence: p.evidence(false), Records: []obj{p.d1}}, "a", now) })
	if _, ok := caught.(StorePanic); !ok {
		t.Fatalf("no StorePanic but %v, delegation in the store: %v", caught, h.Has(digestOf(t, p.d1)))
	}
}

// A change that broke off is not there after the next start.
func TestAnUnfinishedChangeIsNotReadAgain(t *testing.T) {
	dir, name := t.TempDir(), wwap.RawDigest([]byte("x"))
	open := func() *Holder {
		h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2)))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := open()
	if panicsAt(t, "commit", func() { h.Offer(Put{Objects: [][]byte{[]byte("x")}}, "a", testStart) }) == nil {
		t.Fatal("the store went on")
	}
	if again := open(); again.Has(name) {
		t.Fatal("the unfinished change is read at the next start")
	}
}

// A contact that states another region goes to the list of that region, and one that states none has none.
func TestAContactMovesToTheListOfItsNewRegion(t *testing.T) {
	region := func(s string) *Region {
		r, err := ParseRegion(s)
		if err != nil {
			t.Fatal(err)
		}
		return &r
	}
	tab := NewTable("self", "public", region("8/1"), rand.New(rand.NewPCG(1, 2)))
	tab.Now = true
	a := Address{Binding: "https", Address: "https://198.51.100.1:7000"}
	tab.Proven(Contact{ID: "a", At: []Address{a}, Used: a, IP: netip.MustParseAddr("198.51.100.1"), Region: region("8/1")}, testStart)
	if tab.places[ownList] == nil {
		t.Fatal("not in the list of the own region")
	}
	if !tab.States("a", region("0/1")) {
		t.Fatal("no change")
	}
	if tab.places[ownList] != nil || tab.places[tab.listOf(region("0/1"))] == nil {
		t.Fatalf("the contact stays in the list of its old region: %v", tab.places)
	}
	if !tab.States("a", nil) || tab.Get("a").Region != nil {
		t.Fatal("an answer without a region leaves the old one")
	}
}
