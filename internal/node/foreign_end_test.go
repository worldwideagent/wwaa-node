package node

import (
	"bytes"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// checkExit replaces foreignExit for one test and tells how it was called.
func checkExit(t *testing.T, n *Node) (exited *int, held *bool) {
	t.Helper()
	exited, held = new(int), new(bool)
	old := foreignExit
	foreignExit = func(code int) {
		*exited = code
		if *held = !n.mu.TryLock(); !*held {
			n.mu.Unlock()
		}
	}
	t.Cleanup(func() { foreignExit = old })
	return exited, held
}

func TestForeignSaveFreesTheLock(t *testing.T) {
	n, _ := opened(t, config(t, 120))
	n.records = append(n.records, &own{foreign: true}) // its reader panics
	err := n.save()
	free := n.mu.TryLock()
	n.records = nil
	if free {
		n.mu.Unlock()
	}
	if !free || err == nil {
		t.Fatalf("after a panic in save: lock free %v, error %v", free, err)
	}
}

// A handler of the operator that keeps an own record ends the node too when the change of the store breaks off.
func TestForeignOwnRecordEndsOnTheMark(t *testing.T) {
	n, log := opened(t, config(t, 121))
	exited, held := checkExit(t, n)
	mesh.OfferTestHook = func(kind string, _ []byte, changing bool) {
		if kind == "commit" && changing {
			panic("own change")
		}
	}
	defer func() { mesh.OfferTestHook = nil }()
	err := n.signRecords()
	got := events(log, "foreign_panic")
	if err == nil || *exited != 1 || !*held || len(got) == 0 || got[0]["place"] != "own/keep" || got[0]["fatal"] != true {
		t.Fatalf("err=%v exit=%d held=%v log=%v", err, *exited, *held, got)
	}
	assertUnlocked(t, n)
}

func TestForeignPackSkipsOneStoredRecord(t *testing.T) {
	n, _ := opened(t, config(t, 124))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	marked, _ := wwap.Canonical(n.own("wwap.listing").Obj)
	hits := 0
	foreignTestHook = func(place string, raw []byte) {
		if place == "pack/stored" && bytes.Equal(raw, marked) {
			hits++
			panic("stored record")
		}
	}
	b, err := n.pack()
	foreignTestHook = nil
	if err != nil || hits == 0 {
		t.Fatalf("hits=%d err=%v", hits, err)
	}
	puts, _, _, err := mesh.ReadPack(b)
	if err != nil {
		t.Fatal(err)
	}
	node := false
	for _, p := range puts {
		for _, o := range p.Records {
			if o["type"] == "wwap.listing" {
				t.Fatal("the marked record is in the pack")
			}
			node = node || o["type"] == "wwap.node"
		}
	}
	if !node {
		t.Fatal("the other record is missing from the pack")
	}
	assertUnlocked(t, n)
}

func TestForeignEndsOnTheMark(t *testing.T) {
	for _, place := range []string{"answer/offer", "operator/offer"} {
		t.Run(place, func(t *testing.T) {
			n, log := opened(t, config(t, 125))
			other := testOtherNode(t, n.cfg.Mesh)
			listing := other.own("wwap.listing")
			exited, held := checkExit(t, n)
			mesh.OfferTestHook = func(kind string, _ []byte, changing bool) {
				if kind == "commit" && changing {
					panic("change")
				}
			}
			defer func() { mesh.OfferTestHook = nil }()
			if place == "answer/offer" {
				n.offerLocked([]*wwap.Record{listing}, other.self.EvidenceSnapshot(), "peer", nil, n.clock.Now())
			} else {
				b, _ := wwap.Canonical(obj{"record": listing.Obj, "evidence": other.self.EvidenceSnapshot()})
				_, _ = n.PutBytes(b)
			}
			got := events(log, "foreign_panic")
			if *exited != 1 || !*held || len(got) != 1 || got[0]["place"] != place || got[0]["fatal"] != true {
				t.Fatalf("exit=%d held=%v log=%v", *exited, *held, got)
			}
		})
	}
}
