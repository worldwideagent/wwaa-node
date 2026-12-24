package node

import (
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// TestNodeListed: the own record is listed unless -unlisted is set, and a public record
// is withdrawn first with listed true (MSH-008).
func TestNodeListed(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	if n.own("wwap.node").Obj["listed"] != true {
		t.Fatal("listed")
	}

	u, _ := opened(t, config(t, 2))
	u.cfg.Unlisted = true
	if err := u.signRecords(); err != nil {
		t.Fatal(err)
	}
	if u.own("wwap.node").Obj["listed"] != false || u.own("wwap.node").Obj["withdrawn"] == true {
		t.Fatalf("first record %+v", u.own("wwap.node").Obj["listed"])
	}

	n.cfg.Unlisted = true
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	w := n.own("wwap.node")
	if w.Obj["withdrawn"] != true || w.Obj["listed"] != true || w.Obj["region"] != nil || len(w.Arr("at")) != 0 {
		t.Fatalf("withdrawal listed %v region %v at %v withdrawn %v", w.Obj["listed"], w.Obj["region"], w.Arr("at"), w.Obj["withdrawn"])
	}
	ownOf(n, "wwap.node").keys[0].known["a node"] = true // without it the withdrawal stays: TestTheUnlistedRecordIsDueAfterItsWait
	n.clock.offset.Store(int64((newAddress + time.Minute) / time.Millisecond))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	if n.own("wwap.node").Obj["listed"] != false || n.own("wwap.node").Obj["withdrawn"] == true {
		t.Fatal("the unlisted record")
	}
}

// TestStatedRegion reads the region member of an answer (MSH-033).
func TestStatedRegion(t *testing.T) {
	r, err := mesh.ParseRegion("8/4")
	if err != nil {
		t.Fatal(err)
	}
	got := statedRegion(&wwap.Record{Obj: map[string]any{"region": "8/4"}})
	if got == nil || *got != r {
		t.Fatalf("%v", got)
	}
	if statedRegion(&wwap.Record{Obj: map[string]any{"region": nil}}) != nil {
		t.Fatal("null is a node with no region")
	}
}
