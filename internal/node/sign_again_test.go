package node

import (
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// signedOnce is a node with the rules of today that has signed its records.
func signedOnce(t *testing.T) *Node {
	t.Helper()
	c := config(t, 1)
	c.Final, c.Speed = true, 1
	n, _ := opened(t, c)
	n.choosing = false
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	return n
}

func mustRegion(t *testing.T, s string) mesh.Region {
	t.Helper()
	r, err := mesh.ParseRegion(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A change while the clock is ahead is due as soon as the doubt ends, and not at the wrong date.
func TestAChangeWhileTheClockIsAheadIsSignedAfterwards(t *testing.T) {
	n := signedOnce(t)
	look := func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.guard.Look(n.clock.Now(), n.clock.Forward())
	}
	look()
	n.clock.offset.Store((80 * 24 * time.Hour).Milliseconds())
	look()
	n.setRegion(mustRegion(t, "8/1"), "narrowed")
	n.clock.offset.Store(0)
	look()
	n.mu.Lock()
	n.guard.Contacts([]time.Duration{0, 0}, true) // the contacts agree with the clock that is right again
	may := n.maySign()
	n.mu.Unlock()
	if may != nil {
		t.Fatal(may)
	}
	if !n.signDue() {
		t.Fatalf("the change waits until %v", n.renew)
	}
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	if got := ownOf(n, "wwap.node").rec.Obj["region"]; got != "8/1" || n.signDue() {
		t.Fatalf("the record says %v, and it is due again: %v", got, n.signDue())
	}
}

// When the own record cannot be kept, the node tries again after 600 seconds, and neither at once nor after weeks.
func TestAFailedSignatureIsTriedAgain(t *testing.T) {
	for _, first := range []bool{true, false} {
		c := config(t, 1)
		c.Final, c.Speed = true, 1
		n, _ := opened(t, c)
		n.choosing = false
		if !first {
			if err := n.signRecords(); err != nil {
				t.Fatal(err)
			}
			n.takeRegion(mustRegion(t, "8/1"), "narrowed")
		}
		mesh.OfferTestHook = func(kind string, _ []byte, changing bool) {
			if kind == "newBatch" && !changing {
				panic("no change has begun")
			}
		}
		err := n.signRecords()
		mesh.OfferTestHook = nil
		if err == nil {
			t.Fatal("the panic was lost")
		}
		if n.signDue() {
			t.Error("it is due at once, so it would sign the whole time while the fault lasts")
		}
		n.clock.offset.Store((newAddress + time.Second).Milliseconds())
		if !n.signDue() {
			t.Fatalf("first record %v: the next try is in %v", first, n.renew.Sub(n.clock.Now()))
		}
		if err := n.signRecords(); err != nil {
			t.Fatal(err)
		}
		if o := ownOf(n, "wwap.node"); o == nil || !first && o.rec.Obj["region"] != "8/1" {
			t.Fatalf("first record %v: the second try kept nothing new", first)
		}
	}
}

// The unlisted record follows 600 seconds after the withdrawal of the public one, without another reason to sign.
// It waits longer while no other node has the withdrawal, because the unlisted record takes its place.
func TestTheUnlistedRecordIsDueAfterItsWait(t *testing.T) {
	n := signedOnce(t)
	n.cfg.Unlisted = true
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	if n.signDue() {
		t.Fatal("it is due before its time")
	}
	for i := 1; i <= 3; i++ {
		n.clock.offset.Store((time.Duration(i) * (newAddress + 2*time.Second)).Milliseconds())
		if !n.signDue() {
			t.Fatalf("round %d: the node looks again at %v", i, n.renew)
		}
		if err := n.signRecords(); err != nil {
			t.Fatal(err)
		}
		if o := ownOf(n, "wwap.node"); o.rec.Obj["withdrawn"] != true || n.signDue() {
			t.Fatalf("round %d: withdrawn %v although nobody has it, due at once %v", i, o.rec.Obj["withdrawn"], n.signDue())
		}
	}
	ownOf(n, "wwap.node").keys[0].known["a node"] = true
	n.clock.offset.Store((4 * (newAddress + 2*time.Second)).Milliseconds())
	if !n.signDue() {
		t.Fatalf("the unlisted record waits until %v", n.renew)
	}
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	if r := n.current(obj{"type": "wwap.node"}, n.clock.Now()); r.Obj["listed"] != false || r.Obj["withdrawn"] != false || n.signDue() {
		t.Fatalf("listed %v, withdrawn %v, due again %v", r.Obj["listed"], r.Obj["withdrawn"], n.signDue())
	}
}

// Every change of the own region is stored soon, so that a node that is killed keeps it.
func TestEveryNewRegionIsStoredSoon(t *testing.T) {
	n := signedOnce(t)
	n.changed.Store(false)
	n.setRegion(mustRegion(t, "8/1"), "narrowed")
	if !n.changed.Load() {
		t.Fatal("the region waits up to 15 seconds for the next save")
	}
}

// statedAnswer is an answer of a contact that states this region, without a signature.
func statedAnswer(n *Node, region string) *answer {
	o := obj{"as_of": wwap.FormatInstant(n.clock.Now()), "region": region}
	return &answer{Answer: &mesh.Answer{Found: &wwap.Record{Type: "wwap.found", Obj: o}}, reply: &reply{}}
}

// The region of a contact comes only from an answer that is surely its own, and the check of a region that loses a
// contact in this way comes sooner.
func TestOnlyASureAnswerMovesAContact(t *testing.T) {
	n := signedOnce(t)
	own := mustRegion(t, "0/2")
	n.takeRegion(own, "chosen")
	farContacts(n, 0, 1, "8/1")
	id, there := n.table.Contacts()[0].ID, own.Neighbour(0)
	n.regions.Begin(there)
	soon := func() bool { return n.regions.All[there.String()].Soon }
	n.regions.All[there.String()].Soon = false
	if n.learn(id, statedAnswer(n, "4/2"), false); n.table.Get(id).Region.String() != "8/1" {
		t.Fatal("an answer without a pin and a signature moved the contact")
	}
	if n.learn(id, statedAnswer(n, "c/2"), true); n.table.Get(id).Region.String() != "c/2" || soon() {
		t.Fatalf("region %v, checked sooner %v although the contact stayed in the same neighbour region", n.table.Get(id).Region, soon())
	}
	if n.learn(id, statedAnswer(n, "4/2"), true); n.table.Get(id).Region.String() != "4/2" || !soon() {
		t.Fatalf("region %v, checked sooner %v", n.table.Get(id).Region, soon())
	}
}
