package node

import (
	"slices"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// A node that starts again keeps the known copies, the refusals and the waits of its records (MSH-036), so nothing is
// due and nothing is published again.
func TestARestartKeepsTheKnownCopies(t *testing.T) {
	c := config(t, 1)
	c.Final, c.Speed = true, 1
	n, _ := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	now := n.clock.Now()
	syntheticLiveContact(n, "contact")
	before := map[string]time.Time{}
	for i, o := range n.records {
		o.kept["x"], o.over["y"] = now, true
		for j, k := range o.keys {
			k.looked, k.known, k.refused["z"], k.then = true, copiesOf(8), true, map[string]bool{"contact": true}
			k.waits.Published(now)
			k.waits.Next = now.Add(time.Duration(60+i*10+j) * time.Minute)
			before[o.rec.Digest()+k.Kind+k.Value] = k.waits.Next
		}
	}
	if len(before) == 0 || n.keysDue(now) {
		t.Fatalf("%d keys, or one is due", len(before))
	}
	n.mu.Unlock()
	n.save()
	n.stop()
	n.server.close()

	n, _ = opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	syntheticLiveContact(n, "contact")
	for _, o := range n.records {
		if !o.done || !o.over["y"] || o.kept["x"].IsZero() {
			t.Fatalf("%s: done %v, over %v, kept %v", o.rec.Type, o.done, o.over, o.kept)
		}
		for _, k := range o.keys {
			at, ok := before[o.rec.Digest()+k.Kind+k.Value]
			if !ok || !k.waits.Next.Equal(at) || len(k.known) != 8 || !k.refused["z"] {
				t.Fatalf("%s %s: next %v, not %v, %d copies", o.rec.Type, k.Kind, k.waits.Next, at, len(k.known))
			}
			delete(before, o.rec.Digest()+k.Kind+k.Value)
		}
	}
	if len(before) != 0 || n.keysDue(n.clock.Now()) || n.poor() {
		t.Fatalf("%d keys are missing, or one is due", len(before))
	}
}

// A changed record has another digest, so all its keys are due at once, with a new wait after that.
func TestAChangedRecordIsDueAtOnce(t *testing.T) {
	n := caseNode(t)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	syntheticLiveContact(n, "contact")
	for _, o := range n.records {
		for _, k := range o.keys {
			k.looked, k.known = true, copiesOf(8)
			k.waits.Published(n.clock.Now())
		}
	}
	due := n.keysDue(n.clock.Now())
	n.mu.Unlock()
	if due {
		t.Fatal("a key is due before the change")
	}
	r, err := n.signSlot(n.listing(labListing, "/lab/other", "changed"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.keepOwn(r, true); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.keysDue(n.clock.Now()) {
		t.Fatal("the changed record is not due")
	}
}

// A contact that did not return the record is passed over: it gets it again after 24 hours, or when fewer than 4
// others returned it. It never counts as a copy again, unless it returns it.
func TestPassedOver(t *testing.T) {
	now := time.Now()
	for _, x := range []struct {
		ago      time.Duration
		returned int
		again    bool
	}{{time.Hour, 4, false}, {time.Hour, 3, true}, {25 * time.Hour, 4, true}, {23 * time.Hour, 8, false}} {
		if again := mesh.GetsAgain(now.Add(-x.ago), now, x.returned); again != x.again {
			t.Fatalf("after %v with %d: %v", x.ago, x.returned, again)
		}
	}
	n := caseNode(t)
	r := regionOf(t, "/0")
	p := mesh.Peer{ID: "peer", Region: &r}
	o := &own{rec: ownRecord(t, n, "one"), kept: map[string]time.Time{}, over: map[string]bool{"peer": true}, keys: []*ownKey{newKey(mesh.ListKey{Kind: "topic", Value: "/lab/topic"})}}
	n.records = []*own{o}
	if n.hasCopy(o, p); len(o.keys[0].known) != 0 || o.kept["peer"].IsZero() {
		t.Fatalf("known %v, kept %v", o.keys[0].known, o.kept)
	}
	if o.lacks(p) {
		t.Fatal("it gets the record beside another one")
	}
	delete(o.over, "peer")
	if n.hasCopy(o, p); !slices.Equal(namesIn(o.keys[0].known), []string{"peer"}) {
		t.Fatalf("known %v", o.keys[0].known)
	}
}
