package node

import (
	"slices"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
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

// A shortage of copies can shorten the wait for a missing copy,
// but never the wait for an explicit refusal (MSH-035).
func TestNotWantedAcrossRestarts(t *testing.T) {
	cfg := config(t, 1)
	cfg.Final, cfg.Speed = true, 1
	n, _ := opened(t, cfg)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	r := regionOf(t, "/0")
	p := mesh.Peer{ID: "peer", Region: &r}
	listing := ownOf(n, "wwap.listing")
	if len(listing.keys) < 2 {
		t.Fatal("need a listing with two keys")
	}
	f := &offer{records: []*own{listing}, key: listing.keys[0]}
	n.refusedBy(f, 0, p, wwap.Busy)
	if len(n.offerFor(listing, p, newLoad(262144)).records) == 0 {
		t.Fatal("a busy node got the one-day wait")
	}
	n.refusedBy(f, 0, p, wwap.NotWanted)
	for _, k := range listing.keys {
		if !k.refused[p.ID] {
			t.Fatalf("missing refusal for %s", k.Kind)
		}
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	n.stop()
	n.server.close()
	again, _ := opened(t, cfg)
	if err := again.signRecords(); err != nil {
		t.Fatal(err)
	}
	same := ownOf(again, "wwap.listing")
	if same.rec.Digest() != listing.rec.Digest() {
		t.Fatal("revision changed at restart")
	}
	if len(again.offerFor(same, p, newLoad(262144)).records) != 0 {
		t.Fatal("offered the refused revision after restart")
	}
	if len(again.offerFor(same, mesh.Peer{ID: "other", Region: &r}, newLoad(262144)).records) == 0 {
		t.Fatal("another peer inherited the refusal")
	}
	with := ownOf(again, "wwap.node")
	if got := again.offerFor(with, p, newLoad(262144)); len(got.records) != 1 || got.records[0] != with {
		t.Fatal("a packed offer included a refused record")
	}
	changed := &own{rec: ownRecord(t, again, same.rec.Str("listing_id"))}
	if len(again.offerFor(changed, p, newLoad(262144)).records) == 0 {
		t.Fatal("a new record inherited the refusal")
	}
	again.clock.offset.Add((24 * time.Hour).Milliseconds())
	if len(again.offerFor(same, p, newLoad(262144)).records) == 0 {
		t.Fatal("kept refusing after a day")
	}
}
