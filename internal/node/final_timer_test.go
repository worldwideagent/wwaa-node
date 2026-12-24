package node

import (
	"net/netip"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

func syntheticLiveContact(n *Node, id string) {
	a := mesh.Address{Binding: "https", Address: "https://192.0.2.1:7000"}
	r := mesh.Region{}
	n.table.Proven(mesh.Contact{ID: id, At: []mesh.Address{a}, Used: a, IP: netip.MustParseAddr("192.0.2.1"), Region: &r}, n.clock.Now())
}

func ownOf(n *Node, recordType string) *own {
	for _, o := range n.records {
		if o.rec.Type == recordType {
			return o
		}
	}
	return nil
}

func immediateKeys(n *Node, o *own) (count int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, k := range o.keys {
		if !k.last.IsZero() {
			count++
		}
	}
	return count
}

func publishingEnded(n *Node, o *own) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, k := range o.keys {
		if k.busy {
			return false
		}
	}
	return true
}

func TestFinalNewNodeNeedsALiveContact(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	n.cfg.Final = true
	n.rules.quick, n.rules.met = 12, true
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	now := n.clock.Now()
	if n.isNew(now) {
		t.Fatal("a node without a live contact counts as new")
	}
	for i := range 2 {
		if task := n.nextTask(now, 0, false); task != mesh.TaskCandidate {
			t.Fatalf("action %d without a live contact is task %d, want candidate", i, task)
		}
	}
}

func TestFinalPublishSoonUsesOneKeyAndOneSlotTurn(t *testing.T) {
	c := config(t, 1)
	c.Final = true
	a, _ := opened(t, c)
	if err := a.signRecords(); err != nil {
		t.Fatal(err)
	}
	close(a.ready)
	syntheticLiveContact(a, "holder")
	for _, o := range a.records {
		o.done = o.rec.Type != "wwap.listing"
	}
	o := ownOf(a, "wwap.listing")
	a.publishSoon()
	eventually(t, "the immediate publishing action ends", 5*time.Second, func() bool {
		return publishingEnded(a, o) && immediateKeys(a, o) > 0
	})
	if got := immediateKeys(a, o); got != 1 {
		t.Fatalf("immediate publish started %d keys, want one", got)
	}

	a.clock.offset.Add(1000)
	r, err := a.signSlot(a.listing("lab", labTopic+a.cfg.Name, "changed"), true)
	if err == nil {
		err = a.keepOwn(r, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	o = ownOf(a, "wwap.listing")
	a.publishSoon()
	time.Sleep(300 * time.Millisecond)
	if got := immediateKeys(a, o); got != 0 {
		t.Fatalf("a second change within 600 seconds started %d immediate keys", got)
	}

	withdrawn := a.listing("lab", labTopic+a.cfg.Name, "changed")
	withdrawn["withdrawn"] = true
	a.clock.offset.Add(1000)
	r, err = a.signSlot(withdrawn, true)
	if err == nil {
		err = a.keepOwn(r, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	o = ownOf(a, "wwap.listing")
	a.publishSoon()
	eventually(t, "a withdrawal ignores the slot wait", 5*time.Second, func() bool {
		return publishingEnded(a, o) && immediateKeys(a, o) == 1
	})
}

func TestFinalRecordSignedWithoutContactWaitsForTimer(t *testing.T) {
	c := config(t, 1)
	c.Final = true
	a, _ := opened(t, c)
	if err := a.signRecords(); err != nil {
		t.Fatal(err)
	}
	for _, o := range a.records {
		o.done = o.rec.Type != "wwap.listing"
	}
	o := ownOf(a, "wwap.listing")
	a.publishSoon()
	syntheticLiveContact(a, "holder")
	a.publishSoon()
	time.Sleep(300 * time.Millisecond)
	if got := immediateKeys(a, o); got != 0 {
		t.Fatalf("a record signed without a contact started %d immediate keys", got)
	}
	// The other records already had a turn. nextKey would otherwise take the node record, which is also waiting.
	for _, x := range a.records {
		if x == o {
			continue
		}
		for _, k := range x.keys {
			k.looked, k.last = true, a.clock.Now()
		}
	}
	close(a.ready) // an attempt waits for this, as begin would have closed it
	ctx, _ := limitedTo(65536)
	a.actPublish(ctx, false)
	if immediateKeys(a, o) == 0 {
		t.Fatal("the timer did not publish the waiting record")
	}
}

func TestFinalSignWithoutContactDoesNotSpendTheSlot(t *testing.T) {
	c := config(t, 1)
	c.Final = true
	a, _ := opened(t, c)
	if err := a.signRecords(); err != nil {
		t.Fatal(err)
	}
	a.publishSoon()
	syntheticLiveContact(a, "holder")
	a.clock.offset.Add(1000)
	r, err := a.signSlot(a.listing("lab", labTopic+a.cfg.Name, "changed"), true)
	if err == nil {
		err = a.keepOwn(r, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	o := ownOf(a, "wwap.listing")
	close(a.ready)
	a.publishSoon()
	eventually(t, "the spared slot action starts one key", 5*time.Second, func() bool {
		return publishingEnded(a, o) && immediateKeys(a, o) == 1
	})
}

func TestFinalActionsBeginWithALiveContact(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	n.cfg.Final = true
	n.rules.quick, n.rules.met = 12, true
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	now := n.clock.Now()
	if n.actionCounts(0, 0) || n.actionCounts(1, 0) {
		t.Fatal("an action with no live contact counts toward the 12")
	}
	if !n.actionCounts(1, 1) {
		t.Fatal("an action with a live contact does not count")
	}
	syntheticLiveContact(n, "holder")
	if !n.isNew(now) {
		t.Fatal("a node with a live contact and no copies is not new")
	}
	n.table.Get("holder").Answered = now.Add(-time.Hour)
	if n.isNew(n.clock.Now()) {
		t.Fatal("a contact that answered an hour ago keeps the node new")
	}
}
