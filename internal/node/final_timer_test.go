package node

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

func overlappingPeers(t *testing.T) (*still, *still) {
	t.Helper()
	peer := func(id int) *still {
		cfg := config(t, id)
		cfg.Final, cfg.Speed = true, 1
		return quietly(t, cfg).goes()
	}
	a, b := peer(1), peer(2)
	a.meets(t, b)
	a.table.Get(b.self.ID).Region = b.table.Own() // The two regions overlap.
	b.forget()
	return a, b
}

func TestBusyCopyWaitsOnlyForTheContact(t *testing.T) {
	a, b := overlappingPeers(t)
	b.mu.Lock()
	b.say = func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"busy","status":429,"code":"BUSY","retry_after_seconds":100}`))
		return true
	}
	b.mu.Unlock()

	ctx, _ := limitedTo(262144)
	a.actCopy(ctx, "")
	if len(b.bodies("find")) != 1 {
		t.Fatal("expected a single copy question")
	}
	a.Node.mu.Lock()
	defer a.Node.mu.Unlock()
	now := a.clock.Now()
	state := a.copies[b.self.ID]
	if state == nil || state.Step != 0 || !state.Waits.Due(now) {
		t.Fatal("a busy reply advanced the copy or started its hourly wait")
	}
	if c, _ := a.nextCopyLong(now.Add(50 * time.Second)); c != nil {
		t.Fatal("retried before the contact permitted it")
	}
	if c, notices := a.nextCopyLong(now.Add(101 * time.Second)); c == nil || c.ID != b.self.ID || notices {
		t.Fatal("ordinary copy was not due after the contact wait")
	}
}

func TestCopyRetriesAnInterruptedObject(t *testing.T) {
	for _, mode := range []string{"busy", "no reply", "not held"} {
		t.Run(mode, func(t *testing.T) {
			a, b := overlappingPeers(t)
			name := b.record("wwap.node").rec.Digest()
			path := "objects/" + strings.Replace(name, ":", "/", 1)
			item := listedItem{Name: name, Size: 1024}
			// The last answer listed one record that did not fit.
			state := &copyFrom{Filtered: true, Region: b.table.Own().String()}
			state.Step, state.Missing = len(ordinaryOrder), []listedItem{item}
			a.copies[b.self.ID] = state
			b.mu.Lock()
			b.say = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodGet {
					return false
				}
				switch mode {
				case "busy":
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"type":"about:blank","title":"busy","status":429,"code":"BUSY","retry_after_seconds":100}`))
				case "no reply":
					panic(http.ErrAbortHandler)
				case "not held":
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"type":"about:blank","title":"gone","status":404,"code":"NOT_HELD"}`))
				}
				return true
			}
			b.mu.Unlock()
			copyOnce := func() {
				ctx, _ := limitedTo(262144)
				a.actCopy(ctx, b.self.ID)
			}
			copyOnce()
			if len(b.bodies(path)) == 0 {
				t.Fatal("expected an object request")
			}
			if mode == "not held" {
				if len(state.Missing) != 0 {
					t.Fatal("retried a definite answer")
				}
				return
			}
			if len(state.Missing) != 1 || state.Missing[0] != item || !state.Waits.Due(a.clock.Now()) {
				t.Fatal("forgot the name or postponed the interrupted copy")
			}
			b.mu.Lock()
			b.say = nil
			b.mu.Unlock()
			b.forget()
			// A connection from the contact ends the retry delay (MSH-028).
			if _, code := post(t, b, a, "find", obj{"record": must(b.findRecord(question{limit: 1})).Obj, "evidence": emptyEvidence()}); code != "" {
				t.Fatal(code)
			}
			copyOnce()
			if len(b.bodies(path)) != 1 || len(state.Missing) != 0 || state.Waits.Due(a.clock.Now()) {
				t.Fatal("did not finish the pending object before starting the wait")
			}
		})
	}
}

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

func TestFinalSlotWaitSurvivesAStop(t *testing.T) {
	c := config(t, 1)
	c.Final, c.Speed = true, 1
	a, _ := opened(t, c)
	if err := a.signRecords(); err != nil {
		t.Fatal(err)
	}
	listing := ownOf(a, "wwap.listing")
	slot := mesh.SlotOf(listing.rec)
	start := a.slotNow()
	a.slotUsed(listing, start.Add(-300*time.Second))
	a.slotUsed(ownOf(a, "wwap.node"), start.Add(-600*time.Second))
	if err := a.save(); err != nil {
		t.Fatal(err)
	}
	_ = a.hold.Close()
	a.server.close()
	b, _ := opened(t, c)
	if b.slotReady(listing, b.slotNow()) {
		t.Fatal("a restart allowed a second immediate action for the listing")
	}
	if len(b.slotAt) != 1 {
		t.Fatal("kept an expired wait")
	}
	end := b.slotAt[slot].Add(600 * time.Second)
	if left := end.Sub(b.slotNow()); left > 300*time.Second {
		t.Fatalf("the wait started again on reopening: %v left", left)
	}
	if b.slotReady(listing, end.Add(-time.Nanosecond)) || !b.slotReady(listing, end) {
		t.Fatal("the saved slot wait must end at 600 seconds")
	}
}

func TestFinalSlotWaitUsesElapsedTime(t *testing.T) {
	c := config(t, 1)
	c.Final, c.Speed = true, 1
	a, _ := opened(t, c)
	if err := a.signRecords(); err != nil {
		t.Fatal(err)
	}
	listing := ownOf(a, "wwap.listing")
	a.slotUsed(listing, a.slotNow())
	a.clock.offset.Add(time.Hour.Milliseconds())
	if a.slotReady(listing, a.slotNow()) {
		t.Fatal("a change to the wall clock ended the wait")
	}
	if err := a.save(); err != nil {
		t.Fatal(err)
	}
	stored, _, err := a.read()
	if err != nil {
		t.Fatal(err)
	}
	slot := mesh.SlotOf(listing.rec)
	if mesh.SlotWait(false, stored.SlotAt[slot], a.clock.Now()) == 0 {
		t.Fatal("the saved wait did not survive a change to the wall clock")
	}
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
