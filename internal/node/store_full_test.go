package node

import (
	"testing"
	"time"
)

// A store in which the region of the node does not fit: the node keeps what it has, stops copying, answers covers false
// and tells the owner once. With room again it copies everything anew (MSH-037, MSH-038).
func TestAFullStoreEndsTheCopying(t *testing.T) {
	t.Parallel()
	conf := config(t, 1)
	conf.Final = true
	a, b := quietly(t, conf).goes(), quietly(t, config(t, 2)).goes()
	a.Node.mu.Lock()
	a.Node.choosing = false // it has its region
	a.hold.SetRegion(a.table.Own())
	a.Node.mu.Unlock()
	for i := range 4 {
		b.meets(t, quietly(t, config(t, i+3)).goes())
	}
	a.meets(t, b)
	held := func(n *still) (all int) {
		n.Node.mu.Lock()
		defer n.Node.mu.Unlock()
		return len(n.hold.Records(n.clock.Now()))
	}
	copies := func() {
		for range 6 {
			a.actCopy(withPurpose(t.Context(), purpose{load: newLoad(262144)}), "")
		}
	}
	before := held(a)
	a.Node.mu.Lock()
	most := a.hold.Limits.Records
	a.hold.Limits.Records = before + 2
	a.Node.mu.Unlock()
	copies()
	a.Node.mu.Lock()
	full, now := a.covers.Full, a.clock.Now()
	covers := a.covers.Covers(a.table.Own(), now)
	a.Node.mu.Unlock()
	if !full || covers || held(a) < before || held(a) > before+2 {
		t.Fatalf("full %v, covers %v, %d records after %d", full, covers, held(a), before)
	}
	asked := len(b.bodies("find"))
	copies()
	if got := len(b.bodies("find")); got != asked {
		t.Errorf("%d more questions while the store is full", got-asked)
	}
	if e := events(a.log, "error"); len(e) != 1 || e[0]["code"] != "STORE_FULL" {
		t.Errorf("the owner heard %v", e)
	}
	a.Node.mu.Lock()
	a.hold.Limits.Records = most
	still := a.fullLocked(a.clock.Now())
	a.Node.mu.Unlock()
	copies()
	if still || held(a) < held(b) || len(events(a.log, "store_has_room")) != 1 {
		t.Errorf("full %v, %d records and %d at the other node", still, held(a), held(b))
	}
	a.Node.mu.Lock()
	defer a.Node.mu.Unlock()
	if a.covers.Room.IsZero() || a.covers.Room.Sub(now) > time.Hour {
		t.Errorf("room since %v", a.covers.Room)
	}
}
