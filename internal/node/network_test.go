package node

import (
	"sync/atomic"
	"testing"
	"time"
)

// After a cut of the own network the contacts have waits of up to an hour. They end when the machine has an address
// again, but not while the network is away, and not when somebody is live (MSH-028).
func TestOwnNetworkReturns(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	n.table.Now = true
	syntheticLiveContact(n, "one")
	set := func(answered time.Duration) {
		n.mu.Lock()
		defer n.mu.Unlock()
		now := n.clock.Now()
		c := n.table.Get("one")
		c.Answered, c.Fails, c.Retry = now.Add(-answered), []time.Time{now}, now.Add(time.Hour)
	}
	waits := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		return !n.table.Get("one").Retry.IsZero()
	}
	var address atomic.Value
	address.Store("192.0.2.7")
	set(time.Hour)
	go n.watchNetwork(func() string { return address.Load().(string) }, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	if !waits() {
		t.Fatal("the waits ended although nothing changed")
	}
	address.Store("")
	time.Sleep(100 * time.Millisecond)
	if !waits() {
		t.Fatal("the waits ended without a network")
	}
	address.Store("192.0.2.7")
	eventually(t, "the waits end when the network is back", 5*time.Second, func() bool { return !waits() })
	set(0)
	address.Store("198.51.100.9")
	time.Sleep(100 * time.Millisecond)
	if !waits() {
		t.Fatal("the waits ended although a contact is live")
	}
}
