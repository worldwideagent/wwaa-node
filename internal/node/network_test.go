package node

import (
	"math/rand/v2"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// MSH-028. An attempt can still be waiting when the network changes again.
// All callers follow the new deadline, even when it is earlier than the old one.
func TestNetworkReturnsWhileWaiting(t *testing.T) {
	for _, first := range []time.Duration{2 * time.Second, 59 * time.Second} {
		t.Run(first.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rng := rand.New(rand.NewPCG(28, 62))
				n := &Node{clock: NewClock(1, ""), rnd: rng, attemptAfter: first}
				log := new(sink)
				n.cfg.Out = log
				n.table = mesh.NewTable("a", "test", nil, rng)
				done := make(chan time.Duration, 2)
				for range 2 {
					go func() {
						if err := n.waitAttemptGate(t.Context()); err != nil {
							t.Error(err)
						}
						done <- n.clock.Forward()
					}()
				}
				synctest.Wait()
				time.Sleep(time.Second)
				n.networkReturned()
				want := n.attemptAfter
				waits := events(log, "first_wait")
				if len(waits) != 1 || waits[0]["reason"] != "network" || number(waits[0], "after_start_ms") != 1000 ||
					number(waits[0], "due_ms") != float64(want.Milliseconds()) || want == first {
					t.Fatalf("deadline %v after network return, got %v", want, waits)
				}
				for range 2 {
					if got := <-done; got != want {
						t.Errorf("attempt at %v, want %v after the second return", got, want)
					}
				}
			})
		})
	}
}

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

// A computer that slept for more than 60 seconds has the same address when it wakes, and its contacts are asked again
// at once. A shorter sleep and a clock that is set back change nothing, nor does a sleep while a contact is live.
func TestOwnNetworkReturnsAfterSleep(t *testing.T) {
	for _, c := range []struct {
		name     string
		jump     time.Duration
		answered time.Duration
		address  string
		ends     bool
	}{
		{"59 seconds", 59 * time.Second, time.Hour, "192.0.2.7", false},
		{"62 seconds", 62 * time.Second, time.Hour, "192.0.2.7", true},
		{"8 hours", 8 * time.Hour, time.Hour, "192.0.2.7", true},
		{"clock set back", -8 * time.Hour, time.Hour, "192.0.2.7", false},
		{"no network after waking", 8 * time.Hour, time.Hour, "", false},
		{"clock set forward, contact live", 2 * time.Minute, 0, "192.0.2.7", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, _ := opened(t, config(t, 1))
			n.table.Now = true
			syntheticLiveContact(n, "one")
			n.mu.Lock()
			now := n.clock.Now()
			one := n.table.Get("one")
			one.Answered, one.Fails, one.Retry = now.Add(-c.answered), []time.Time{now}, now.Add(24*time.Hour)
			n.mu.Unlock()
			var looks atomic.Int32
			if !n.startTask(func() {
				n.watchNetwork(func() string { looks.Add(1); return c.address }, 5*time.Millisecond)
			}) {
				t.Fatal("the node is closed")
			}
			eventually(t, "the first looks", 5*time.Second, func() bool { return looks.Load() > 2 })
			n.clock.offset.Add(c.jump.Milliseconds()) // the wall clock moves and the forward clock does not, as in sleep
			seen := looks.Load()
			eventually(t, "looks after the sleep", 5*time.Second, func() bool { return looks.Load() > seen+3 })
			n.mu.Lock()
			ended := n.table.Get("one").Retry.IsZero()
			n.mu.Unlock()
			if ended != c.ends {
				t.Fatalf("the waits ended: %v, want %v", ended, c.ends)
			}
		})
	}
}
