package node

import (
	"sync"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// Two nodes know each other and sleep for 40 minutes. With short waits
// there is no candidate or former contact to try. Long waits also try a
// contact whose last answer is old (MSH-036).
func TestTwoNodesAfterASleep(t *testing.T) {
	for _, waits := range []string{"short", "long"} {
		t.Run(waits, func(t *testing.T) {
			t.Parallel()
			peer := func(i int) *still {
				c := config(t, i)
				c.Intake, c.Final, c.Waits = "", true, waits
				return quietly(t, c).goes()
			}
			a, b := peer(1), peer(2)
			a.meets(t, b)
			b.meets(t, a)
			// Finish both proofs but leave the first publication pending.
			// The nodes sleep before either timer can run it.
			for _, p := range []*still{a, b} {
				p.Node.mu.Lock()
				now := p.clock.Now()
				if len(p.table.Live(now)) != 1 || !p.nowRush {
					p.Node.mu.Unlock()
					t.Fatal("expected one live contact and a pending publication")
				}
				for _, c := range p.table.Contacts() {
					p.table.Get(c.ID).Answered = now.Add(-40 * time.Minute)
				}
				p.Node.mu.Unlock()
				if p.live() != 0 {
					t.Fatal("contact is still live after sleep")
				}
			}
			var timers sync.WaitGroup
			timers.Go(a.background)
			timers.Go(b.background)
			defer func() {
				a.stop()
				b.stop()
				timers.Wait()
			}()
			if waits == "long" {
				eventually(t, "both have a live contact again", 20*time.Second, func() bool {
					return a.live() == 1 && b.live() == 1
				})
				return
			}
			eventually(t, "twelve actions on each side", 25*time.Second, func() bool {
				return len(events(a.log, "action")) >= 12 && len(events(b.log, "action")) >= 12
			})
			if a.live()+b.live() != 0 {
				t.Fatal("a timer reached a sleeping contact with short waits")
			}
		})
	}
}

func TestFirstLiveTurnAfterSleep(t *testing.T) {
	c := config(t, 1)
	c.Final = true
	n, _ := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	syntheticLiveContact(n, "a")
	n.armNow()
	if !n.nowRush {
		t.Fatal("no first publication armed")
	}
	now := n.clock.Now()
	n.table.Get("a").Answered = now.Add(-40 * time.Minute)
	if task := n.nextTask(now, 0, false); task != mesh.TaskCandidate || n.nowRush || len(n.hurry) != 0 {
		t.Fatalf("asleep: task %d, rush %v, wakes %d", task, n.nowRush, len(n.hurry))
	}
	n.table.Get("a").Answered = now
	if task := n.nextTask(now, 1, true); task != mesh.TaskPublish || !n.tookNow {
		t.Fatalf("awake: task %d, immediate %v", task, n.tookNow)
	}
}

// Without a live contact the actions take turns, and one kind that has nobody leaves its turn to the other.
func TestActionsOfANodeAlone(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	n.cfg.Final, n.table.Now, n.rules.long = true, true, true
	now := n.clock.Now()
	for i, id := range []string{"early", "late", "waits"} {
		syntheticLiveContact(n, id)
		c := n.table.Get(id)
		c.Answered = now.Add(time.Duration(i-60) * time.Minute)
		if id == "waits" {
			c.Retry = now.Add(time.Minute)
		}
	}
	if c, about, ok := n.table.AskLast(now); !ok || c.ID != "late" || (about == nil) != (n.table.Own() == nil) {
		t.Fatalf("it asks %q (%v)", c.ID, about)
	}
	for i := range 4 {
		if task := n.nextTask(now, 0, false); task != mesh.TaskCandidate || n.timer.Odd != (i%2 == 0) {
			t.Fatalf("action %d: task %d, odd %v", i, task, n.timer.Odd)
		}
	}
}

// A lookup in progress when the contact arrives can finish before the timer runs.
func TestFirstTurnAfterCopiesArrive(t *testing.T) {
	c := config(t, 1)
	c.Final = true
	n, _ := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	syntheticLiveContact(n, "a")
	n.armNow()
	if !n.nowRush {
		t.Fatal("no first publication armed")
	}
	for _, r := range n.records {
		for _, k := range r.keys {
			k.known = map[string]bool{"a": true, "b": true, "c": true, "d": true}
		}
	}
	if n.takeNow(1) || !n.nowDone || n.nowRush || len(n.hurry) != 0 {
		t.Fatal("immediate publication with four copies of every key")
	}
}
