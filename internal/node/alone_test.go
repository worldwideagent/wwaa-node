package node

import (
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// Two nodes know each other and sleep for 40 minutes. By the letter of the installed MSH-036 a node without a live contact
// only tries candidates and former contacts, so they never meet again. With the rules of the package they do.
func TestTwoNodesAfterASleep(t *testing.T) {
	for _, waits := range []string{"short", "long"} {
		t.Run(waits, func(t *testing.T) {
			t.Parallel()
			set := func(c Config) Config { c.Intake, c.Final, c.Waits = "", true, waits; return c }
			ca := config(t, 1)
			a := start(t, set(ca))
			defer a.kill()
			time.Sleep(300 * time.Millisecond)
			b := start(t, set(config(t, 2, ca.Listen)))
			defer b.kill()
			live := func(r *running) int {
				r.mu.Lock()
				defer r.mu.Unlock()
				return len(r.table.Live(r.clock.Now()))
			}
			met := func() bool { return live(a) > 0 && live(b) > 0 }
			eventually(t, "the two know each other", 25*time.Second, met)
			time.Sleep(3 * time.Second) // what the start had begun is done
			for _, r := range []*running{a, b} {
				r.mu.Lock()
				for _, c := range r.table.Contacts() {
					r.table.Get(c.ID).Answered = r.clock.Now().Add(-40 * time.Minute)
				}
				r.greet = nil
				r.mu.Unlock()
			}
			if waits == "long" {
				eventually(t, "both have a live contact again", 20*time.Second, met)
				return
			}
			time.Sleep(10 * time.Second) // 200 seconds of the nodes, more than ten actions
			if live(a)+live(b) > 0 {
				t.Fatal("the present text brings them back too, so the finding is wrong")
			}
		})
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
