package node

import (
	"flag"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

func TestQuickNowIsItsOwnSwitch(t *testing.T) {
	read := func(args ...string) (rules, error) {
		c, f := Config{}, flag.NewFlagSet("", flag.ContinueOnError)
		c.Flags(f)
		if err := f.Parse(args); err != nil {
			t.Fatal(err)
		}
		return c.resolve()
	}
	fin, err := read("-final")
	if err != nil || !fin.now || !fin.long || fin.quick != 12 || !fin.met || !fin.pack {
		t.Fatalf("-final: %+v %v", fin, err)
	}
	both, err := read("-final", "-quick", "12,met")
	if err != nil || both.now || !both.met || both.quick != 12 || !both.pack || !both.timer {
		t.Fatalf("-final -quick 12,met: %+v %v", both, err)
	}
	only, err := read("-quick", "12,now")
	if err != nil || !only.now || only.met || only.quick != 12 || only.pack {
		t.Fatalf("12,now: %+v %v", only, err)
	}
	swapped, err := read("-quick", "12,now,met")
	if err != nil || !swapped.now || !swapped.met {
		t.Fatalf("12,now,met: %+v %v", swapped, err)
	}
	if _, err := read("-quick", "12,met,later"); err == nil {
		t.Fatal("12,met,later is taken")
	}
}

func TestQuickNowArmsOneAction(t *testing.T) {
	c := config(t, 1)
	c.Quick = "12,met,now"
	n, _ := opened(t, c)
	if n.hurry == nil || !n.rules.now {
		t.Fatal(",now did not arm a wake")
	}
	n.up("nobody")
	if n.nowDone || n.nowRush {
		t.Fatal("a contact that is not live arms the publish")
	}
	n.mu.Lock()
	syntheticLiveContact(n, "a")
	syntheticLiveContact(n, "b")
	n.mu.Unlock()
	n.up("a")
	n.up("b")
	if !n.nowDone || !n.nowRush {
		t.Fatal("the first live contact did not arm one publish")
	}
	before := n.timer
	if task := n.nextTask(n.clock.Now(), 2, false); task != mesh.TaskPublish {
		t.Fatalf("task %d", task)
	}
	if n.timer != before || n.nowRush {
		t.Fatalf("timer %+v rush %v, before %+v", n.timer, n.nowRush, before)
	}
	n.up("b")
	if n.nowRush {
		t.Fatal("a second contact arms another immediate publish")
	}
	if task := n.nextTask(n.clock.Now(), 2, false); task != mesh.TaskCandidate {
		t.Fatalf("the turn after the immediate publish is %d, want a candidate", task)
	}
	begin := time.Now()
	n.await(20 * time.Second) // one second here; a signal left in the channel would return at once
	if time.Since(begin) < 700*time.Millisecond {
		t.Fatal("the wait after the immediate publish was cut")
	}
}

func TestQuickNowPublishesWhenTheContactIsAlreadyLive(t *testing.T) {
	c := config(t, 1)
	c.Quick = "12,now"
	n, _ := opened(t, c)
	n.mu.Lock()
	syntheticLiveContact(n, "holder")
	n.mu.Unlock()
	before := n.timer
	if task := n.nextTask(n.clock.Now(), 1, false); task != mesh.TaskPublish {
		t.Fatalf("task %d", task)
	}
	if n.timer != before || !n.nowDone || n.nowRush {
		t.Fatal("the immediate publish took a turn or can repeat")
	}
	if task := n.nextTask(n.clock.Now(), 1, false); task != mesh.TaskCandidate {
		t.Fatalf("the next turn is %d", task)
	}
}

func TestQuickWithoutNowDoesNotPublishEarly(t *testing.T) {
	c := config(t, 1)
	c.Final, c.Quick = true, "12,met"
	n, _ := opened(t, c)
	if n.rules.now || n.hurry != nil {
		t.Fatal("12,met includes ,now")
	}
	n.mu.Lock()
	syntheticLiveContact(n, "holder")
	n.mu.Unlock()
	n.up("holder")
	if n.nowDone || n.nowRush {
		t.Fatal("without ,now a live contact arms a publish")
	}
	if task := n.nextTask(n.clock.Now(), 1, false); task != mesh.TaskCandidate {
		t.Fatalf("task %d", task)
	}
}

func TestQuickNowEndsTheWait(t *testing.T) {
	c := config(t, 1)
	c.Quick = "12,met,now"
	n, _ := opened(t, c)
	done := make(chan struct{})
	go func() {
		n.await(time.Minute) // three seconds here
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	n.mu.Lock()
	syntheticLiveContact(n, "holder")
	n.mu.Unlock()
	n.up("holder")
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the wait after the first live contact ran on")
	}
}

// publishBegun tells whether a publishing turn has started. That is the moment the offer will follow,
// one lookup later. It is earlier than the action event, which is written after the lookup.
func publishBegun(n *Node) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, o := range n.records {
		for _, k := range o.keys {
			if !k.last.IsZero() {
				return true
			}
		}
	}
	return false
}

// firstPublishAfterContact runs one node until it has finished one action, then adds one live contact,
// and returns how long until the next publish starts. Speed is 1, so the timer wait is 5 to 15 seconds.
func firstPublishAfterContact(t *testing.T, quick string) time.Duration {
	t.Helper()
	c := config(t, 1)
	c.Final, c.Quick, c.Speed = true, quick, 1
	r := start(t, c)
	t.Cleanup(func() { r.kill() })
	eventually(t, "one action", 15*time.Second, func() bool { return len(events(r.log, "action")) >= 1 })
	if got := len(events(r.log, "action")); got != 1 {
		t.Fatalf("%d actions before the contact", got)
	}
	if publishBegun(r.Node) {
		t.Fatal("a key was published before the contact")
	}
	r.mu.Lock()
	syntheticLiveContact(r.Node, "holder")
	r.mu.Unlock()
	begin := time.Now()
	r.up("holder")
	eventually(t, "the publish starts", 20*time.Second, func() bool { return publishBegun(r.Node) })
	return time.Since(begin)
}

func TestQuickNowOffersBeforeTheTimerWait(t *testing.T) {
	if got := firstPublishAfterContact(t, "12,met,now"); got > 2*time.Second {
		t.Fatalf("with ,now the publish started %v after the contact", got)
	}
}

func TestQuickWithoutNowWaitsForTheTimer(t *testing.T) {
	if got := firstPublishAfterContact(t, "12,met"); got < 4*time.Second {
		t.Fatalf("without ,now the publish started %v after the contact", got)
	}
}
