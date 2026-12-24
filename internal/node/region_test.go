package node

import (
	"context"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// The region of a contact is the one that its last answer states (section 2), also when it changed after the proof.
func TestAContactHasTheRegionOfItsLastAnswer(t *testing.T) {
	t.Parallel()
	first, second := config(t, 1), config(t, 2)
	first.Final, second.Final = true, true
	second.Peers = []string{first.Listen}
	a := start(t, first)
	defer a.kill()
	eventually(t, "the first one listens", 20*time.Second, func() bool { return len(events(a.log, "listening")) > 0 })
	b := start(t, second)
	defer b.kill()
	knows := func(want string) bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		c := b.table.Get(a.self.ID)
		return c != nil && (c.Region == nil && want == "" || c.Region != nil && c.Region.String() == want)
	}
	eventually(t, "the second one has the contact", 20*time.Second, func() bool { return knows("/0") || knows("") })
	eventually(t, "both have chosen", 20*time.Second, func() bool {
		for _, n := range []*Node{a.Node, b.Node} {
			n.mu.Lock()
			choosing := n.choosing
			n.mu.Unlock()
			if choosing {
				return false
			}
		}
		return true
	})
	for _, want := range []string{"8/1", "c/2", "/0"} {
		r, err := mesh.ParseRegion(want)
		if err != nil {
			t.Fatal(err)
		}
		a.setRegion(r, "narrowed")
		b.mu.Lock()
		p := b.table.Get(a.self.ID).Peer()
		b.mu.Unlock()
		if _, err := b.ask(context.Background(), p, question{limit: 1}); err != nil {
			t.Fatal(err)
		}
		if !knows(want) {
			b.mu.Lock()
			t.Errorf("the contact answered with region %s, and the table says %v", want, b.table.Get(a.self.ID).Region)
			b.mu.Unlock()
		}
	}
}

// A node that leaves before it has chosen its region does not choose any more. The signing of the withdrawals would wait
// for the signing of the choice, and the other way round.
func TestNoChoiceWhileLeaving(t *testing.T) {
	c := config(t, 1)
	c.Final = true
	n, _ := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	farContacts(n, 0, 3, "/0")
	n.leaving.Store(true)
	n.signing.Lock() // as leave does until its end
	defer n.signing.Unlock()
	chose := make(chan bool, 1)
	l := ownLookup(n, true)
	go func() { chose <- n.choose(l) }()
	select {
	case did := <-chose:
		if did {
			t.Fatal("a leaving node chose a region")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the choice waits for the end of leaving, which waits for the choice")
	}
}

// What changed while the node must not sign is signed as soon as it may again.
func TestAChangeWhileItMustNotSignIsSignedLater(t *testing.T) {
	c := config(t, 1)
	c.Final = true
	n, _ := opened(t, c)
	n.choosing = false
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.guard.Blocked = mesh.ClockJumped
	n.mu.Unlock()
	r, _ := mesh.ParseRegion("8/1")
	n.setRegion(r, "narrowed")
	if n.signDue() {
		t.Fatal("it wants to sign while it must not")
	}
	n.mu.Lock()
	n.guard.Blocked = ""
	n.mu.Unlock()
	if !n.signDue() {
		t.Fatal("the new region would stay out of the node record until the next renewal")
	}
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	if got := ownOf(n, "wwap.node").rec.Obj["region"]; got != "8/1" {
		t.Fatalf("the node record says region %v", got)
	}
	if n.signDue() {
		t.Fatal("it would sign again at once")
	}
}

// A choice is stored soon, so that a node that is killed does not choose again.
func TestTheChoiceIsStoredSoon(t *testing.T) {
	c := config(t, 1)
	c.Final = true
	n, _ := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	farContacts(n, 0, 3, "/0")
	l := ownLookup(n, true)
	n.changed.Store(false)
	if !n.choose(l) {
		t.Fatal("it did not choose")
	}
	if !n.changed.Load() {
		t.Fatal("the choice waits up to 15 seconds for the next save")
	}
}
