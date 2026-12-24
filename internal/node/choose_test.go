package node

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// farContacts gives the node live contacts that nobody can reach, each in an address group of its own.
func farContacts(n *Node, from, count int, region string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	r, _ := mesh.ParseRegion(region)
	for i := from; i < from+count; i++ {
		ip := fmt.Sprintf("198.%d.2.1", 20+i)
		a := mesh.Address{Binding: "https", Address: "https://" + ip + ":7000"}
		id := mesh.KeyOf("id", ip)
		n.table.Proven(mesh.Contact{ID: fmt.Sprintf("shake256-512:%x", id[:]), At: []mesh.Address{a}, Used: a, IP: netip.MustParseAddr(ip), Region: &r}, n.clock.Now())
	}
}

func ownLookup(n *Node, answered bool) *mesh.Lookup {
	n.mu.Lock()
	defer n.mu.Unlock()
	l := n.lookingFor(mesh.KeyOf("id", n.self.ID), []string{"wwap.node"}, mesh.Goal{}, 0).l
	if p, ok := l.Next(); ok && answered {
		l.Take(p.ID, true, p.Region, nil, 0, 0)
	}
	return l
}

// A new node chooses its region after the first lookup of its own id key that brought an answer (MSH-038).
func TestANewNodeChoosesItsRegion(t *testing.T) {
	for _, c := range []struct {
		contacts, bits int
		answered, left bool
	}{{33, 0, false, true}, {32, 3, true, false}, {31, 0, true, false}} {
		t.Run(fmt.Sprint(c), func(t *testing.T) {
			cfg := config(t, 1)
			cfg.Final = true
			n, _ := opened(t, cfg)
			if err := n.signRecords(); err != nil {
				t.Fatal(err)
			}
			farContacts(n, 0, c.contacts, "/0")
			n.mu.Lock()
			for i, x := range n.table.Contacts() { // the lower median is 3 bits
				r := mesh.OfKey(mesh.KeyOf("id", x.ID)).First([]int{1, 3, 5}[i%3])
				n.table.Get(x.ID).Region = &r
			}
			n.mu.Unlock()
			first := ownOf(n, "wwap.node")
			changed := n.choose(ownLookup(n, c.answered))
			if own := n.table.Own(); own.Bits != c.bits || changed != !c.left || n.choosing != c.left {
				t.Fatalf("region %s, changed %v, still choosing %v", own, changed, n.choosing)
			}
			if said, ok := ownOf(n, "wwap.node").rec.Obj["region"].(string); ok == c.left || ok && said != n.table.Own().String() {
				t.Fatalf("the record says %v", said) // none before the choice
			}
			r := &round{holders: map[string]string{"the first contact": "a group"}}
			next, id := n.nowSays(first, first.keys[0], r)
			if (next != nil) != changed || changed && (next.rec.Str("region") != n.table.Own().String() || !next.done || !id.busy || id.round != r || len(r.holders) > 0) {
				t.Fatalf("the round goes on with %v and holders %v", next, r.holders) // nobody has the new revision yet
			}
			n.save()
			if f, _, _ := n.read(); f.Choosing != c.left {
				t.Fatalf("after a restart it would choose: %v", f.Choosing)
			}
			if again := n.choose(ownLookup(n, true)); again && !c.left {
				t.Fatal("it chose twice")
			}
		})
	}
}

// The first contact gets the record before the lookup, and its new revision once the node has chosen its region.
func TestTheFirstContactLearnsTheChosenRegion(t *testing.T) {
	t.Parallel()
	first, second, c := config(t, 2), config(t, 3), config(t, 1)
	first.Final, second.Final, c.Final = true, true, true
	first.Peers = []string{second.Listen}
	b := start(t, second)
	defer b.kill()
	eventually(t, "the second one listens", 20*time.Second, func() bool { return len(events(b.log, "listening")) > 0 })
	a := start(t, first)
	defer a.kill()
	eventually(t, "the two know each other", 20*time.Second, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return len(a.table.Contacts()) == 1
	})
	eventually(t, "both ways", 20*time.Second, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.table.Contacts()) == 1
	})
	for _, n := range []*Node{a.Node, b.Node} { // otherwise their own choice comes after the region that they get below
		eventually(t, "the older ones have chosen", 20*time.Second, func() bool {
			n.mu.Lock()
			defer n.mu.Unlock()
			return !n.choosing
		})
	}
	same := c
	same.Dir = t.TempDir()
	twin, _ := opened(t, same)                                  // the same identity, never started
	half := mesh.OfKey(mesh.KeyOf("id", twin.self.ID)).First(1) // the half with the key of the newcomer
	for i, n := range []*Node{a.Node, b.Node} {
		n.setRegion(half, "narrowed")
		farContacts(n, 15*i, 15, half.String())
	}
	c.Peers = []string{a.cfg.Listen}
	d := start(t, c)
	defer d.kill()
	eventually(t, "its new revision at the first contact", 30*time.Second, func() bool {
		d.mu.Lock()
		own, chosen := d.table.Own().String(), !d.choosing && d.table.Own().Bits == 1
		d.mu.Unlock()
		if !chosen {
			return false
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		r := a.hold.Current(d.self.ID, "wwap.node", a.clock.Now())
		return r != nil && r.Str("region") == own
	})
}

// A new node whose only start address is silent at first has no region, but it does not stay so: it chooses as soon as
// somebody answers, also after a restart in between.
func TestWithoutAnAnswerItChoosesLater(t *testing.T) {
	t.Parallel()
	other, c := config(t, 2), config(t, 1)
	other.Final, c.Final = true, true
	c.Peers = []string{other.Listen}
	for range 2 {
		b := start(t, c)
		time.Sleep(700 * time.Millisecond)
		b.mu.Lock()
		o, choosing := ownOf(b.Node, "wwap.node"), b.choosing
		b.mu.Unlock()
		if o == nil {
			t.Fatal("it has no node record")
		}
		if _, has := o.rec.Obj["region"].(string); has || !choosing {
			t.Fatalf("it has a region (%v) and heard nobody", choosing)
		}
		b.save() // the next start goes on from this
		b.kill()
	}
	a := start(t, other)
	defer a.kill()
	b := start(t, c)
	defer b.kill()
	eventually(t, "its choice in its record", 25*time.Second, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		o := ownOf(b.Node, "wwap.node")
		return o != nil && o.rec.Obj["region"] == "/0"
	})
}

// A state file from before the choice existed has a region already, and the node goes on with it.
func TestAnOldStateFileHasItsRegion(t *testing.T) {
	c := config(t, 1)
	c.Final = true
	n, _ := opened(t, c)
	n.save()
	n.server.close()
	raw, err := os.ReadFile(n.file())
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil || f["choosing"] != true {
		t.Fatalf("the state file has choosing %v, %v", f["choosing"], err)
	}
	delete(f, "choosing")
	raw, _ = json.Marshal(f)
	if err := os.WriteFile(n.file(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c.Listen = config(t, 3).Listen
	m, _ := opened(t, c)
	if err := m.signRecords(); err != nil {
		t.Fatal(err)
	}
	if said, _ := ownOf(m, "wwap.node").rec.Obj["region"].(string); m.choosing || said != "/0" {
		t.Fatalf("choosing %v, its record says %q", m.choosing, said)
	}
}

// An unlisted node offers its record to nobody (MSH-008), but it looks up its own id key once, to choose its region.
func TestAnUnlistedNodeChoosesItsRegion(t *testing.T) {
	t.Parallel()
	other, c := config(t, 2), config(t, 1)
	other.Final, c.Final, c.Unlisted = true, true, true
	a := start(t, other)
	defer a.kill()
	c.Peers = []string{a.cfg.Listen}
	b := &running{log: &sink{}, end: make(chan struct{}), cfg: c}
	c.Out = b.log
	n, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	b.Node, n.gone[labListing] = n, true // it has no listing whose key would be looked up too
	go func() { defer close(b.end); _ = n.Run() }()
	defer b.kill()
	eventually(t, "its choice", 10*time.Second, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return !b.choosing
	})
	time.Sleep(time.Second) // 20 seconds of the node
	if b.count.Puts.Load() > 0 {
		t.Fatalf("%d offers", b.count.Puts.Load())
	}
	k := 0
	for _, e := range events(b.log, "lookup") {
		if e["why"] == "publish" {
			k++
		}
	}
	if k != 1 {
		t.Fatalf("%d lookups of its own key", k)
	}
}

// One contact, itself new, stands for a network of nodes with 2 bits, of which an answer names 16. The nodes that it names say more than it does.
func TestReferenceBitsOfAllKnownNodes(t *testing.T) {
	for _, c := range []struct {
		contact      string // the region of the only contact, or "" for none
		newer, wants int    // so many of the 16 named nodes are new and state none
	}{{"", 0, 2}, {"/0", 0, 2}, {"/0", 12, 2}, {"/0", 16, 0}} {
		cfg := config(t, 1)
		cfg.Final = true
		n, _ := opened(t, cfg)
		farContacts(n, 0, 1, "/0")
		n.mu.Lock()
		if c.contact == "" {
			n.table.Get(n.table.Contacts()[0].ID).Region = nil
		}
		l := n.lookingFor(mesh.KeyOf("id", n.self.ID), []string{"wwap.node"}, mesh.Goal{}, 0).l
		p, ok := l.Next()
		var near []mesh.Peer
		for i := range 16 {
			ip := fmt.Sprintf("198.%d.3.1", 20+i)
			id := mesh.KeyOf("id", ip)
			r := mesh.OfKey(id).First(2)
			q := mesh.Peer{ID: fmt.Sprintf("shake256-512:%x", id[:]), At: []mesh.Address{{Binding: "https", Address: "https://" + ip + ":7000"}}, Region: &r}
			if i < c.newer {
				q.Region = nil
			}
			near = append(near, q)
		}
		l.Take(p.ID, true, p.Region, near, 0, 0)
		known, bits := n.table.Known(l)
		n.mu.Unlock()
		if !ok || known != 17 || bits != c.wants {
			t.Errorf("%+v: %d known nodes and %d reference bits", c, known, bits)
		}
	}
}
