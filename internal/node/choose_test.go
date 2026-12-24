package node

import (
	"fmt"
	"net/netip"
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
			if own := n.table.Own(); own.Bits != c.bits || changed != (c.bits > 0) || n.choosing != c.left {
				t.Fatalf("region %s, changed %v, still choosing %v", own, changed, n.choosing)
			}
			if said := ownOf(n, "wwap.node").rec.Str("region"); said != n.table.Own().String() {
				t.Fatalf("the record says %s", said)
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

// The first contact holds the revision with the region that the node has chosen.
func TestTheFirstContactLearnsTheChosenRegion(t *testing.T) {
	t.Parallel()
	first, second, c := config(t, 2), config(t, 3), config(t, 1)
	first.Final, second.Final, c.Final = true, true, true
	first.Peers = []string{second.Listen}
	b, a := start(t, second), start(t, first)
	defer b.kill()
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

// A node that nobody can reach looks up its own id key as well, so it does not keep the whole space for ever.
func TestAnUnlistedNodeChoosesToo(t *testing.T) {
	c := config(t, 1)
	c.Final, c.Unlisted = true, true
	n, _ := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	o := ownOf(n, "wwap.node")
	if o == nil {
		t.Fatal("it has no node record")
	}
	for _, k := range o.keys {
		if k.Kind == "id" && k.Value == n.self.ID {
			return
		}
	}
	t.Fatalf("its record has only the keys %v", o.keys)
}
