package mesh

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// The present MSH-033 is off unless Now is set. The fallback and the second ask
// of a silent node fail when that path is missing. Stopping after each question
// was already the case and stays so.

func nowLookup(starts []Contact, goal Goal) *Lookup {
	target := OfKey(Key{0x00})
	own := target.First(4)
	l := NewLookup("self", target, starts, own.Bits, goal)
	l.Now = true
	return l
}

func nowStarts(n int, prefix string) []Contact {
	target := OfKey(Key{0x00})
	own := target.First(4)
	var starts []Contact
	for i := range n {
		starts = append(starts, netProof(netPeer(fmt.Sprintf("%s%02d", prefix, i), i, 1, &own), "card"))
	}
	return starts
}

func askAll(l *Lookup, answer func(Peer)) (asked []string) {
	for p, ok := l.Next(); ok; p, ok = l.Next() {
		asked = append(asked, p.ID)
		answer(p)
	}
	return asked
}

func TestNowMSH033(t *testing.T) {
	target := OfKey(Key{0x00})
	own := target.First(4)

	t.Run("off", func(t *testing.T) {
		l := NewLookup("self", target, nowStarts(12, "s"), own.Bits, Goal{})
		asked := askAll(l, func(p Peer) { l.Silent(p.ID) })
		if len(asked) != 8 {
			t.Fatalf("without Now, asked %v", asked)
		}
	})

	t.Run("fallback", func(t *testing.T) {
		l := nowLookup(nowStarts(12, "s"), Goal{})
		asked := askAll(l, func(p Peer) {
			if p.ID == "s08" {
				l.Answer(p.ID, true, &own, nil, 0, 0)
			} else {
				l.Silent(p.ID)
			}
		})
		if len(asked) != 12 || !slices.Contains(asked, "s08") || !slices.Contains(asked, "s11") {
			t.Fatalf("fallback contacts were not asked: %v", asked)
		}
	})

	t.Run("no-fallback-after-answer", func(t *testing.T) {
		l := nowLookup(nowStarts(16, "c"), Goal{})
		asked := askAll(l, func(p Peer) {
			if p.ID == "c00" {
				l.Answer(p.ID, true, &own, nil, 0, 0)
			} else {
				l.Silent(p.ID)
			}
		})
		if len(asked) != 8 {
			t.Fatalf("fed further contacts after an answer: %v", asked)
		}
	})

	t.Run("each-question", func(t *testing.T) {
		l := nowLookup(nowStarts(8, "d"), Goal{Slot: true})
		var asked []string
		for p, ok := l.Next(); ok; p, ok = l.Next() {
			asked = append(asked, p.ID)
			var near []Peer
			rev := uint64(0)
			if p.ID == "d00" {
				rev = 5
				for j := range 8 {
					near = append(near, netPeer(fmt.Sprintf("e%d", j), 20+j, 1, &own))
				}
			}
			l.Answer(p.ID, true, &own, near, rev, 0)
		}
		if l.End() != EndDone || len(asked) != 9 {
			t.Fatalf("stopped at %d (%s), want 9 and %s", len(asked), l.End(), EndDone)
		}
	})

	t.Run("silent-other-address", func(t *testing.T) {
		p1 := netPeer("retry-me", 1, 1, &own)
		p2 := netPeer("helper", 2, 1, &own)
		alt := Peer{ID: "retry-me", At: []Address{{"https", "https://20.3.0.9"}}, Region: &own}
		alt2 := Peer{ID: "retry-me", At: []Address{{"https", "https://20.4.0.9"}}, Region: &own}
		l := nowLookup([]Contact{netProof(p1), netProof(p2)}, Goal{})
		var tries []string
		for p, ok := l.Next(); ok; p, ok = l.Next() {
			tries = append(tries, p.ID+"@"+p.At[0].Address)
			switch p.ID {
			case "retry-me":
				l.Silent(p.ID)
			case "helper":
				l.Answer(p.ID, true, &own, []Peer{alt, alt2}, 0, 0)
			}
		}
		_, _, total, _ := l.Result()
		if total != 3 {
			t.Fatalf("asked %d (%v), want 3", total, tries)
		}
		if !slices.Contains(tries, "retry-me@https://20.3.0.9") {
			t.Fatalf("not asked at the other address: %v", tries)
		}
		if slices.Contains(tries, "retry-me@https://20.4.0.9") {
			t.Fatalf("asked a third time: %v", tries)
		}
	})

	t.Run("same-address", func(t *testing.T) {
		p1 := netPeer("retry-me", 1, 1, &own)
		p2 := netPeer("helper", 2, 1, &own)
		l := nowLookup([]Contact{netProof(p1), netProof(p2)}, Goal{})
		asked := askAll(l, func(p Peer) {
			if p.ID == "helper" {
				l.Answer(p.ID, true, &own, []Peer{p1}, 0, 0)
			} else {
				l.Silent(p.ID)
			}
		})
		if slices.Equal(asked, []string{"retry-me", "helper", "retry-me"}) || len(asked) != 2 {
			t.Fatalf("asked again at the same address: %v", asked)
		}
	})

	t.Run("proven-first", func(t *testing.T) {
		named := netPeer("moved", 1, 1, &own)
		l := nowLookup([]Contact{netProof(named)}, Goal{})
		l.proven = map[string]Address{"moved": {"https", "https://20.9.0.1"}}
		p, ok := l.Next()
		if !ok || len(p.At) == 0 || p.At[0].Address != "https://20.9.0.1" {
			t.Fatalf("first address %v", p.At)
		}
	})

	t.Run("table-tail", func(t *testing.T) {
		table := NewTable("self", "public", &own, rand.New(rand.NewPCG(5, 6)))
		table.Now = true
		now := netAt(0)
		for i := range 10 {
			c := netProof(netPeer(fmt.Sprintf("n%02d", i), i, 1, &own), fmt.Sprintf("s%d", i))
			if !table.Proven(c, now) {
				t.Fatalf("n%02d was not kept", i)
			}
		}
		l := table.Lookup(target, Goal{})
		asked := askAll(l, func(p Peer) { l.Silent(p.ID) })
		if len(asked) != 10 {
			t.Fatalf("table lookup asked %d, want 10: %v", len(asked), asked)
		}
	})
}

func TestRefusalDoesNotEndLookup(t *testing.T) {
	l := nowLookup(nowStarts(9, "s"), Goal{Slot: true})
	asked := askAll(l, func(p Peer) {
		switch p.ID {
		case "s00":
			l.Refused(p.ID)
			l.Refused(p.ID) // a late reply to the same question cannot count again
		case "s08":
			l.MarkLeftOut(p.ID)
			l.Answer(p.ID, true, p.Region, nil, 4, 0)
		default:
			l.Silent(p.ID)
		}
	})
	if len(asked) != 9 || l.Best() != 4 || l.Others() != 1 || l.LeaveOut() != 2 {
		t.Fatalf("asked %v, best %d, others %d, left out %d", asked, l.Best(), l.Others(), l.LeaveOut())
	}
	if nodes := l.Answerers(); !slices.Equal(nodes, []string{"s08"}) {
		t.Fatalf("publication could use a node without a checked answer: %v", nodes)
	}
}
