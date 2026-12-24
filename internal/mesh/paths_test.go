package mesh

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
)

type pathNode struct {
	Region   *Region  `json:"region"`
	Group    string   `json:"group"`
	Near     []string `json:"near"`
	Revision uint64   `json:"revision"`
	Answers  *bool    `json:"answers"`
	Covers   *bool    `json:"covers"`
}

type pathResult struct {
	Asked    []string `json:"asked"`
	End      string   `json:"end"`
	Covering int      `json:"covering"`
	Groups   int      `json:"groups"`
	Revision uint64   `json:"revision"`
}

type pathCase struct {
	Region  *Region             `json:"region"`
	Bits    int                 `json:"reference_bits"`
	Starts  []string            `json:"starts"`
	Network map[string]pathNode `json:"network"`
	Without *pathResult         `json:"without"` // nil: only the result with the rule is given
	With    pathResult          `json:"with"`
}

func (c pathCase) run(every bool) pathResult {
	groups := map[string]int{}
	peer := func(id string) Peer { // each address group of the case is one /16
		n := c.Network[id]
		if _, ok := groups[n.Group]; !ok {
			groups[n.Group] = len(groups)
		}
		g := groups[n.Group]
		return Peer{id, []Address{{"https", fmt.Sprintf("https://%d.%d.0.1:443", 20+g/200, g%200)}}, n.Region}
	}
	var contacts []Contact
	for _, id := range c.Starts {
		p := peer(id)
		contacts = append(contacts, Contact{ID: id, At: p.At, Used: p.At[0], Region: p.Region})
	}
	l := NewLookup("self", *c.Region, contacts, c.Bits, Goal{Slot: true})
	l.EveryPath = every
	r := pathResult{Asked: []string{}}
	for p, ok := l.Next(); ok && len(r.Asked) < 1000; p, ok = l.Next() {
		r.Asked = append(r.Asked, p.ID)
		n := c.Network[p.ID]
		if n.Answers != nil && !*n.Answers {
			l.Silent(p.ID)
			continue
		}
		var near []Peer
		for _, id := range n.Near {
			near = append(near, peer(id))
		}
		l.Answer(p.ID, n.Region.Contains(*c.Region) && (n.Covers == nil || *n.Covers), n.Region, near, n.Revision, 0)
	}
	r.Covering, r.Groups, _, _ = l.Result()
	r.End, r.Revision = l.End(), l.Best()
	return r
}

// TestEveryPathLikeTheReference: 300 random networks give the same questions in the same order, the same end and the same revision as the reference
// program, without the path rule and with it (testdata/paths.json).
func TestEveryPathLikeTheReference(t *testing.T) {
	b, err := os.ReadFile("testdata/paths.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []pathCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	differ, bad := 0, map[bool]int{}
	for i, c := range cases {
		if c.Without != nil && !slices.Equal(c.Without.Asked, c.With.Asked) {
			differ++
		}
		for _, every := range []bool{false, true} {
			want := &c.With
			if !every {
				want = c.Without
			}
			if want == nil {
				continue
			}
			if got := c.run(every); !slices.Equal(got.Asked, want.Asked) || got.End != want.End || got.Covering != want.Covering || got.Groups != want.Groups || got.Revision != want.Revision {
				if bad[every]++; bad[every] < 3 {
					t.Errorf("network %d, rule %v:\n got %v\nwant %v", i, every, got, *want)
				}
			}
		}
	}
	if len(cases) < 300 || differ < 20 {
		t.Error(len(cases), "networks, and the rule changes", differ)
	}
	t.Log(len(cases), "networks, the rule changes", differ, ", wrong without it", bad[false], ", with it", bad[true])
}

// TestEveryPathWithOpenQuestions: with 8 questions at once, 7 paths arrive and the last one is still on its way. The lookup asks nobody else meanwhile,
// takes the newer revision that this path brings, and only then goes on with the others.
func TestEveryPathWithOpenQuestions(t *testing.T) {
	for _, every := range []bool{false, true} {
		var starts []Contact
		for i := range 8 {
			starts = append(starts, netProof(netPeer(fmt.Sprint("s", i), i, 1, &Region{})))
		}
		l := NewLookup("self", OfKey(Key{1}), starts, 0, Goal{Slot: true})
		l.EveryPath = every
		next := func() (string, bool) { // at the end of a round with open questions Next gives false once
			p, ok := l.Next()
			if !ok && !l.Over() {
				p, ok = l.Next()
			}
			return p.ID, ok
		}
		for range 8 {
			next()
		}
		for i := range 7 { // each of them names a further fitting node
			l.Answer(fmt.Sprint("s", i), true, nil, []Peer{netPeer(fmt.Sprint("n", i), 10+i, 1, &Region{})}, 1, 0)
		}
		for range 7 {
			if _, ok := next(); !ok {
				t.Fatal("a path that has an answer does not go on")
			}
		}
		l.Answer("s7", false, nil, []Peer{netPeer("late", 30, 1, &Region{Bits: 1})}, 0, 0)
		if id, ok := next(); !ok || id != "late" {
			t.Fatal("the last path does not go on:", id)
		}
		for i := range 7 {
			l.Answer(fmt.Sprint("n", i), true, nil, []Peer{netPeer(fmt.Sprint("o", i), 40+i, 1, &Region{})}, 1, 0)
		}
		id, ok := next()
		if !every {
			if ok || l.End() != EndDone {
				t.Error("without the rule the lookup is done here, but it asks", id, l.End())
			}
			continue
		}
		if ok || l.Over() {
			t.Fatal("does not wait for the last path:", id, l.End())
		}
		l.Answer("late", true, &Region{}, nil, 2, 0)
		if id, ok = next(); !ok || l.Best() != 2 {
			t.Error("a newer revision came, and the paths that rested do not go on:", id, l.End())
		}
	}
}
