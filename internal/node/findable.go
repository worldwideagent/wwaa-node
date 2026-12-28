package node

import (
	"maps"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// foundable is what a node knows about the copies of one own record. It stays when the node ends (MSH-036), so that a
// node which starts again does not publish everything again.
type foundable struct {
	NotWanted map[string]time.Time `json:"not_wanted,omitempty"`
	Keys      []foundKey           `json:"keys"`
	Kept      map[string]time.Time `json:"kept,omitempty"`
	Over      []string             `json:"over,omitempty"`
}

type foundKey struct {
	Kind    string     `json:"kind"`
	Value   string     `json:"value"`
	Known   []string   `json:"known,omitempty"`
	Refused []string   `json:"refused,omitempty"`
	Waits   mesh.Waits `json:"waits,omitzero"`
	Then    []string   `json:"then,omitempty"` // only as long as fewer than 4 copies are known
	Early   time.Time  `json:"early,omitzero"`
}

func namesIn(set map[string]bool) []string { return slices.Sorted(maps.Keys(set)) }

func setOf(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, x := range list {
		set[x] = true
	}
	return set
}

// findableNow gives this for each record of which a key was looked up. The caller holds mu.
func (n *Node) findableNow() map[string]foundable {
	all := map[string]foundable{}
	now := n.clock.Now()
	for _, o := range n.records {
		maps.DeleteFunc(o.notWanted, func(_ string, at time.Time) bool { return !mesh.RefusalWait(at, now) })
		f := foundable{Kept: maps.Clone(o.kept), Over: namesIn(o.over), NotWanted: maps.Clone(o.notWanted)}
		for _, k := range o.keys {
			if !k.looked {
				continue // it was not published since the change, and has its turn at once
			}
			x := foundKey{Kind: k.Kind, Value: k.Value, Known: namesIn(k.known), Refused: namesIn(k.refused), Waits: k.waits, Early: k.early}
			if len(k.known) < 4 {
				x.Then = namesIn(k.then)
			}
			f.Keys = append(f.Keys, x)
		}
		// A refusal can precede the first lookup or arrive with a packed offer.
		if len(f.Keys) > 0 || len(f.NotWanted) > 0 {
			all[o.rec.Digest()] = f
		}
	}
	return all
}

// remember gives a record from before the start what the node knew about its copies. The caller holds mu.
func (n *Node) remember(o *own) {
	f, ok := n.findable[o.rec.Digest()]
	if !ok {
		return
	}
	delete(n.findable, o.rec.Digest())
	o.over = setOf(f.Over)
	o.notWanted = f.NotWanted
	if f.Kept != nil {
		o.kept = f.Kept
	}
	for _, x := range f.Keys {
		for _, k := range o.keys {
			if k.Kind == x.Kind && k.Value == x.Value {
				k.looked, o.done = true, true // it was published, so it is no new record
				k.known, k.refused, k.waits, k.then, k.early = setOf(x.Known), setOf(x.Refused), x.Waits, setOf(x.Then), x.Early
			}
		}
	}
}
