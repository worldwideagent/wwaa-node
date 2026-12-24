package node

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// The node that a newcomer has just met gets its record before the lookup, and no second offer after it (MSH-036).
func TestFirstOfferGoesToTheOneItMet(t *testing.T) {
	t.Parallel()
	other, c := config(t, 2), config(t, 1)
	other.Final, c.Final = true, true
	a := start(t, other)
	defer a.kill()
	c.Peers = []string{a.cfg.Listen}
	b := start(t, c)
	eventually(t, "its first publish", 20*time.Second, func() bool {
		return slices.ContainsFunc(events(b.log, "action"), func(e obj) bool { return number(e, "task") == mesh.TaskPublish && number(e, "live") > 0 })
	})
	offers := b.count.Puts.Load()
	b.kill()
	text := b.log.String()
	offer, look := strings.Index(text, `"ev":"first_offer"`), strings.Index(text, `"ev":"lookup"`)
	if offer < 0 || look < 0 || offer > look {
		t.Fatalf("first offer at %d, end of the lookup at %d", offer, look)
	}
	if offers != 2 { // the first revision, and the one with the region that it chose after the lookup
		t.Fatalf("%d offers to one contact", offers)
	}
}

// A contact that does not cover the key gets no first offer, because nobody would look for the record there.
func TestFirstOfferLeavesOutOtherRegions(t *testing.T) {
	n := caseNode(t)
	n.mu.Lock()
	defer n.mu.Unlock()
	k := newKey(mesh.ListKey{Kind: "topic", Value: "/example/demo"})
	inside := k.at.First(1)
	outside := inside.Neighbour(0)
	for id, region := range map[string]*mesh.Region{"covers": &inside, "elsewhere": &outside, "unknown": nil} {
		syntheticLiveContact(n, id)
		n.table.Get(id).Region = region
	}
	var got []string
	for _, p := range n.metLocked(k) {
		got = append(got, p.ID)
	}
	if slices.Sort(got); !slices.Equal(got, []string{"covers", "unknown"}) {
		t.Fatalf("the first offer goes to %v", got)
	}
}
