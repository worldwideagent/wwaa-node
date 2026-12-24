package node

import (
	"context"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

func msOf(t *testing.T, s *sink, ev string) float64 {
	t.Helper()
	got := events(s, ev)
	if len(got) != 1 {
		t.Fatalf("%s written %d times", ev, len(got))
	}
	ms, ok := got[0]["ms"].(float64)
	if !ok || ms < 0 {
		t.Fatalf("%s ms: %v", ev, got[0]["ms"])
	}
	return ms
}

func TestFirstContactIsOnce(t *testing.T) {
	n, s := opened(t, config(t, 1))
	n.noteLiveContact()
	if len(events(s, "first_contact")) != 0 {
		t.Fatal("a node with no live contact wrote first_contact")
	}
	n.mu.Lock()
	syntheticLiveContact(n, "holder")
	n.mu.Unlock()
	n.noteLiveContact()
	ms := msOf(t, s, "first_contact")
	if ms > float64(time.Since(n.began).Milliseconds())+50 {
		t.Fatalf("first_contact ms %v is after the start", ms)
	}
	n.noteLiveContact()
	n.up("holder")
	if len(events(s, "first_contact")) != 1 {
		t.Fatal("first_contact was written again")
	}

	n, s = opened(t, config(t, 2))
	n.mu.Lock()
	syntheticLiveContact(n, "holder")
	n.mu.Unlock()
	n.up("holder")
	n.up("holder")
	msOf(t, s, "first_contact")
}

func TestFirstOfferIsThePut(t *testing.T) {
	n, s := opened(t, config(t, 1))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	close(n.ready)
	n.mu.Lock()
	syntheticLiveContact(n, "holder")
	n.mu.Unlock()
	n.up("holder")
	contact := msOf(t, s, "first_contact")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	load := newLoad(65536)
	ctx = withPurpose(ctx, purpose{load: load})
	p := mesh.Peer{ID: "holder", At: []mesh.Address{{Binding: "https", Address: "https://192.0.2.1:7000"}}, Region: &mesh.Region{}}
	n.put(ctx, p, n.offerFor(n.records[0], p, load))
	n.put(ctx, p, n.offerFor(n.records[0], p, load))
	offer := msOf(t, s, "first_offer")
	if offer < contact {
		t.Fatalf("first_offer at %v ms, first_contact at %v ms", offer, contact)
	}
}

func TestFirstKeptIsKeptOrKnown(t *testing.T) {
	n, s := opened(t, config(t, 1))
	for _, status := range []string{"", "refused", "stored"} {
		n.noteHolder(status)
	}
	if len(events(s, "first_kept")) != 0 {
		t.Fatal("a refusal wrote first_kept")
	}
	n.noteHolder("known")
	msOf(t, s, "first_kept")
	n.noteHolder("kept")
	n.noteHolder("known")
	if len(events(s, "first_kept")) != 1 {
		t.Fatal("first_kept was written again")
	}
}
