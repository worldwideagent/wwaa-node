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

// A resumed lookup reports the time of all its turns, including the last
// checked answer. Waiting for the next turn does not count.
func TestLookupTimeIncludesItsLastTurn(t *testing.T) {
	for _, enough := range []bool{false, true} {
		reader := quietly(t, config(t, 1)).goes()
		peer := quietly(t, config(t, 2)).goes()
		reader.meets(t, peer)
		reader.Node.mu.Lock()
		k := reader.lookingFor(mesh.KeyOf("topic", "/lab/test"), []string{"wwap.listing"}, mesh.Goal{Wanted: 1}, 1024)
		reader.Node.mu.Unlock()
		k.took = 17 * time.Millisecond // earlier turn
		seen := false
		done := reader.look(t.Context(), k, func(mesh.Peer, *answer) (uint64, int, bool) {
			seen = true
			time.Sleep(3 * time.Millisecond)
			return 0, 0, enough
		})
		if !done || !seen {
			t.Fatal("the peer did not answer")
		}
		if got := msOf(t, reader.log, "lookup"); got != float64(k.took.Milliseconds()) {
			t.Fatalf("enough=%v: lookup reported %v ms for %v", enough, got, k.took)
		}
	}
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

// A failed dial changes the link state but does not erase the last
// answer. Only an answer less than 30 minutes old counts for MSH-027.
func TestStatusDatesTheLastAnswer(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	set := func(d time.Duration) { n.clock.freeze.Store(at.Add(d).UnixMilli()) }
	set(0)
	n.mu.Lock()
	syntheticLiveContact(n, "holder")
	n.info["holder"] = &info{}
	n.mu.Unlock()
	check := func(link string, live bool, since, answered string) {
		t.Helper()
		s := n.status()
		peers := s["peers"].([]obj)
		if len(peers) != 1 {
			t.Fatalf("contacts: %v", peers)
		}
		p := peers[0]
		if p["state"] != link || p["live"] != live || p["since"] != since || p["last_answer"] != answered ||
			(s["state"] == "linked") != live {
			t.Fatalf("state %v, contact %v", s["state"], p)
		}
	}
	const first = "2026-01-01T12:00:00.000Z"
	const last = "2026-01-01T12:01:00.000Z"
	const missed = "2026-01-01T12:02:00.000Z"
	n.up("holder")
	check("up", true, first, first)
	set(time.Minute)
	n.up("holder")
	check("up", true, first, last)
	set(2 * time.Minute)
	n.down("holder")
	set(31*time.Minute - time.Millisecond)
	check("down", true, missed, last)
	set(31 * time.Minute)
	check("down", false, missed, last)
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
