package mesh

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func reviewTable(nowMode bool) *Table {
	rnd := rand.New(rand.NewPCG(1, 2))
	own := FirstRegion(0, 0, rnd)
	t := NewTable("self", "public", &own, rnd)
	t.Now = nowMode
	return t
}

// TestReviewIntroduceCarrierPreservesSources kills mutant R4-a without requiring
// loopback sockets: carrier recovery must never add a second source to a contact
// or to a remembered pack origin.
func TestReviewIntroduceCarrierPreservesSources(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	tbl := reviewTable(true)
	oldAddr := Address{Binding: "https", Address: "https://192.0.2.10:443"}
	newAddr := Address{Binding: "https", Address: "https://198.51.100.10:443"}

	tbl.Proven(Contact{
		ID:      "peer1",
		At:      []Address{oldAddr},
		Used:    oldAddr,
		IP:      netip.MustParseAddr("192.0.2.10"),
		Sources: []string{"pack original"},
	}, now)

	if !tbl.IntroduceCarrier(Peer{ID: "peer1", At: []Address{newAddr}}, "ignored-source", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier did not accept new address for known contact")
	}
	if got := tbl.Sources("peer1"); !slices.Equal(got, []string{"pack original"}) {
		t.Fatalf("carrier altered contact sources: %v", got)
	}

	// Unproven peer learned from a pack keeps exactly that pack's source.
	if !tbl.IntroduceCarrier(Peer{ID: "peer2", At: []Address{newAddr}}, "pack-a", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier did not admit new peer with pack source")
	}
	if got := tbl.Sources("peer2"); !slices.Equal(got, []string{"pack-a"}) {
		t.Fatalf("carrier altered pack peer sources: %v", got)
	}
}

// TestFaultIntroduceCarrierBypassesHostLimits demonstrates Fault 1:
// IntroduceCarrier calls addCandidate(..., named=false), which sets Given=now
// and Named=false (kindPerson). Under MSH-028, untrusted carrier addresses must
// NOT be treated as person-entered addresses (FromPerson==true) that bypass host
// attempt rate limits and never leave the candidate list.
func TestFaultIntroduceCarrierBypassesHostLimits(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	tbl := reviewTable(true)
	victim := Address{Binding: "https", Address: "https://203.0.113.50:443"}

	if !tbl.IntroduceCarrier(Peer{ID: "stranger", At: []Address{victim}}, "", now) {
		t.Fatal("IntroduceCarrier refused candidate")
	}
	if tbl.FromPerson("stranger", victim, now) {
		t.Fatalf("IntroduceCarrier marked untrusted carrier address as FromPerson=true, bypassing MSH-028 host limits")
	}
	// Under t.Now, a non-person candidate leaves the list when tried and not BUSY.
	p, ok := tbl.NextCandidate(now)
	if !ok || p.ID != "stranger" {
		t.Fatalf("NextCandidate: %+v, %v", p, ok)
	}
	tbl.Forget("stranger")
	if tbl.Candidates() != 0 {
		t.Fatalf("carrier candidate stayed in list as kindPerson after failed turn (%d remaining)", tbl.Candidates())
	}
}
