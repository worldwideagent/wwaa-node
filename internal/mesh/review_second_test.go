package mesh

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// TestReviewSecondIntroduceCarrierNullRegionAndSource verifies that IntroduceCarrier
// handles null regions on both known contacts and recovered peers without panicking
// or adding a second source.
func TestReviewSecondIntroduceCarrierNullRegionAndSource(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	tbl := reviewTable(true)
	oldAddr := Address{Binding: "https", Address: "https://192.0.2.10:443"}
	newAddr := Address{Binding: "https", Address: "https://198.51.100.10:443"}

	tbl.Proven(Contact{
		ID:      "peer-null",
		At:      []Address{oldAddr},
		Used:    oldAddr,
		IP:      netip.MustParseAddr("192.0.2.10"),
		Region:  nil,
		Sources: []string{"pack original"},
	}, now)

	if !tbl.IntroduceCarrier(Peer{ID: "peer-null", At: []Address{newAddr}, Region: nil}, "ignored", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier rejected known contact with null region")
	}
	if cand := tbl.named["peer-null"]; cand == nil || !slices.Equal(cand.Sources, []string{"pack original"}) {
		t.Fatalf("carrier candidate altered known sources: %+v", cand)
	}
	tbl.Proven(Contact{
		ID:     "peer-null",
		At:     []Address{newAddr},
		Used:   newAddr,
		IP:     netip.MustParseAddr("198.51.100.10"),
		Region: nil,
	}, now.Add(2*time.Minute))
	if got := tbl.Sources("peer-null"); !slices.Equal(got, []string{"pack original"}) {
		t.Fatalf("re-proving after carrier altered sources: %v", got)
	}

	if !tbl.IntroduceCarrier(Peer{ID: "peer-unproven", At: []Address{newAddr}, Region: nil}, "pack-a", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier rejected unproven peer with null region")
	}
	if got := tbl.Sources("peer-unproven"); !slices.Equal(got, []string{"pack-a"}) {
		t.Fatalf("carrier altered unproven peer sources: %v", got)
	}
	cand, ok := tbl.NextCandidate(now.Add(time.Minute))
	if !ok || cand.ID != "peer-unproven" || cand.Region != nil || !slices.Contains(cand.At, newAddr) {
		t.Fatalf("unexpected candidate: %+v, ok=%v", cand, ok)
	}
}
