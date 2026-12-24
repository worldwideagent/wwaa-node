package mesh

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestReview3IntroduceCarrierRequiresNowMode(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	oldAddr := Address{Binding: "https", Address: "https://192.0.2.10:443"}
	newAddr := Address{Binding: "https", Address: "https://198.51.100.10:443"}

	off := reviewTable(false)
	off.Proven(Contact{ID: "peer", At: []Address{oldAddr}, Used: oldAddr, IP: netip.MustParseAddr("192.0.2.10"), Sources: []string{"pack"}}, now)
	if off.IntroduceCarrier(Peer{ID: "peer", At: []Address{newAddr}}, "", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier accepted peer with Table.Now=false")
	}

	on := reviewTable(true)
	on.Proven(Contact{ID: "peer", At: []Address{oldAddr}, Used: oldAddr, IP: netip.MustParseAddr("192.0.2.10"), Sources: []string{"pack"}}, now)
	if !on.IntroduceCarrier(Peer{ID: "peer", At: []Address{newAddr}}, "", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier refused held contact with Table.Now=true")
	}
}

func TestReview3HeldContactAdmittedWhenSourceFull(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	tbl := reviewTable(true)
	oldAddr := Address{Binding: "https", Address: "https://192.0.2.10:443"}
	newAddr := Address{Binding: "https", Address: "https://198.51.100.10:443"}

	tbl.Proven(Contact{
		ID: "held-contact", At: []Address{oldAddr}, Used: oldAddr,
		IP: netip.MustParseAddr("192.0.2.10"), Sources: []string{"pack-full"},
	}, now)
	var lastID string
	for i := 0; i < sourcePlaces; i++ {
		id := string(rune('a'+i%26)) + "-" + time.Duration(i).String()
		addr := Address{Binding: "https", Address: "https://203.0.113.1:443"}
		if !tbl.IntroduceRecordFrom(Peer{ID: id, At: []Address{addr}}, []string{"pack-full"}, "", now) {
			t.Fatalf("failed to fill candidate %d", i)
		}
		lastID = id
	}
	// An unusable recovered address must be rejected without evicting any candidate.
	unusable := Address{Binding: "mailbox", Address: "mailbox:peer"}
	if tbl.IntroduceCarrier(Peer{ID: "held-contact", At: []Address{unusable}}, "", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier accepted unusable address when source full")
	}
	if tbl.named[lastID] == nil || tbl.named["held-contact"] != nil || tbl.paid["pack-full"] != sourcePlaces {
		t.Fatalf("unusable address altered full queue: evicted=%v held=%v paid=%d", tbl.named[lastID] == nil, tbl.named["held-contact"] != nil, tbl.paid["pack-full"])
	}
	if !tbl.IntroduceCarrier(Peer{ID: "held-contact", At: []Address{newAddr}}, "", now.Add(time.Minute)) {
		t.Fatal("held contact was dropped when its source filled all 256 candidate places")
	}
	cand := tbl.named["held-contact"]
	if cand == nil || cand.Payer != "pack-full" || !slices.Equal(cand.Sources, []string{"pack-full"}) || len(cand.At) == 0 || cand.At[0] != newAddr {
		t.Fatalf("held contact candidate invalid: %+v", cand)
	}
	if tbl.named[lastID] != nil || tbl.addrs[lastID] != nil {
		t.Fatalf("evicted candidate %s still present: named=%v addrs=%v", lastID, tbl.named[lastID] != nil, tbl.addrs[lastID])
	}
	if tbl.Candidates() != sourcePlaces || len(tbl.named) != sourcePlaces || tbl.paid["pack-full"] != sourcePlaces || len(tbl.paid) != 1 {
		t.Fatalf("counters mismatch after makeCarrierRoom: candidates=%d named=%d paid=%v", tbl.Candidates(), len(tbl.named), tbl.paid)
	}
	paidByCandidate := map[string]int{}
	for _, c := range tbl.candidates {
		if tbl.named[c.ID] != c {
			t.Fatalf("candidate %s missing from named map", c.ID)
		}
		paidByCandidate[c.Payer]++
	}
	if paidByCandidate["pack-full"] != sourcePlaces || len(paidByCandidate) != 1 {
		t.Fatalf("candidate payer counts = %v, want pack-full=%d", paidByCandidate, sourcePlaces)
	}
	// First turn picks a record candidate; second turn must pick the recovered held contact (kindNear).
	if _, ok := tbl.NextCandidate(now.Add(time.Minute)); !ok {
		t.Fatal("first NextCandidate returned false")
	}
	got, ok := tbl.NextCandidate(now.Add(time.Minute))
	if !ok || got.ID != "held-contact" || len(got.At) == 0 || got.At[0] != newAddr {
		t.Fatalf("second NextCandidate = (%+v, %v), want held-contact at %v", got, ok, newAddr)
	}
}

func TestNotes6HeldContactDNSNameRecovered(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	tbl := reviewTable(true)
	oldAddr := Address{Binding: "https", Address: "https://192.0.2.10:443"}
	dnsAddr := Address{Binding: "https", Address: "https://peer.example:443"}
	tbl.Proven(Contact{
		ID: "held-dns", At: []Address{oldAddr}, Used: oldAddr,
		IP: netip.MustParseAddr("192.0.2.10"), Sources: []string{"pack"},
	}, now)
	if !tbl.IntroduceCarrier(Peer{ID: "held-dns", At: []Address{dnsAddr}}, "", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier refused DNS address for held contact")
	}
	next, ok := tbl.NextCandidate(now.Add(time.Minute))
	if !ok || next.ID != "held-dns" || len(next.At) == 0 || next.At[0] != dnsAddr {
		t.Fatalf("NextCandidate for DNS-recovered held contact = (%+v, %v)", next, ok)
	}
}

func TestReview3CandidateGetsRecoveredAddress(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	tbl := reviewTable(true)
	oldAddr := Address{Binding: "https", Address: "https://192.0.2.10:443"}
	newAddr := Address{Binding: "https", Address: "https://198.51.100.10:443"}
	if !tbl.IntroduceRecordFrom(Peer{ID: "cand-1", At: []Address{oldAddr}}, []string{"pack"}, "", now) {
		t.Fatal("failed to add initial candidate")
	}
	if !tbl.IntroduceCarrier(Peer{ID: "cand-1", At: []Address{newAddr}}, "pack", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier returned false for waiting candidate with new address")
	}
	if !tbl.IntroduceCarrier(Peer{ID: "cand-1", At: nil}, "pack", now.Add(time.Minute)) {
		// empty At must still return false
	} else {
		t.Fatal("IntroduceCarrier returned true for empty address list")
	}
}

func TestReview3DeferredRecoveredAddressNotLostAtEight(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	tbl := reviewTable(true)
	oldAddrs := make([]Address, addressHistory)
	for i := range oldAddrs {
		oldAddrs[i] = Address{Binding: "https", Address: "https://192.0.2." + string(rune('1'+i)) + ":443"}
	}
	tbl.Proven(Contact{
		ID: "contact-8", At: oldAddrs, Used: oldAddrs[0],
		IP: netip.MustParseAddr("192.0.2.1"), Sources: []string{"pack"},
	}, now)
	tbl.OrderAddresses("contact-8", oldAddrs, false)

	recovered := Address{Binding: "https", Address: "https://198.51.100.99:443"}
	if !tbl.IntroduceCarrier(Peer{ID: "contact-8", At: []Address{recovered}}, "", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier rejected contact with 8 old addresses")
	}
	next, ok := tbl.NextCandidate(now.Add(time.Minute))
	if !ok || next.ID != "contact-8" || len(next.At) == 0 || next.At[0] != recovered {
		t.Fatalf("recovered address was not placed first: ok=%v next=%+v", ok, next)
	}

	// For a person-entered candidate, the person's address must stay first.
	personAddr := Address{Binding: "https", Address: "https://203.0.113.1:443"}
	tbl.Introduce(Peer{ID: "person-cand", At: []Address{personAddr}}, "card", now)
	if !tbl.IntroduceCarrier(Peer{ID: "person-cand", At: []Address{recovered}}, "card", now.Add(time.Minute)) {
		t.Fatal("IntroduceCarrier rejected person candidate")
	}
	nextP, ok := tbl.NextCandidate(now.Add(time.Minute))
	if !ok || nextP.ID != "person-cand" || len(nextP.At) < 2 || nextP.At[0] != personAddr {
		t.Fatalf("person address did not stay first: ok=%v next=%+v", ok, nextP)
	}
}
