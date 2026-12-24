package mesh

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// TestReviewOnionSingleGroupMSH027_032_033 tests Tor single-group behavior across
// HostOf, MSH-027 (StateRecent), MSH-032 (Table 8-group threshold), and MSH-033 (Lookup).
func TestReviewOnionSingleGroupMSH027_032_033(t *testing.T) {
	const (
		onion1 = "https://pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"
		onion2 = "https://sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion"
		onion3 = "https://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
		onion4 = "https://vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion"
	)

	// Generic host parsing stays unchanged; Group has Tor's own case.
	if got := HostOf("tor", onion1); got != "" {
		t.Fatalf("HostOf(tor) changed generic grouping input to %q", got)
	}
	if got := Group("tor", onion1, netip.Addr{}); got != "tor" {
		t.Fatalf("Group(tor) = %q", got)
	}

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	own := Region{Bits: 0}

	// MSH-027: 4 distinct Tor contacts count as 1 address group -> FEW_NETWORKS.
	torContacts := make([]*Contact, 0, 4)
	for i, addr := range []string{onion1, onion2, onion3, onion4} {
		torContacts = append(torContacts, &Contact{
			ID:         fmt.Sprintf("tor-%d", i),
			Used:       Address{Binding: "tor", Address: addr},
			Group:      Group("tor", addr, netip.MustParseAddr("127.0.0.1")),
			PinMatched: true,
			Answered:   now,
			Sources:    []string{fmt.Sprintf("src-%d", i%2)},
		})
	}
	state, reasons := StateRecent(true, torContacts, false, nil, now)
	if state != StateLinked || !slices.Contains(reasons, FewNetworks) {
		t.Fatalf("4 Tor contacts: state=%q reasons=%v, want linked with FEW_NETWORKS", state, reasons)
	}
	// Adding 2 distinct clearnet groups brings groups to 3 (1 tor + 2 IPv4) -> joined.
	mixed := append(slices.Clone(torContacts[:2]),
		&Contact{ID: "ip-1", Group: "198.51.0.0/16", PinMatched: true, Answered: now, Sources: []string{"src-0"}},
		&Contact{ID: "ip-2", Group: "203.0.0.0/16", PinMatched: true, Answered: now, Sources: []string{"src-1"}},
	)
	if state, reasons = StateRecent(true, mixed, false, nil, now); state != StateJoined || len(reasons) != 0 {
		t.Fatalf("Tor + 2 clearnet groups: state=%q reasons=%v, want joined", state, reasons)
	}

	// MSH-032: >2 Tor contacts allowed below 8 groups; 3rd refused once 8 groups exist.
	table := NewTable("self", "test", &own, rand.New(rand.NewPCG(1, 2)))
	table.Now = true
	for i, addr := range []string{onion1, onion2, onion3} {
		c := Contact{ID: fmt.Sprintf("t%d", i), Region: &own, Used: Address{Binding: "tor", Address: addr}, PinMatched: true}
		if !table.Proven(c, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("Tor contact %d refused with fewer than 8 groups", i)
		}
	}
	// Add 7 distinct IPv4 groups so total groups = 8 (1 tor + 7 IPv4).
	for i := 1; i <= 7; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.%d.1.1", i))
		c := Contact{ID: fmt.Sprintf("ip%d", i), Region: &own, Used: Address{Binding: "https", Address: fmt.Sprintf("https://%s:443", ip)}, IP: ip, PinMatched: true}
		if !table.Proven(c, now.Add(time.Duration(10+i)*time.Second)) {
			t.Fatalf("clearnet contact %d refused", i)
		}
	}
	// Now contacts span 8 groups, so another Tor contact must be refused by the 2-per-group limit.
	extra := Contact{ID: "t-extra", Region: &own, Used: Address{Binding: "tor", Address: onion4}, PinMatched: true}
	if table.Proven(extra, now.Add(30*time.Second)) {
		t.Fatal("extra Tor contact placed despite 8 groups and >=2 Tor contacts")
	}

	// MSH-033: Lookup counts all Tor peers as one group for L=2 and done's 8-group check.
	starts := make([]Contact, 0, 3)
	for i, addr := range []string{onion1, onion2, onion3} {
		starts = append(starts, Contact{
			ID:     fmt.Sprintf("lt%d", i),
			At:     []Address{{Binding: "tor", Address: addr}},
			Used:   Address{Binding: "tor", Address: addr},
			Region: &own,
			Group:  Group("tor", addr, netip.Addr{}),
		})
	}
	target := OfKey(KeyOf("id", "target"))
	l := NewLookup("self", target, starts, 0, Goal{})
	l.Usable = func(a Address) bool { return a.Binding == "tor" || Usable(a) }
	// With initial L=2, only 2 Tor starts may be asked in the first round while both are open.
	asked := 0
	for range 3 {
		if _, ok := l.Next(); ok {
			asked++
		}
	}
	if asked != 2 {
		t.Fatalf("Lookup asked %d Tor starts in round 1 with L=2, want 2", asked)
	}
}
