package mesh

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// TestReviewOnionGroupIgnoresUsedIP verifies that Group("tor", ...) always returns
// "tor" regardless of the local SOCKS listener IP (IPv4 loopback, IPv6 loopback, or
// zero), so Tor contacts never split across loopback IP groups or collide with clearnet.
func TestReviewOnionGroupIgnoresUsedIP(t *testing.T) {
	const (
		onion1 = "https://pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"
		onion2 = "https://sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion"
		onion3 = "https://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
	)
	usedIPs := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::1"),
		{},
	}
	addrs := []string{onion1, onion2, onion3}
	for i, ip := range usedIPs {
		if got := Group("tor", addrs[i], ip); got != "tor" {
			t.Fatalf("Group(tor, %q, %v) = %q, want %q", addrs[i], ip, got, "tor")
		}
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	contacts := []*Contact{
		{ID: "t1", Used: Address{Binding: "tor", Address: onion1}, Group: Group("tor", onion1, usedIPs[0]), PinMatched: true, Answered: now, Sources: []string{"s1"}},
		{ID: "t2", Used: Address{Binding: "tor", Address: onion2}, Group: Group("tor", onion2, usedIPs[1]), PinMatched: true, Answered: now, Sources: []string{"s2"}},
		{ID: "t3", Used: Address{Binding: "tor", Address: onion3}, Group: Group("tor", onion3, usedIPs[2]), PinMatched: true, Answered: now, Sources: []string{"s1"}},
		{ID: "t4", Used: Address{Binding: "tor", Address: onion1}, Group: Group("tor", onion1, netip.MustParseAddr("198.51.100.1")), PinMatched: true, Answered: now, Sources: []string{"s2"}},
	}
	state, reasons := StateRecent(true, contacts, false, nil, now)
	if state != StateLinked || !slices.Contains(reasons, FewNetworks) {
		t.Fatalf("4 Tor contacts with different used IPs: state=%q reasons=%v, want linked with FEW_NETWORKS", state, reasons)
	}
}
