package mesh

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func newNowHostsTable() *Table {
	t := NewTable("self", "public", nil, rand.New(rand.NewPCG(7, 9)))
	t.Now = true
	return t
}

func assertBusy(t *testing.T, err error) {
	t.Helper()
	if err == nil || wwap.CodeOf(err) != wwap.Busy {
		t.Fatalf("got %v, want BUSY", err)
	}
}

func TestHostAttemptsSeparateSpacing(t *testing.T) {
	now := netAt(0)
	ip := netip.MustParseAddr("198.51.100.7")

	// Under Table.Now, two addresses at one host have separate 600 s spacing.
	table := newNowHostsTable()
	if err := table.TryHost(ip, "https://example.net/a", "x", now, netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	table.FailedHost(ip, "https://example.net/a", "x")
	if err := table.TryHost(ip, "https://example.net/b", "y", now.Add(time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("second address blocked by first: %v", err)
	}
	table.FailedHost(ip, "https://example.net/b", "y")
	assertBusy(t, table.TryHost(ip, "https://example.net/a", "x", now.Add(599*time.Second), netip.Addr{}, false, time.Time{}))
	if err := table.TryHost(ip, "https://example.net/a", "x", now.Add(600*time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("address a blocked at 600 s: %v", err)
	}
	// Address b had its attempt at +1 s, so +600 s is still 599 s after b.
	assertBusy(t, table.TryHost(ip, "https://example.net/b", "y", now.Add(600*time.Second), netip.Addr{}, false, time.Time{}))
	if err := table.TryHost(ip, "https://example.net/b", "y", now.Add(601*time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("address b blocked at 600 s: %v", err)
	}

	// Without Table.Now, the older per-host rule stays unchanged.
	old := NewTable("self", "public", nil, rand.New(rand.NewPCG(7, 9)))
	if err := old.TryHost(ip, "https://example.net/a", "x", now, netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	assertBusy(t, old.TryHost(ip, "https://example.net/b", "y", now.Add(time.Second), netip.Addr{}, false, time.Time{}))
}

func TestHostAttemptsFifthFailed(t *testing.T) {
	table, now := newNowHostsTable(), netAt(0)
	ip := netip.MustParseAddr("198.51.100.7")

	for i := range 5 {
		addr := fmt.Sprintf("https://example.net/%d", i)
		node := fmt.Sprintf("n%d", i)
		if err := table.TryHost(ip, addr, node, now, netip.Addr{}, false, time.Time{}); err != nil {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
		table.FailedHost(ip, addr, node)
	}
	assertBusy(t, table.TryHost(ip, "https://example.net/5", "n5", now.Add(time.Minute), netip.Addr{}, false, time.Time{}))
	assertBusy(t, table.TryHost(ip, "https://example.net/5", "n5", now.Add(24*time.Hour-time.Second), netip.Addr{}, false, time.Time{}))
	if err := table.TryHost(ip, "https://example.net/5", "n5", now.Add(24*time.Hour), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("after 24 hours: %v", err)
	}
}

func TestHostAttemptsThreeMoreAfterProof(t *testing.T) {
	table, now := newNowHostsTable(), netAt(0)
	ip := netip.MustParseAddr("198.51.100.7")

	// Prove one identity at two addresses: still counts once (+3, so 8 total).
	for _, addr := range []string{"https://example.net/a", "https://example.net/b"} {
		if err := table.TryHost(ip, addr, "x", now, netip.Addr{}, false, time.Time{}); err != nil {
			t.Fatal(err)
		}
		table.ProvedHostAt(ip, addr, "x", now)
	}
	for i := range 8 {
		addr := fmt.Sprintf("https://example.net/f%d", i)
		node := fmt.Sprintf("f%d", i)
		if err := table.TryHost(ip, addr, node, now.Add(time.Minute), netip.Addr{}, false, time.Time{}); err != nil {
			t.Fatalf("failed attempt %d of 8: %v", i+1, err)
		}
		table.FailedHost(ip, addr, node)
	}
	assertBusy(t, table.TryHost(ip, "https://example.net/f8", "f8", now.Add(time.Minute), netip.Addr{}, false, time.Time{}))

	// A day later the proof no longer grants the +3 bonus, so only 5 attempts may open.
	later := now.Add(24*time.Hour + time.Minute)
	opened := 0
	for i := range 10 {
		addr := fmt.Sprintf("https://example.net/next%d", i)
		node := fmt.Sprintf("next%d", i)
		if table.TryHost(ip, addr, node, later, netip.Addr{}, false, time.Time{}) == nil {
			opened++
			table.FailedHost(ip, addr, node)
		}
	}
	if opened != 5 {
		t.Fatalf("opened %d after 24 hours, want 5", opened)
	}
}

func TestHostAttemptsTotalOf32(t *testing.T) {
	table, now := newNowHostsTable(), netAt(0)
	ip := netip.MustParseAddr("198.51.100.7")

	for i := range 100 {
		addr := fmt.Sprintf("https://example.net/p%d", i)
		node := fmt.Sprintf("p%d", i)
		if err := table.TryHost(ip, addr, node, now, netip.Addr{}, false, time.Time{}); err != nil {
			t.Fatalf("prove %d: %v", i, err)
		}
		table.ProvedHostAt(ip, addr, node, now)
	}
	for i := range 32 {
		addr := fmt.Sprintf("https://example.net/f%d", i)
		node := fmt.Sprintf("f%d", i)
		if err := table.TryHost(ip, addr, node, now.Add(time.Minute), netip.Addr{}, false, time.Time{}); err != nil {
			t.Fatalf("failed attempt %d of 32: %v", i+1, err)
		}
		table.FailedHost(ip, addr, node)
	}
	assertBusy(t, table.TryHost(ip, "https://example.net/f32", "f32", now.Add(2*time.Minute), netip.Addr{}, false, time.Time{}))
}

func TestHostAttemptsFourOpenAtOnce(t *testing.T) {
	table, now := newNowHostsTable(), netAt(0)
	ip := netip.MustParseAddr("198.51.100.7")

	for i := range 4 {
		addr := fmt.Sprintf("https://example.net/%d", i)
		node := fmt.Sprintf("n%d", i)
		if err := table.TryHost(ip, addr, node, now, netip.Addr{}, false, time.Time{}); err != nil {
			t.Fatalf("open %d: %v", i+1, err)
		}
	}
	assertBusy(t, table.TryHost(ip, "https://example.net/4", "n4", now, netip.Addr{}, false, time.Time{}))

	// Ending one as failed frees an open slot while keeping it in the 24-hour count.
	table.FailedHost(ip, "https://example.net/0", "n0")
	if err := table.TryHost(ip, "https://example.net/4", "n4", now.Add(time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("fifth after one failed: %v", err)
	}
	assertBusy(t, table.TryHost(ip, "https://example.net/5", "n5", now.Add(2*time.Second), netip.Addr{}, false, time.Time{}))

	// Proving an open attempt frees its open slot, removes it from failed count, and raises the limit to 8.
	table.ProvedHostAt(ip, "https://example.net/1", "n1", now.Add(3*time.Second))
	if err := table.TryHost(ip, "https://example.net/5", "n5", now.Add(4*time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("after one proved: %v", err)
	}
}

func TestHostAttemptsProofLeavesOtherFailure(t *testing.T) {
	table, now := newNowHostsTable(), netAt(0)
	ip := netip.MustParseAddr("198.51.100.7")

	// Prove x at /a.
	if err := table.TryHost(ip, "https://example.net/a", "x", now, netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	table.ProvedHostAt(ip, "https://example.net/a", "x", now)

	// y fails at /a.
	if err := table.TryHost(ip, "https://example.net/a", "y", now.Add(time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	table.FailedHost(ip, "https://example.net/a", "y")

	// A second proof of x at /a does not erase y's failure.
	if err := table.TryHost(ip, "https://example.net/a", "x", now.Add(2*time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("proved node x at /a: %v", err)
	}
	table.ProvedHostAt(ip, "https://example.net/a", "x", now.Add(2*time.Second))
	assertBusy(t, table.TryHost(ip, "https://example.net/a", "z", now.Add(3*time.Second), netip.Addr{}, false, time.Time{}))

	// BUSY of x at /a does not erase y's failure either.
	if err := table.TryHost(ip, "https://example.net/a", "x", now.Add(4*time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	sec := int64(30)
	if w := table.AnswersBusyAt(HostSpan(ip), "https://example.net/a", "x", &sec); w != [2]int64{30, 30} {
		t.Fatalf("busy wait %v", w)
	}
	assertBusy(t, table.TryHost(ip, "https://example.net/a", "z", now.Add(5*time.Second), netip.Addr{}, false, time.Time{}))

	// x is not exempt at another address /b.
	if err := table.TryHost(ip, "https://example.net/b", "x", now.Add(6*time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	table.FailedHost(ip, "https://example.net/b", "x")
	assertBusy(t, table.TryHost(ip, "https://example.net/b", "x", now.Add(7*time.Second), netip.Addr{}, false, time.Time{}))
}

func TestHostAttemptsRestart(t *testing.T) {
	table, now := newNowHostsTable(), netAt(0)
	ip := netip.MustParseAddr("198.51.100.7")

	// Prove x at /p (+3 -> limit 8), fail 3 at /a (max per address), and leave 4 open at /o0../o3.
	if err := table.TryHost(ip, "https://example.net/p", "x", now, netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	table.ProvedHostAt(ip, "https://example.net/p", "x", now)

	for i := range 3 {
		at := now.Add(time.Duration(i) * 10 * time.Minute)
		if err := table.TryHost(ip, "https://example.net/a", "a", at, netip.Addr{}, false, time.Time{}); err != nil {
			t.Fatal(err)
		}
		table.FailedHost(ip, "https://example.net/a", "a")
	}
	openAt := now.Add(30 * time.Minute)
	for i := range 4 {
		addr := fmt.Sprintf("https://example.net/o%d", i)
		node := fmt.Sprintf("o%d", i)
		if err := table.TryHost(ip, addr, node, openAt, netip.Addr{}, false, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	// Before restart: 4 are open, so /last is blocked by the 4-open limit.
	assertBusy(t, table.TryHost(ip, "https://example.net/last", "last", openAt.Add(time.Second), netip.Addr{}, false, time.Time{}))

	// Save and reload (simulating a restart).
	raw, err := json.Marshal(table)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadTable(raw, rand.New(rand.NewPCG(7, 9)))
	if err != nil {
		t.Fatal(err)
	}
	again.Now = true

	after := openAt.Add(2 * time.Second)
	// /a still has 3 attempts in 24 h.
	assertBusy(t, again.TryHost(ip, "https://example.net/a", "a2", after.Add(15*time.Minute), netip.Addr{}, false, time.Time{}))
	// /o0 still has its 600 s spacing.
	assertBusy(t, again.TryHost(ip, "https://example.net/o0", "o0", after, netip.Addr{}, false, time.Time{}))
	// Previously open attempts are closed after restart, and x's proof survived (limit 8, used 7 -> 1 left).
	if err := again.TryHost(ip, "https://example.net/last", "last", after, netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("8th attempt after restart failed: %v", err)
	}
	again.FailedHost(ip, "https://example.net/last", "last")
	// 9th attempt exceeds 5 + 3 = 8.
	assertBusy(t, again.TryHost(ip, "https://example.net/ninth", "ninth", after.Add(time.Second), netip.Addr{}, false, time.Time{}))
	// Proved node x at /p is still exempt after restart.
	if err := again.TryHost(ip, "https://example.net/p", "x", after.Add(2*time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("proved node x blocked after restart: %v", err)
	}
}

func TestHostAttemptsOlderStateFile(t *testing.T) {
	now := netAt(0)
	// State file written by the older code (only Node, At, Busy in HostLog).
	oldTable := NewTable("self", "public", nil, rand.New(rand.NewPCG(7, 9)))
	oldTable.Attempted("198.51.100.7", false, now)
	oldTable.Attempted("198.51.100.7", false, now.Add(10*time.Minute))
	oldTable.Attempted("198.51.100.8", true, now)
	oldTable.Attempted("2001:db8::7", false, now)
	raw, err := json.Marshal(oldTable)
	if err != nil {
		t.Fatal(err)
	}

	// Loading without Now preserves the old behaviour.
	loadedOld, err := LoadTable(raw, rand.New(rand.NewPCG(7, 9)))
	if err != nil {
		t.Fatal(err)
	}
	if !loadedOld.MayAttempt("198.51.100.8", now.Add(time.Second)) {
		t.Fatal("old node host blocked without Now")
	}
	if loadedOld.MayAttempt("198.51.100.7", now.Add(15*time.Minute)) {
		t.Fatal("old spacing lost without Now")
	}

	// Loading with Now keeps the recorded attempts (including IPv6 normalized to /64)
	// and does not let legacy Node:true exempt unknown identities.
	loadedNow, err := LoadTable(raw, rand.New(rand.NewPCG(7, 9)))
	if err != nil {
		t.Fatal(err)
	}
	loadedNow.Now = true
	ip7 := netip.MustParseAddr("198.51.100.7")
	// 2 attempts were already recorded on 198.51.100.7, so only 3 more may open in 24 h.
	opened := 0
	for i := range 5 {
		addr := fmt.Sprintf("https://example.net/m%d", i)
		node := fmt.Sprintf("m%d", i)
		if loadedNow.TryHost(ip7, addr, node, now.Add(20*time.Minute), netip.Addr{}, false, time.Time{}) == nil {
			opened++
			loadedNow.FailedHost(ip7, addr, node)
		}
	}
	if opened != 3 {
		t.Fatalf("opened %d after loading 2 legacy attempts, want 3", opened)
	}
	// Legacy IPv6 host 2001:db8::7 migrated to 2001:db8::/64 (1 attempt recorded -> 4 left).
	v6 := netip.MustParseAddr("2001:db8::99")
	opened = 0
	for i := range 6 {
		addr := fmt.Sprintf("https://example.net/v6-%d", i)
		node := fmt.Sprintf("v6-%d", i)
		if loadedNow.TryHost(v6, addr, node, now.Add(20*time.Minute), netip.Addr{}, false, time.Time{}) == nil {
			opened++
			loadedNow.FailedHost(v6, addr, node)
		}
	}
	if opened != 4 {
		t.Fatalf("opened %d on migrated IPv6 /64, want 4", opened)
	}
	// Legacy Node:true on 198.51.100.8 does not exempt arbitrary identities under Now.
	ip8 := netip.MustParseAddr("198.51.100.8")
	if err := loadedNow.TryHost(ip8, "https://example.net/a", "stranger", now.Add(20*time.Minute), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	loadedNow.FailedHost(ip8, "https://example.net/a", "stranger")
	assertBusy(t, loadedNow.TryHost(ip8, "https://example.net/a", "stranger", now.Add(20*time.Minute+time.Second), netip.Addr{}, false, time.Time{}))
}

func TestHostAttemptsMemoryBounds(t *testing.T) {
	table, now := newNowHostsTable(), netAt(0)
	friend := netip.MustParseAddr("198.51.100.1")
	if err := table.TryHost(friend, "https://friend.example/a", "friend", now, netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	table.ProvedHostAt(friend, "https://friend.example/a", "friend", now)

	// Fill recent up to triesKept with invented hosts.
	for i := range triesKept + 100 {
		ip := netip.AddrFrom4([4]byte{byte(60 + i>>16), byte(i >> 8), byte(i), 1})
		_ = table.TryHost(ip, "https://inv.example/x", "inv", now.Add(time.Second), netip.Addr{}, false, time.Time{})
	}
	if len(table.hosts.recent) != triesKept {
		t.Fatalf("recent has %d hosts, want %d", len(table.hosts.recent), triesKept)
	}
	// Unknown host must wait when memory is full of fresh attempts.
	assertBusy(t, table.TryHost(netip.MustParseAddr("198.51.100.250"), "https://new.example/x", "new", now.Add(2*time.Second), netip.Addr{}, false, time.Time{}))
	// Already proved contact at its proved address is still allowed.
	if err := table.TryHost(friend, "https://friend.example/a", "friend", now.Add(2*time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("proved friend blocked when recent full: %v", err)
	}
	// After 24 hours, expired hosts are cleared and room returns.
	if err := table.TryHost(netip.MustParseAddr("198.51.100.250"), "https://new.example/x", "new", now.Add(24*time.Hour+time.Second), netip.Addr{}, false, time.Time{}); err != nil {
		t.Fatalf("after 24 hours: %v", err)
	}

	// Many proved entries stay bounded by nodesKept, even at one instant.
	for i := range nodesKept + 500 {
		ip := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, byte(i >> 16), byte(i >> 8), byte(i)})
		table.ProvedHostAt(ip, "https://many.example/x", fmt.Sprintf("n%d", i), now.Add(25*time.Hour))
	}
	if table.hosts.provedCount > nodesKept || table.hosts.provedCount == 0 {
		t.Fatalf("provedCount = %d, want in (0, %d]", table.hosts.provedCount, nodesKept)
	}
	if b, err := json.Marshal(table); err != nil || len(b) > 8<<20 {
		t.Fatalf("marshal: err=%v len=%d", err, len(b))
	}
}
