package mesh

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The present MSH-028 is off unless Now is set. These tests fail when that path
// is missing: the old list does not drop a candidate at its turn, does not cap a
// stranger's address group at 2, and counts a whole IPv6 address as one host.

func nowTable() *Table {
	t := NewTable("self", "public", nil, rand.New(rand.NewPCG(1, 2)))
	t.Now = true
	return t
}

func proveNow(t *Table, id, source string, now time.Time) {
	p := netPeer(id, 1, 1, nil)
	t.Introduce(p, source, now)
	c := netProof(p, source)
	t.Proven(c, now)
}

func TestNowMSH028(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		table := NewTable("self", "public", nil, netRnd())
		now := netAt(0)
		table.Introduce(netPeer("a", 1, 1, nil), "card", now)
		if _, ok := table.NextCandidate(now); !ok || table.Candidates() != 1 {
			t.Fatal("without Now a candidate leaves the list at its turn")
		}
		one := netip.MustParseAddr("2001:db8::7")
		other := netip.MustParseAddr("2001:db8::8")
		if table.Try(one, now) != nil || table.Try(other, now) != nil {
			t.Fatal("without Now an IPv6 host is its whole address")
		}
	})

	t.Run("order", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		proveNow(table, "a", "card 1", now)
		for _, id := range []string{"b", "c", "d"} {
			table.IntroduceBy("a", Peer{ID: id}, now)
		}
		table.IntroduceRecordFrom(Peer{ID: "d"}, []string{"card 1"}, "", now)
		table.IntroduceRecordFrom(Peer{ID: "e"}, []string{"card 1"}, "", now)
		want := []string{"e", "b", "d", "c", ""}
		drawn := [][]string{{"e", "c", "b", "d"}, {"c", "b", "d"}, {"c", "d"}, {"c"}, nil}
		for i, id := range want {
			got, ok := table.Turn(drawn[i], nil, nil, nil, nil)
			if id == "" {
				if ok {
					t.Fatalf("turn %d tried %s", i, got)
				}
				continue
			}
			if !ok || got != id {
				t.Fatalf("turn %d tried %q, want %s", i, got, id)
			}
		}
	})

	t.Run("no-place", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		proveNow(table, "a", "card 1", now)
		table.IntroduceBy("a", Peer{ID: "b"}, now)
		table.IntroduceRecordFrom(Peer{ID: "d"}, []string{"card 1"}, "", now)
		table.IntroduceRecordFrom(Peer{ID: "e"}, []string{"card 1"}, "", now)
		got, ok := table.Turn([]string{"d", "e"}, nil, nil, []string{"d"}, nil)
		if !ok || got != "b" {
			t.Fatalf("tried %q, want b", got)
		}
		got, ok = table.Turn([]string{"e"}, nil, nil, nil, nil)
		if !ok || got != "e" {
			t.Fatalf("tried %q, want e", got)
		}
		if _, ok = table.Turn(nil, nil, nil, nil, nil); ok {
			t.Fatal("a candidate stayed after its turn")
		}
	})

	t.Run("busy", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		proveNow(table, "a", "card 1", now)
		table.IntroduceBy("a", Peer{ID: "b"}, now)
		table.IntroduceBy("a", Peer{ID: "c"}, now)
		steps := []struct {
			waits, busy []string
			want        string
		}{
			{nil, []string{"b"}, "b"},
			{[]string{"b"}, nil, "c"},
			{[]string{"b"}, nil, ""},
			{nil, nil, "b"},
			{nil, nil, ""},
		}
		for i, s := range steps {
			got, ok := table.Turn(nil, nil, s.waits, nil, s.busy)
			if s.want == "" {
				if ok {
					t.Fatalf("step %d tried %s", i, got)
				}
				continue
			}
			if !ok || got != s.want {
				t.Fatalf("step %d tried %q, want %s", i, got, s.want)
			}
		}
	})

	t.Run("person", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		proveNow(table, "a", "card 1", now)
		table.IntroduceRecordFrom(Peer{ID: "b"}, []string{"card 1"}, "", now)
		table.IntroduceRecordFrom(Peer{ID: "c"}, []string{"card 1"}, "", now)
		table.Introduce(Peer{ID: "z"}, "card 2", now)
		if got, ok := table.Turn(nil, nil, nil, nil, nil); !ok || got != "z" {
			t.Fatalf("first %q", got)
		}
		if got, ok := table.Turn([]string{"b", "c"}, nil, []string{"z"}, nil, nil); !ok || got != "b" {
			t.Fatalf("while z waits, %q", got)
		}
		if got, ok := table.Turn(nil, nil, nil, nil, nil); !ok || got != "z" {
			t.Fatalf("z again %q", got)
		}
		if got, ok := table.Turn(nil, []string{"z"}, nil, nil, nil); !ok || got != "z" {
			t.Fatalf("proof %q", got)
		}
		if !slices.Equal(table.Sources("z"), []string{"card 2"}) {
			t.Fatal(table.Sources("z"))
		}
		if got, ok := table.Turn(nil, nil, nil, nil, nil); !ok || got != "c" {
			t.Fatalf("after z, %q", got)
		}
	})

	t.Run("person-order", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		table.Introduce(netPeer("p1", 1, 1, nil), "card", now)
		table.Introduce(netPeer("p2", 1, 2, nil), "card", now)
		for range 3 {
			table.Trying("p1", now)
		}
		table.Heard("20.1.0.1", now)
		if p, ok := table.NextCandidate(now); !ok || p.ID != "p1" {
			t.Fatalf("first person %q", p.ID)
		}
		if table.Sources("p1") == nil || table.Sources("p2") == nil {
			t.Fatal("a person left the list")
		}
	})

	t.Run("leaves", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		proveNow(table, "a", "card", now)
		table.IntroduceBy("a", netPeer("b", 2, 2, nil), now)
		table.IntroduceRecordFrom(netPeer("e", 3, 3, nil), []string{"card"}, "", now)
		p, ok := table.NextCandidate(now)
		if !ok || p.ID != "e" || table.Candidates() != 1 {
			t.Fatalf("first %q, left %d", p.ID, table.Candidates())
		}
		table.Keep(p.ID, now.Add(time.Hour))
		if table.Candidates() != 2 {
			t.Fatal("BUSY did not put the candidate back")
		}
		if _, ok := table.NextCandidate(now); !ok || table.Candidates() != 1 {
			t.Fatalf("during the wait, left %d", table.Candidates())
		}
		p, ok = table.NextCandidate(now.Add(2 * time.Hour))
		if !ok || p.ID != "e" {
			t.Fatalf("after the wait %q", p.ID)
		}
	})

	t.Run("pack", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		proveNow(table, "a", "card 1", now)
		table.IntroducePack(Peer{ID: "x"}, "pack 1", now)
		table.IntroduceRecordFrom(Peer{ID: "y"}, []string{"card 1"}, "", now)
		if got, ok := table.Turn([]string{"x", "y"}, nil, nil, nil, nil); !ok || got != "y" {
			t.Fatalf("pack came first: %q", got)
		}
		if got, ok := table.Turn(nil, nil, nil, nil, nil); !ok || got != "x" {
			t.Fatalf("pack %q", got)
		}
	})

	t.Run("source", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		table.Introduce(netPeer("a", 1, 1, nil), "card1", now)
		table.Introduce(netPeer("a", 1, 1, nil), "card2", now)
		if !slices.Equal(table.Sources("a"), []string{"card1", "card2"}) {
			t.Fatal(table.Sources("a"))
		}
		table.Proven(netProof(netPeer("a", 1, 1, nil), "card1"), now)
		for i := range 300 {
			table.IntroduceBy("a", netPeer(fmt.Sprintf("n-%d", i), i%40, i%200, nil), now)
		}
		if n := table.Candidates(); n != sourcePlaces {
			t.Fatalf("%d candidates, the two sources were not one earliest source", n)
		}
		if table.Sources("n-0") == nil || table.Sources("n-255") == nil || table.Sources("n-256") != nil {
			t.Fatal("the earliest source evicted a candidate it already held")
		}
	})

	t.Run("same-source", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		for i := range 257 {
			table.Introduce(netPeer(fmt.Sprintf("p-%d", i), 1, i%200, nil), "s", now)
		}
		if table.Candidates() != sourcePlaces || table.Sources("p-0") == nil || table.Sources("p-255") == nil || table.Sources("p-256") != nil {
			t.Fatalf("places %d", table.Candidates())
		}
	})

	t.Run("full", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		for s := range 4 {
			id := fmt.Sprintf("n%d", s)
			proveNow(table, id, "card "+id, now)
			for i := range sourcePlaces {
				table.IntroduceBy(id, netPeer(fmt.Sprintf("%s-%d", id, i), (s*sourcePlaces+i)%80, i%200, nil), now)
			}
		}
		if table.Candidates() != candidatePlaces {
			t.Fatalf("places %d", table.Candidates())
		}
		table.IntroduceBy("n0", netPeer("late", 9, 9, nil), now)
		if table.Sources("late") != nil {
			t.Fatal("a full list took a name that was not from a person")
		}
		table.Introduce(netPeer("friend", 9, 8, nil), "card 5", now)
		if table.Candidates() != candidatePlaces+1 || !slices.Equal(table.Sources("friend"), []string{"card 5"}) {
			t.Fatalf("places %d, friend %v", table.Candidates(), table.Sources("friend"))
		}
		if table.Sources("n0-0") == nil {
			t.Fatal("the person took somebody else's place")
		}
	})

	t.Run("strangers", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		for i := range 300 {
			table.IntroduceRecordFrom(Peer{ID: fmt.Sprintf("s-%d", i)}, nil, fmt.Sprint(i%150), now)
		}
		if table.Candidates() != sourcePlaces {
			t.Fatalf("one source held %d", table.Candidates())
		}
		if !slices.Equal(table.Sources("s-0"), []string{}) {
			t.Fatal(table.Sources("s-0"))
		}
		one := nowTable()
		for i := range 5 {
			one.IntroduceRecordFrom(Peer{ID: fmt.Sprintf("g-%d", i)}, nil, "h", now)
		}
		if one.Candidates() != groupPlaces {
			t.Fatalf("one group held %d", one.Candidates())
		}
		if _, ok := one.Turn([]string{"g-0", "g-1"}, nil, nil, nil, nil); !ok {
			t.Fatal("no turn")
		}
		if !one.IntroduceRecordFrom(Peer{ID: "g-9"}, nil, "h", now) || one.Candidates() != groupPlaces {
			t.Fatal("a freed place was not filled")
		}
		proveNow(one, "a", "card", now)
		for i := range 4 {
			one.IntroduceRecordFrom(Peer{ID: fmt.Sprintf("c-%d", i)}, []string{"card"}, "h", now)
		}
		if one.Sources("c-3") == nil {
			t.Fatal("a record a contact brought was capped like a stranger")
		}
	})

	t.Run("former", func(t *testing.T) {
		table, now := nowTable(), netAt(0)
		table.Introduce(netPeer("a", 1, 1, nil), "card1", now)
		table.Introduce(netPeer("z", 2, 2, nil), "card1", now)
		table.Proven(netProof(netPeer("a", 1, 1, nil), "card1"), now)
		table.Proven(netProof(netPeer("z", 2, 2, nil), "card1"), now)
		table.Introduce(netPeer("z", 2, 2, nil), "card2", now)
		table.Answered("z", netAt(120))
		if table.Failed("a", netAt(0)) || table.Failed("a", netAt(60)) || !table.Failed("a", netAt(700)) {
			t.Fatal("a did not lose its place")
		}
		if !table.IntroduceBy("z", netPeer("a", 3, 3, nil), netAt(800)) {
			t.Fatal("not named again")
		}
		if !slices.Equal(table.Sources("a"), []string{"card1"}) {
			t.Fatal(table.Sources("a"))
		}
	})

	t.Run("addresses", func(t *testing.T) {
		table := nowTable()
		a := func(s string) Address { return Address{"https", s} }
		one := table.OrderAddresses("b", []Address{a("https://192.0.2.1:8443")}, false)
		two := table.OrderAddresses("b", []Address{a("https://192.0.2.2:8443")}, true)
		three := table.OrderAddresses("b", []Address{a("https://192.0.2.3:8443"), a("https://192.0.2.2:8443")}, false)
		got := []string{one[0].Address, two[0].Address, two[1].Address, three[0].Address, three[1].Address, three[2].Address}
		want := []string{
			"https://192.0.2.1:8443",
			"https://192.0.2.2:8443", "https://192.0.2.1:8443",
			"https://192.0.2.2:8443", "https://192.0.2.1:8443", "https://192.0.2.3:8443",
		}
		if !slices.Equal(got, want) {
			t.Fatal(got)
		}
	})

	t.Run("hosts", func(t *testing.T) {
		table := nowTable()
		now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
		ip := netip.MustParseAddr("198.51.100.7")
		if err := table.Try(ip, now); err != nil {
			t.Fatal(err)
		}
		table.ProvedHost(ip)
		if err := table.Try(ip, now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		table.ProvedHost(ip)
		if err := table.Try(ip, now.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := table.Try(ip, now.Add(3*time.Second)); err == nil || err.(*wwap.Error).Code != wwap.Busy {
			t.Fatal(err)
		}
		v6, same, other := netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("2001:db8::ffff:8"), netip.MustParseAddr("2001:db8:0:1::7")
		if table.Try(v6, now) != nil || table.Try(same, now) == nil || table.Try(other, now) != nil {
			t.Fatal("an IPv6 host is not its first 64 bits")
		}
		mapped, nat := netip.MustParseAddr("::ffff:198.51.100.9"), netip.MustParseAddr("64:ff9b::c633:6409")
		if table.Try(mapped, now) != nil || table.Try(nat, now) == nil {
			t.Fatal("an IPv4 address inside an IPv6 form counted apart")
		}
		sec := int64(60)
		if w := table.AnswersBusy(ip, &sec); w != [2]int64{60, 60} {
			t.Fatal(w)
		}
		if err := table.Try(ip, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		fresh := netip.MustParseAddr("198.51.100.8")
		if err := table.Try(fresh, now); err != nil {
			t.Fatal(err)
		}
		if w := table.AnswersBusy(fresh, nil); w != [2]int64{0, 30} {
			t.Fatal(w)
		}
		if err := table.Try(fresh, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if w := table.AnswersBusy(fresh, nil); w != [2]int64{0, 60} {
			t.Fatal(w)
		}
		given := now
		for i := range 5 {
			if err := table.TryFrom(netip.MustParseAddr("198.51.100.20"), now.Add(time.Duration(i)*time.Second), netip.Addr{}, false, given); err != nil {
				t.Fatal(err)
			}
		}
		later := now.Add(GivenFor)
		if err := table.TryFrom(netip.MustParseAddr("198.51.100.20"), later, netip.Addr{}, false, given); err != nil {
			t.Fatal(err)
		}
		if err := table.TryFrom(netip.MustParseAddr("198.51.100.20"), later.Add(time.Second), netip.Addr{}, false, given); err == nil {
			t.Fatal("the day had not ended")
		}
	})

	t.Run("inside", func(t *testing.T) {
		pub := "public"
		if MayConnectFrom(netip.MustParseAddr("127.0.0.1"), netip.Addr{}, false, pub) {
			t.Fatal("loopback")
		}
		priv := netip.MustParseAddr("192.168.1.9")
		if MayConnectFrom(priv, netip.Addr{}, false, pub) {
			t.Fatal("private, no source")
		}
		if !MayConnectFrom(priv, priv, false, pub) {
			t.Fatal("the record came from this address")
		}
		if !MayConnectFrom(netip.MustParseAddr("10.1.0.1"), netip.MustParseAddr("10.2.0.2"), true, pub) {
			t.Fatal("opened to the same range")
		}
		if MayConnectFrom(netip.MustParseAddr("10.1.0.1"), netip.MustParseAddr("192.168.0.1"), true, pub) {
			t.Fatal("another range")
		}
		if !MayConnectFrom(priv, netip.Addr{}, false, "test") {
			t.Fatal("not the mesh public")
		}
		table := nowTable()
		if err := table.Try(priv, netAt(0)); err == nil || err.(*wwap.Error).Code != wwap.NotWanted {
			t.Fatal(err)
		}
		if err := table.TryFrom(priv, netAt(0), priv, false, time.Time{}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("attempt-end", func(t *testing.T) {
		if AttemptEnds(nil, 0, nil) != 10 {
			t.Fatal("silence")
		}
		if AttemptEnds([]int64{0, 9}, 0, nil) != 19 {
			t.Fatal("a byte inside the window")
		}
		if AttemptEnds([]int64{0, 100}, 0, nil) != 10 {
			t.Fatal("a byte after the attempt would have ended")
		}
		if AttemptEnds([]int64{0}, 50, nil) != 60 {
			t.Fatal("wait")
		}
		early, late := int64(3), int64(50)
		if AttemptEnds(nil, 0, &early) != 3 || AttemptEnds(nil, 0, &late) != 10 {
			t.Fatal("error")
		}
		z := int64(0)
		spans := make([]AttemptSpan, 9)
		for i := range 8 {
			spans[i] = AttemptSpan{First: &z, End: 5}
		}
		spans[8] = AttemptSpan{End: 1}
		got := AttemptBegins(spans)
		for i := range 8 {
			if got[i] != 0 {
				t.Fatalf("attempt %d begins at %d", i, got[i])
			}
		}
		if got[8] != 5 {
			t.Fatal(got[8])
		}
		quiet := make([]AttemptSpan, 9)
		for i := range quiet {
			quiet[i] = AttemptSpan{End: 100}
		}
		got = AttemptBegins(quiet)
		if got[8] != 1 {
			t.Fatal(got)
		}
	})
}
