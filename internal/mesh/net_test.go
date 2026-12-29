package mesh

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Tests of the row NET that go beyond the vectors: limits, storing, and what the
// text says without a vector.

func netRnd() *rand.Rand { return rand.New(rand.NewPCG(3, 4)) }

func netRegion(t *testing.T, s string) *Region {
	t.Helper()
	r, err := ParseRegion(s)
	if err != nil {
		t.Fatal(err)
	}
	return &r
}

// netPeer has the address 20+g/200.g%200.0.host, so g is its address group.
func netPeer(id string, g, host int, r *Region) Peer {
	return Peer{id, []Address{{"https", fmt.Sprintf("https://%d.%d.0.%d", 20+g/200, g%200, host)}}, r}
}

func netProof(p Peer, sources ...string) Contact {
	ip := netip.MustParseAddr(HostOf("https", p.At[0].Address))
	return Contact{ID: p.ID, At: p.At, Region: p.Region, Used: p.At[0], IP: ip, PinMatched: true, Sources: sources}
}

func TestEarlierRootOfEveryLength(t *testing.T) {
	const most = 300
	names := netNames(most)
	roots := make([]string, most+1)
	for n := range roots {
		roots[n] = Root(names[:n])
	}
	for _, count := range []int{1, 16, 17, 255, 256, 257, 300} {
		for old := 1; old <= count; old++ {
			tiles := Path(names[:count], uint64(old-1))
			if err := Continues(uint64(old), roots[old], uint64(count), tiles, roots[count]); err != nil {
				t.Fatalf("%d of %d: %v", old, count, err)
			}
			if Continues(uint64(old), roots[old-1], uint64(count), tiles, roots[count]) == nil {
				t.Fatalf("%d of %d: accepts another root", old, count)
			}
		}
	}
	if CheckPath(names[0], 1<<63, ^uint64(0), nil, roots[1]) == nil { // no overflow, no panic
		t.Error("an empty path is accepted")
	}
	if Root([]string{"sha256:00"}) != "" {
		t.Error("a root over a name of another algorithm")
	}
}

func TestCandidateLimits(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	now := netAt(0)
	table.Introduce(netPeer("a", 0, 1, nil), "card", now)
	table.Proven(netProof(netPeer("a", 0, 1, &Region{})), now)
	for i := range 10000 { // MSH-062: one source offers 10,000 invented nodes
		table.IntroduceBy("a", netPeer(fmt.Sprint("x", i), i%400, i/400+2, &Region{}), now)
	}
	if n := table.Candidates(); n != sourcePlaces {
		t.Fatal(n, "candidates from one source")
	}
	// Candidates that were tried in vain make room. How often one host is tried is the
	// matter of TestOneVictimWithManyNames: here each has another one.
	tries := map[string]int{}
	for ; now.Before(netAt(20 * 3600)); now = now.Add(20 * time.Second) {
		p, ok := table.NextCandidate(now)
		if !ok {
			continue
		}
		host := HostOf("https", p.At[0].Address)
		if table.Try(netip.MustParseAddr(host), now) == nil {
			tries[host]++
		}
	}
	if len(tries) != sourcePlaces || table.Candidates() != 0 {
		t.Error(len(tries), "hosts tried,", table.Candidates(), "candidates left")
	}
}

func TestOneVictimWithManyNames(t *testing.T) { // MSH-062
	table := NewTable("self", "public", &Region{}, netRnd())
	attempts := 0
	for i := range 200 {
		p := Peer{fmt.Sprint("x", i), []Address{{"https", fmt.Sprintf("https://198.51.100.7:%d/p%d", 1000+i, i)}}, &Region{}}
		table.Introduce(p, "card", netAt(0))
	}
	for s := int64(0); s < 86400; s += 30 {
		if _, ok := table.NextCandidate(netAt(s)); ok && table.Try(netip.MustParseAddr("198.51.100.7"), netAt(s)) == nil {
			attempts++
		}
	}
	if attempts != hostAttempts {
		t.Error(attempts, "attempts in 24 hours")
	}
}

func TestFormerContacts(t *testing.T) { // MSH-029
	table := NewTable("self", "public", nil, netRnd())
	for i := range 1500 {
		p := netPeer(fmt.Sprint("n", i), i%400, i/400+1, nil)
		c := netProof(p, "card")
		c.Known = netAt(int64(-i)) // each one is known longer than those before it
		if !table.Proven(c, netAt(0)) {
			t.Fatal("no place for", p.ID)
		}
	}
	if n := len(table.Contacts()); n != allPlaces {
		t.Error(n, "contacts")
	}
	if n := len(table.Former()); n != formerPlaces {
		t.Error(n, "former contacts")
	}
	c, ok := table.NextFormer(netAt(400 * 86400))
	if !ok || !c.Known.Before(netAt(0)) || len(c.Sources) != 1 {
		t.Error("a former contact lost its age or sources:", c)
	}
	if _, ok := table.NextFormer(netAt(400*86400 + 1)); ok {
		t.Error("a former contact is kept for more than 400 days")
	}
}

// netDepart proves a contact and then takes it out of the active table.
// The duration is time known, independent of the order of departure.
func netDepart(t *testing.T, table *Table, i int, seconds int64) {
	t.Helper()
	c := Contact{ID: fmt.Sprint(i), Group: "a", Known: netAt(int64(i) - seconds)}
	if !table.Proven(c, netAt(int64(i))) {
		t.Fatal("no place for", c.ID)
	}
	table.lose(table.Get(c.ID))
}

func TestFormerContactsAcrossRestarts(t *testing.T) {
	table := NewTable("self", "public", nil, netRnd())
	table.UseNow()
	netDepart(t, table, 0, 100)
	for i := 1; i <= 512; i++ {
		netDepart(t, table, i, 50)
	}
	for i := 513; i <= 1024; i++ {
		netDepart(t, table, i, 0)
	}
	// The recent 512 stay even with a short history. Of the earlier
	// departures with equal time known, the first makes room.
	if len(table.Former()) != 1024 || table.former.get("1") != nil {
		t.Fatal("wrong departure forgotten")
	}
	raw, err := json.Marshal(table)
	if err != nil {
		t.Fatal(err)
	}
	after, err := LoadTable(raw, netRnd())
	if err != nil {
		t.Fatal(err)
	}
	after.UseNow()
	netDepart(t, after, 1025, 0)
	if len(after.Former()) != 1024 || after.former.get("513") != nil || after.former.get("0") == nil {
		t.Fatal("the first of the previous 512 recent contacts should have made room")
	}
	if !after.Proven(Contact{ID: "0", Group: "a"}, netAt(1100)) ||
		after.former.get("0") != nil || !after.Get("0").Known.Equal(netAt(-100)) {
		t.Fatal("a returning contact lost the time of its first proof")
	}
}

func TestFormerContactComesBack(t *testing.T) { // MSH-032
	own := netRegion(t, "68/5")
	table := NewTable("self", "public", own, netRnd())
	table.Proven(netProof(netPeer("old", 0, 1, own), "card 1"), netAt(0))
	table.Proven(netProof(netPeer("other", 1, 1, own), "card 2"), netAt(0))
	for _, s := range []int64{100, 400, 800} {
		table.Answered("other", netAt(s))
		table.Failed("old", netAt(s))
	}
	if table.Get("old") != nil || len(table.Former()) != 1 {
		t.Fatal("the contact did not lose its place")
	}
	for i := range ownPlaces - 1 {
		table.Proven(netProof(netPeer(fmt.Sprint("n", i), 2+i, 1, own), "card 2"), netAt(1000+int64(i)))
	}
	if table.Proven(netProof(netPeer("late", 90, 1, own), "card 2"), netAt(5000)) {
		t.Error("a newcomer got a place in a full list")
	}
	if !table.Proven(netProof(netPeer("old", 0, 1, own)), netAt(6000)) {
		t.Fatal("the former contact got no place")
	}
	c := table.Get("old")
	if !c.Known.Equal(netAt(0)) || !reflect.DeepEqual(c.Sources, []string{"card 1"}) {
		t.Error("it came back as", c.Known, c.Sources)
	}
	if table.Get(fmt.Sprint("n", ownPlaces-2)) != nil {
		t.Error("the contact known for the shortest time kept its place")
	}
}

func TestStoredTable(t *testing.T) { // MSH-029, MSH-062: SINGLE_SOURCE also after a restart
	own := netRegion(t, "68/5")
	table := NewTable("self", "public", own, netRnd())
	table.Introduce(netPeer("a", 0, 1, nil), "card 1", netAt(0))
	table.Proven(netProof(netPeer("a", 0, 1, own)), netAt(0))
	for i := range 40 {
		p := netPeer(fmt.Sprint("n", i), i+1, 1, &Region{5, table.own.Neighbour(i % 5).Head})
		table.IntroduceBy("a", p, netAt(1))
		if i%2 == 0 {
			table.Proven(netProof(p), netAt(int64(i)))
		}
	}
	table.Attempted("198.51.100.7", false, netAt(5))
	table.Answered("a", netAt(6))
	table.Failed("n2", netAt(7))
	first, err := json.Marshal(table)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadTable(first, netRnd())
	if err != nil {
		t.Fatal(err)
	}
	second, _ := json.Marshal(again)
	if string(first) != string(second) {
		t.Errorf("stored twice:\n%s\n%s", first, second)
	}
	if again.MayAttempt("198.51.100.7", netAt(100)) {
		t.Error("the restart forgot an attempt")
	}
	state, reasons := StateOf(true, again.Contacts(), false, nil, netAt(60))
	if state != StateLinked || !reflect.DeepEqual(reasons, []string{SingleSource}) {
		t.Error(state, reasons)
	}
	if _, err := LoadTable([]byte("{"), netRnd()); err == nil {
		t.Error("reads a torn file")
	}
}

func TestIntakeOfRecords(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	p := netPeer("x", 1, 1, &Region{})
	if table.IntroduceRecord(p, []string{"card"}, netAt(0)) || table.Candidates() != 0 {
		t.Error("the literal text makes no candidate from a record")
	}
	table.IntakeRecords = true
	if !table.IntroduceRecord(p, nil, netAt(0)) || len(table.Sources("x")) != 0 {
		t.Error("a record from a stranger is no introduction")
	}
	table.Proven(netProof(p), netAt(1))
	if _, reasons := StateOf(true, table.Contacts(), false, nil, netAt(1)); !reflect.DeepEqual(reasons, []string{FewContacts, FewNetworks, SingleSource}) {
		t.Error(reasons)
	}
}

func TestRegionChange(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	for i := range ownPlaces { // half of them on each side of the first bit
		table.Proven(netProof(netPeer(fmt.Sprint("n", i), i, 1, &Region{1, Key{byte(i%2) << 7}}), "card"), netAt(int64(i)))
	}
	own := netRegion(t, "0/1")
	table.SetRegion(own)
	if n := len(table.places[0].contacts); n != neighbourPlaces {
		t.Error(n, "contacts in N(0)")
	}
	if n := len(table.places[ownList].contacts); n != ownPlaces/2 {
		t.Error(n, "contacts in the own list")
	}
	if n := len(table.Former()); n != ownPlaces/2-neighbourPlaces {
		t.Error(n, "former contacts")
	}
	groups := 0
	for _, n := range table.groups {
		groups += n
	}
	if groups != len(table.Contacts()) {
		t.Error("the address groups count", groups)
	}
}

// The eighth covering answer may arrive while another question is open.
// That question can withdraw the only offer that counted (MSH-033).
func TestLookupLateWithdrawal(t *testing.T) {
	var starts []Contact
	for i := range 8 {
		starts = append(starts, netProof(netPeer(fmt.Sprint("s", i), i, 1, &Region{})))
	}
	l := NewLookup("self", OfKey(Key{1}), starts, 0, Goal{Wanted: 1})
	l.Now, l.EveryPath = true, true
	ask := func() string {
		t.Helper()
		p, ok := l.Next()
		if !ok {
			t.Fatalf("expected another question, end %q", l.End())
		}
		return p.ID
	}
	for i := range 8 {
		near := []Peer{netPeer(fmt.Sprint("n", i), 8+i, 1, &Region{})}
		l.Take(ask(), i < 7, &Region{}, near, 0, 0)
	}
	first, late := ask(), ask()
	l.Take(first, true, &Region{}, nil, 0, 1)
	if _, ok := l.Next(); ok || l.End() != EndDone {
		t.Fatalf("expected the topic goal, end %q", l.End())
	}
	l.Take(late, true, &Region{}, nil, 0, -1)
	l.Take(ask(), true, &Region{}, nil, 0, 1)
	if _, ok := l.Next(); ok || l.End() != EndDone {
		t.Fatalf("expected another offer to finish the lookup, end %q", l.End())
	}
}

func TestLookupReadByName(t *testing.T) {
	var starts []Contact
	for i := range 8 {
		starts = append(starts, netProof(netPeer(fmt.Sprint("s", i), i, 1, &Region{})))
	}
	l := NewLookup("self", OfKey(Key{1}), starts, 0, Goal{Wanted: 1})
	l.Now, l.EveryPath = true, true
	for i := range 8 {
		p, ok := l.Next()
		if !ok {
			t.Fatalf("missing question %d", i)
		}
		found := 0
		if i == 0 {
			found = 1
		}
		l.Take(p.ID, true, &Region{}, []Peer{netPeer("next", 9, 1, &Region{})}, 0, found)
	}
	if _, ok := l.Next(); ok || l.End() != EndDone {
		t.Fatal("the first eight answered and gave one offer")
	}
	l.AddListings(-1) // A record fetched by name withdrew the offer.
	p, ok := l.Next()
	if !ok || p.ID != "next" {
		t.Fatalf("skipped the ninth node, end %q", l.End())
	}
	l.Take(p.ID, true, &Region{}, nil, 0, 1)
	if _, ok := l.Next(); ok || l.End() != EndDone {
		t.Fatal("the ninth node gave another offer")
	}
	if n, g, asked, _ := l.Result(); n != 9 || g != 9 || asked != 9 {
		t.Fatalf("lost the lookup history: %d covering, %d groups, %d asked", n, g, asked)
	}
}

func TestLookupWithOpenQuestions(t *testing.T) { // 8 questions at once
	var starts []Contact
	for i := range 8 {
		starts = append(starts, netProof(netPeer(fmt.Sprint("s", i), i, 1, &Region{})))
	}
	l := NewLookup("self", OfKey(Key{1}), starts, 0, Goal{Slot: true})
	for range 8 {
		if _, ok := l.Next(); !ok {
			t.Fatal("a path does not start")
		}
	}
	if _, ok := l.Next(); ok || l.Over() {
		t.Fatal("asks more while everything is open")
	}
	l.Answer("s3", true, nil, []Peer{netPeer("n", 9, 1, &Region{}), netPeer("self", 10, 1, &Region{})}, 5, 0)
	if p, ok := l.Next(); !ok || p.ID != "n" {
		t.Fatal("does not go on with the path that has an answer:", p.ID)
	}
	for _, id := range []string{"s0", "s1", "s2", "s4", "s5", "s6", "s7", "n"} {
		l.Answer(id, true, nil, nil, 5, 0)
	}
	if _, ok := l.Next(); ok || l.End() != EndDone || l.Best() != 5 {
		t.Error("ended with", l.End(), l.Best())
	}
}

func TestPlacing(t *testing.T) { // MSH-035: 8 copies, in at least 4 address groups where possible
	var starts []Contact
	own, wide := OfKey(Key{1}).First(4), Region{} // both cover the key, and the first is on a higher level
	for i := range 8 {
		starts = append(starts, netProof(netPeer(fmt.Sprint("s", i), i%2, i+1, &own)))
	}
	l := NewLookup("self", OfKey(Key{1}), starts, 4, Goal{})
	n := 0
	for p, ok := l.Next(); ok; p, ok = l.Next() {
		l.Answer(p.ID, false, p.Region, []Peer{netPeer(fmt.Sprint("n", n), n%2, 20+n, &own), netPeer(fmt.Sprint("m", n), 2+n%4, 60+n, &wide)}, 0, 0)
		if n++; n == 20 {
			break
		}
	}
	offers := l.Placing()
	kept, groups := 0, map[string]bool{}
	for p, ok := offers.Next(); ok; p, ok = offers.Next() {
		g := Group("https", p.At[0].Address, netip.Addr{})
		offers.Kept(g)
		kept, groups[g] = kept+1, true
	}
	if kept < copiesWanted || len(groups) != copyGroups || kept > copiesWanted+2 {
		t.Error(kept, "copies in", len(groups), "address groups")
	}
}

// The nodes that cover the key come before all others, also when another one shares more bits with it. Without 8 copies the
// others follow, but never only because of their address group (MSH-035).
func TestPlacingOutsideTheKey(t *testing.T) {
	near, wide := OfKey(Key{0xc0}).First(2), Region{}
	for _, c := range []struct{ covering, want int }{{7, 9}, {8, 8}} {
		l := NewLookup("self", OfKey(Key{0xb5}).First(8), []Contact{netProof(netPeer("o", 1, 1, &near)), netProof(netPeer("p", 2, 2, &near))}, 4, Goal{})
		var named []Peer
		for i := range c.covering {
			named = append(named, netPeer(fmt.Sprint("n", i), 9, 10+i, &wide))
		}
		for p, ok := l.Next(); ok; p, ok = l.Next() {
			l.Answer(p.ID, p.ID[0] == 'n', p.Region, named, 0, 0)
		}
		offers, order := l.Placing(), ""
		for p, ok := offers.Next(); ok; p, ok = offers.Next() {
			order += p.ID[:1]
			if p.ID != "o" { // it refuses
				offers.Kept(Group("https", p.At[0].Address, netip.Addr{}))
			}
		}
		if len(order) != c.want || strings.Trim(order[:min(c.covering, len(order))], "n") != "" {
			t.Errorf("%d nodes cover the key, and the offers go to %s", c.covering, order)
		}
	}
}

func TestNarrowingOfEqualHalves(t *testing.T) {
	var contacts []*Contact
	for i := range 40 {
		contacts = append(contacts, &Contact{ID: fmt.Sprint(i), Group: fmt.Sprint(i), Region: &Region{}})
	}
	halves := map[string]int{}
	rnd := netRnd()
	for range 1000 {
		r, ok := Narrow(Region{}, contacts, 0, rnd)
		if !ok {
			t.Fatal("does not narrow")
		}
		halves[r.String()]++
	}
	if halves["0/1"] < 400 || halves["8/1"] < 400 {
		t.Error(halves)
	}
}

func TestChecksTakeTurns(t *testing.T) { // MSH-038: the nearer regions first, but all of them
	var c Checks
	var turns []int
	for range 4 {
		i, _ := c.Next(3)
		turns = append(turns, i)
	}
	if !reflect.DeepEqual(turns, []int{2, 1, 0, 2}) {
		t.Error(turns)
	}
	if _, ok := c.Next(0); ok {
		t.Error("the whole space has no neighbour region")
	}
}

func TestOneTurnInTwelve(t *testing.T) { // MSH-036
	var timer Timer
	former := 0
	for range 240 {
		timer.Next(map[int]bool{TaskNear: true}, 4, nil)
		if timer.Former {
			former++
		}
	}
	if former != 20 {
		t.Error(former, "of 240 turns tried a former contact")
	}
}

func TestCoversOfAnotherRegion(t *testing.T) {
	c := &Covers{Own: netRegion(t, "68/5"), LastLive: netAt(0), LiveSince: netAt(0)}
	c.SetRegion(netRegion(t, "/0"), netAt(10))
	for region, want := range map[string]bool{"68/5": true, "680/9": true, "60/5": false, "8/1": false, "/0": false} {
		if c.Covers(netRegion(t, region), netAt(10)) != want {
			t.Error(region, "is", !want)
		}
	}
	c.SetRegion(netRegion(t, "6/4"), netAt(20))
	if len(c.Parts) != 1 || c.Parts[0].Region != *netRegion(t, "60/5") {
		t.Error("after narrowing", c.Parts)
	}
	for i := range 5000 { // many small copies cannot make the list of parts grow without limit
		c.Copied(fmt.Sprint("n", i), OfKey(Key{0x60, byte(i), byte(i >> 8)}))
	}
	if len(c.Parts) > partsMax {
		t.Error(len(c.Parts), "parts")
	}
}

// fullTable has every list full: a region of 20 bits, all candidates and former
// contacts. A network of many millions of nodes gives no longer lists than this.
func fullTable() *Table {
	own := OfKey(Key{0x68, 0x11, 0x22}).First(20)
	table := NewTable("self", "public", &own, netRnd())
	for list := -1; list < own.Bits; list++ {
		region, places := own, ownPlaces
		if list >= 0 {
			region, places = own.Neighbour(list), neighbourPlaces
		}
		for i := range places {
			p := netPeer(fmt.Sprintf("contact %d of %d", i, list), i, 2+list, &region)
			table.Proven(netProof(p, fmt.Sprint("card ", i%5)), netAt(int64(i)))
		}
	}
	for i := range formerPlaces {
		table.former.add(&Contact{ID: fmt.Sprint("former ", i), Answered: netAt(0), Region: &own})
	}
	for i := range candidatePlaces {
		region := own
		table.addCandidate(netPeer(fmt.Sprint("candidate ", i), i%400, 100+i/400, &region), []string{fmt.Sprint("card ", i%5)}, true, netAt(0))
	}
	return table
}

func BenchmarkFullTable(b *testing.B) {
	table := fullTable()
	target := OfKey(Key{0x68, 0x11, 0x2f})
	b.Logf("%d contacts, %d candidates, %d former contacts", len(table.Contacts()), table.Candidates(), len(table.Former()))
	stored, _ := json.Marshal(table)
	b.Logf("%d bytes when stored", len(stored))
	side := table.own.Neighbour(3)
	for range 8 { // this list has free places, so a node in it is wanted
		table.lose(table.places[3].contacts[0])
	}
	for i, c := range table.candidates { // and all candidates are wanted and untried
		c.Region, c.Tries, c.Group = &side, 0, fmt.Sprint("group ", i)
	}
	for name, run := range map[string]func(){
		"near":          func() { table.Near(&target, netAt(60)) },
		"candidate":     func() { table.NextCandidate(netAt(60)) },
		"named by near": func() { table.IntroduceBy("contact 1 of 1", netPeer("new", 3, 3, &Region{}), netAt(60)) },
		"starts":        func() { table.StartsFor(&target) },
		"named, and wanted": func() { // the dearest case: everybody has to be looked at
			table.IntroduceBy("contact 1 of 1", Peer{fmt.Sprint("new ", len(table.candidates)), []Address{{"https", "https://99.1.0.1"}}, &side}, netAt(60))
		},
	} {
		b.Run(name, func(b *testing.B) {
			for range b.N {
				run()
			}
		})
	}
}

func TestStartsFromDifferentSources(t *testing.T) { // MSH-033
	table := NewTable("self", "public", &Region{}, netRnd())
	for i := range 20 { // 18 contacts of one card, and one each of two others
		source := "card 1"
		if i > 17 {
			source = fmt.Sprint("card ", i)
		}
		table.Proven(netProof(netPeer(fmt.Sprint("n", i), i, 1, &Region{}), source), netAt(int64(i)))
	}
	first := map[string]bool{}
	for _, c := range table.Starts()[:3] {
		first[c.Sources[0]] = true
	}
	if len(first) != 3 || len(table.Starts()) != lookupPaths {
		t.Error("the first three paths begin at", first)
	}
}

func TestHostOfAddress(t *testing.T) { // MSH-057
	for address, want := range map[string]string{
		"https://192.0.2.10:8443":     "192.0.2.10",
		"https://node.example/a/b":    "node.example",
		"https://[2001:db8::7]:443/x": "2001:db8::7",
		"https://[2001:db8::7]":       "2001:db8::7",
		"https://192.0.2.10:443@evil": "",
		"https://user@192.0.2.10":     "",
		"https://192.0.2.10?x=1":      "",
		"https://192.0.2.10\\@evil":   "",
		"https://192.0.2.10:0":        "",
		"https://192.0.2.10:99999":    "",
		"https://[2001:db8::7":        "",
		"https://[2001:db8::7]443":    "",
		"https://[fe80::1%25en0]":     "",
		"https://[192.0.2.10]":        "",
		"http://192.0.2.10":           "",
		"wss://192.0.2.10":            "",
		"":                            "",
	} {
		if got := HostOf("https", address); got != want {
			t.Errorf("%s has the host %q", address, got)
		}
	}
	if got := HostOf("frame-stream", "tls://192.0.2.10:900"); got != "192.0.2.10" {
		t.Error("frame-stream:", got)
	}
}

func TestMayWiden(t *testing.T) { // MSH-038
	for _, c := range []struct {
		records, own, bits, most int
		want                     bool
	}{
		{30, 3, 2, 60, true}, {31, 3, 2, 60, false}, {15, 3, 1, 60, true}, {16, 3, 1, 60, false},
		{1 << 40, 512, 0, 0, true}, {1, 512, 0, 60, false}, {0, 512, 0, 60, true}, {70, 3, 3, 60, true},
	} {
		if got := MayWiden(c.records, c.own, c.bits, c.most); got != c.want {
			t.Errorf("%+v gives %v", c, got)
		}
	}
}
