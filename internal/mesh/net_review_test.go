package mesh

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"
	"unsafe"
)

// Tests from the first review of contacts, lookups and regions. Those named TestReview failed with the
// code before that review, although all vectors passed.
// Those named TestLimit are for lines that no test noticed when they were changed.

const netYears = 10 * 365 * 24 * time.Hour // a clock that is wrong by 10 years (MSH-062)

// ---- clocks (MSH-031) ----

// netStepped is t after somebody set the wall clock: time.Now then gives another
// wall time and goes on with the same monotonic reading. There is no other way to
// make such a time in a test. The seconds begin at bit 30 of the first member.
func netStepped(t time.Time, by time.Duration) time.Time {
	*(*uint64)(unsafe.Pointer(&t)) += uint64(int64(by/time.Second) << 30)
	return t
}

func TestReviewClockThatWasSet(t *testing.T) {
	start := time.Now()
	for _, by := range []time.Duration{time.Hour, -time.Hour} {
		later := netStepped(start.Add(time.Second), by)
		if later.Sub(start) != time.Second || later.Round(0).Sub(start.Round(0)) != by+time.Second {
			t.Skip("this Go stores a time in another way")
		}
		var g ClockGuard
		g.Look(start, 0)
		if tell := g.Look(later, time.Second); tell == "" || g.MaySign() || g.MayDelete() {
			t.Errorf("the wall clock was set by %s, and the node says %q, signs: %v", by, tell, g.MaySign())
		}
	}
}

func TestClockAfterAPause(t *testing.T) {
	for _, elapsed := range []time.Duration{299 * time.Second, 300 * time.Second} {
		var g ClockGuard
		g.Look(netAt(10), 0)
		// The wall clock went back by one second. The difference between
		// the two clocks changed by 300 or 301 seconds (MSH-031).
		tell := g.Look(netAt(9), elapsed)
		if g.MaySign() || !g.Stored.Equal(netAt(10)) {
			t.Fatal("a step back must keep the stored instant and stop signing")
		}
		if elapsed == 299*time.Second {
			if tell != "" || !g.MayDelete() {
				t.Error("at 300 seconds only signing waits")
			}
			continue
		}
		if tell != ClockJumped || g.MayDelete() {
			t.Error("the forward clock advanced 301 seconds more than the wall clock")
		}
		g.Look(netAt(11), elapsed+2*time.Second)
		if g.MaySign() || g.MayDelete() {
			t.Error("passing the stored instant alone cannot settle the doubt")
		}
		g.Contacts([]time.Duration{0}, true)
		if !g.MaySign() || !g.MayDelete() {
			t.Error("one agreeing contact should settle the doubt")
		}
	}
}

func TestReviewClockIsWrongAtTheStart(t *testing.T) { // MSH-062: no valid record is destroyed
	g := &ClockGuard{Stored: netAt(0)}
	for run := range 2 { // the second start must not take the wrong time for a good one
		g.Look(netAt(0).Add(netYears), 0)
		if g.MayDelete() {
			t.Fatalf("start %d: deletes everything before any contact has answered", run+1)
		}
		b, _ := json.Marshal(g)
		g = &ClockGuard{}
		if err := json.Unmarshal(b, g); err != nil {
			t.Fatal(err)
		}
	}
	g.Look(netAt(0).Add(netYears), 0)
	// The start itself is the doubt. Contacts that disagree do not end it, and do not
	// start signing again (MSH-031). They still must not be what stops a clock that
	// was not already in doubt: that is most-contacts-disagree in the vectors.
	if g.Contacts([]time.Duration{netYears, netYears}, true) != ClockDiffers || g.MayDelete() || g.MaySign() {
		t.Error("the contacts say that the clock is wrong:", g.Reasons(), g.MayDelete(), g.MaySign())
	}
	g = &ClockGuard{Stored: netAt(0)}
	g.Look(netAt(90*86400), 0) // switched off for 90 days, and the clock is right
	if g.Contacts([]time.Duration{0, time.Second}, true) != "" || !g.MayDelete() {
		t.Error("the contacts agree, and nothing is deleted")
	}
	g = &ClockGuard{Stored: netAt(0)}
	g.Look(netAt(90*86400), 0)
	if g.Confirm(); !g.MayDelete() {
		t.Error("the operator has confirmed the time, and nothing is deleted")
	}
}

// netReload stores a table and reads it again, as a restart does.
func netReload(t *testing.T, table *Table) *Table {
	t.Helper()
	b, err := json.Marshal(table)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadTable(b, netRnd())
	if err != nil {
		t.Fatal(err)
	}
	return again
}

func TestClockCorrectionKeepsTheContactAndItsWait(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Proven(netProof(netPeer("east", 1, 1, &Region{}), "card"), netAt(3600))
	table.Proven(netProof(netPeer("west", 2, 1, &Region{}), "card"), netAt(-1800))
	table.Failed("east", netAt(3650))
	east := table.Get("east")
	east.Retry = netAt(120)
	table.ClockConfirmed(netAt(0))
	again := netReload(t, table)
	east = again.Get("east")
	if !east.Known.Equal(netAt(0)) || !east.Answered.Equal(netAt(0)) || len(east.Fails) != 1 || !east.Fails[0].Equal(netAt(0)) {
		t.Errorf("past observations after correction %+v", east)
	}
	if !east.Retry.Equal(netAt(120)) || !again.Get("west").Answered.Equal(netAt(-1800)) {
		t.Error("confirmation changed a deadline or an earlier answer")
	}
	if len(again.Live(netAt(1799))) != 1 || len(again.Live(netAt(1800))) != 0 {
		t.Error("the corrected answer must age from confirmation")
	}
}

func TestClockCorrectionAndTheFirstCard(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Introduce(netPeer("friend", 1, 1, nil), "card", netAt(3600))
	table.Trying("friend", netAt(3610))
	before := table.named["friend"].Next
	table.ClockConfirmed(netAt(0))
	again := netReload(t, table)
	c := again.named["friend"]
	if !c.Given.Equal(netAt(0)) || !c.Tried.Equal(netAt(0)) || !again.turns[c.Payer].Equal(netAt(0)) {
		t.Error("card observations still ahead of the confirmed time")
	}
	if c.Tries != 1 || !c.Next.Equal(before) || !c.given(netAt(86399)) || c.given(netAt(86400)) {
		t.Error("card lost its wait, attempt count or first day")
	}
}

func TestReviewTimesFromAWrongClock(t *testing.T) {
	wrong := netAt(0).Add(netYears) // the clock was ahead, and is right after the restart
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Proven(netProof(netPeer("silent", 1, 1, &Region{}), "card"), wrong)
	table.Failed("silent", wrong)
	table.IntroduceBy("silent", netPeer("named", 2, 1, &Region{}), wrong)
	table.NextCandidate(wrong)
	table.Attempted("198.51.100.7", false, wrong)
	table = netReload(t, table)
	if n := len(table.Live(netAt(0))); n != 0 {
		t.Error(n, "contact counts as live until the wrong date comes")
	}
	if n := len(table.Near(nil, netAt(0))); n != 0 {
		t.Error(n, "contact is named in near until the wrong date comes")
	}
	if _, ok := table.NextContact(netAt(3601)); !ok {
		t.Error("a contact is not asked until the wrong date comes")
	}
	if table.MayAttempt("198.51.100.7", netAt(0)) { // nobody knows when it was tried, so its 24 hours begin now
		t.Error("the attempt is forgotten")
	}
	if !table.MayAttempt("198.51.100.7", netAt(86401)) {
		t.Error("a host is not tried until the wrong date comes")
	}
	table.Failed("silent", netAt(3601))
	table.NextCandidate(netAt(0))
	if _, ok := table.NextCandidate(netAt(86401)); !ok {
		t.Error("a candidate is not tried until the wrong date comes")
	}
	_, reasons := StateOf(true, nil, true, []time.Time{wrong, wrong, wrong}, netAt(0))
	if !reflect.DeepEqual(reasons, []string{FewContacts, FewNetworks, SingleSource, NotFindable}) {
		t.Error("read-backs of the wrong date count:", reasons)
	}

	covers := NewCovers(&Region{}, wrong)
	covers.Answered(wrong)
	for s := int64(0); s <= 86400; s += 900 {
		covers.Answered(netAt(s))
	}
	if !covers.Covers(&Region{}, netAt(86400)) {
		t.Error("after 24 hours with live contacts covers is false until the wrong date comes")
	}
}

func TestReviewFormerContactsAndAWrongClock(t *testing.T) { // MSH-029, MSH-062
	table := NewTable("self", "public", nil, netRnd())
	for i := range 100 {
		c := netProof(netPeer(fmt.Sprint("n", i), i, 1, nil), "card")
		c.Known = netAt(int64(-i))
		table.Proven(c, netAt(0))
	}
	had := len(table.Former())
	table.NextFormer(netAt(0).Add(netYears))
	if n := len(table.Former()); had == 0 || n != had {
		t.Errorf("one look with a clock that is 10 years ahead leaves %d of %d former contacts", n, had)
	}
	if _, ok := table.NextFormer(netAt(1)); !ok {
		t.Error("no former contact is left when the clock is right again")
	}
}

// ---- hosts (MSH-028) ----

func TestReviewFullMemoryOfHosts(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	friend := netProof(netPeer("friend", 0, 1, &Region{}), "card")
	table.Proven(friend, netAt(0))
	tried := 0
	for i := range 70000 { // a day of lookups that lead to invented hosts
		ip := netip.AddrFrom4([4]byte{byte(60 + i>>16), byte(i >> 8), byte(i), 1})
		if table.Try(ip, netAt(int64(i))) == nil {
			tried++
		}
	}
	if !table.MayAttempt(HostKey(friend.IP), netAt(70000)) {
		t.Errorf("after attempts to %d invented hosts the node may not connect to its own contact", tried)
	}
	for i := range 100000 { // a stranger answers as a node at very many addresses
		ip := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, byte(i >> 16), byte(i >> 8), byte(i)})
		table.Attempted(HostKey(ip), true, netAt(70000+int64(i)/10))
	}
	if b, _ := json.Marshal(table); len(b) > 8<<20 {
		t.Errorf("the table has %d MB when stored", len(b)>>20)
	}
}

func TestReviewInnerAddressesAreNotTried(t *testing.T) { // MSH-028, last row
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Proven(netProof(netPeer("a", 0, 1, &Region{}), "card"), netAt(0))
	table.IntroduceBy("a", Peer{"inner", []Address{{"https", "https://10.1.2.3"}, {"https", "https://[::1]:80"}}, &Region{}}, netAt(0))
	if p, ok := table.NextCandidate(netAt(1)); ok {
		t.Error("a turn goes to", p.At)
	}
}

// ---- cards (MSH-015, MSH-025): one valid card that leads to one reachable node is enough ----

func TestReviewCardForASilentContact(t *testing.T) { // its address was blocked, it moved, and a friend brings the new one
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Proven(netProof(netPeer("a", 0, 1, &Region{}), "card 1"), netAt(0))
	for s := int64(100); s < 7200; s += 600 {
		table.Failed("a", netAt(s))
	}
	table.Introduce(netPeer("a", 1, 1, nil), "card 2", netAt(7200))
	for s := int64(7200); s < 9000; s += 10 {
		if p, ok := table.NextCandidate(netAt(s)); ok && reflect.DeepEqual(p.At, netPeer("a", 1, 1, nil).At) {
			return
		}
	}
	t.Error("the address on the new card is never tried")
}

func TestReviewCardCorrectsAnAddress(t *testing.T) { // a stranger named the friend first, with a false address
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Proven(netProof(netPeer("stranger", 0, 1, &Region{}), "card 1"), netAt(0))
	table.IntroduceBy("stranger", netPeer("friend", 1, 1, &Region{}), netAt(1))
	table.Introduce(netPeer("friend", 2, 1, nil), "card 2", netAt(2))
	p, ok := table.NextCandidate(netAt(3))
	if !ok || len(p.At) == 0 || p.At[0] != netPeer("friend", 2, 1, nil).At[0] {
		t.Error("the node tries", p.At)
	}
}

func TestReviewCardIsTriedAgain(t *testing.T) { // the friend is switched off for a day
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Introduce(netPeer("friend", 1, 1, nil), "card", netAt(0))
	last := int64(-1)
	for s := int64(0); s < 3*86400; s += 10 {
		if p, ok := table.NextCandidate(netAt(s)); ok && table.Try(netip.MustParseAddr(HostOf("https", p.At[0].Address)), netAt(s)) == nil {
			last = s
		}
	}
	if last < 2*86400 {
		t.Errorf("the last attempt was after %d s, and the card is forgotten", last)
	}
}

func TestReviewCardFindsRoom(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	for i := range 4 {
		id := fmt.Sprint("a", i)
		table.Proven(netProof(netPeer(id, i, 1, &Region{}), fmt.Sprint("card ", i)), netAt(0))
		for k := range 400 {
			table.IntroduceBy(id, netPeer(fmt.Sprint(id, " names ", k), 10+k, 1+i, &Region{}), netAt(1))
		}
	}
	if n := table.Candidates(); n != candidatePlaces {
		t.Fatal(n, "candidates")
	}
	table.Introduce(netPeer("friend", 9, 9, nil), "card of a friend", netAt(2))
	if len(table.Sources("friend")) != 1 {
		t.Error("strangers fill all places, and the card of a friend is refused")
	}
	if n := table.Candidates(); n > candidatePlaces {
		t.Error(n, "candidates")
	}
}

func TestReviewCardAfterFourPacks(t *testing.T) { // the person read four large packs before
	table := NewTable("self", "public", &Region{}, netRnd())
	for i := range 4 {
		for k := range sourcePlaces {
			table.Introduce(netPeer(fmt.Sprint("p", i, " ", k), 10+k, 1+i, nil), fmt.Sprint("pack ", i), netAt(1))
		}
	}
	table.Proven(netProof(netPeer("a", 0, 1, &Region{}), "card 1"), netAt(1))
	if table.IntroduceBy("a", netPeer("named by a", 9, 8, &Region{}), netAt(2)) {
		t.Error("a node that another node named takes the place of one that a person named")
	}
	if !table.Introduce(netPeer("friend", 9, 9, nil), "card of a friend", netAt(2)) || table.Candidates() != candidatePlaces {
		t.Error("the card of a friend is refused, candidates:", table.Candidates())
	}
}

func TestReviewSourceOfAnOpenAttempt(t *testing.T) { // MSH-025: the sources of every node are recorded
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Proven(netProof(netPeer("a", 0, 1, &Region{}), "card 1"), netAt(0))
	for k := range 300 {
		table.IntroduceBy("a", netPeer(fmt.Sprint("n", k), 10+k, 1, &Region{}), netAt(1))
	}
	p, ok := table.NextCandidate(netAt(2))
	if !ok {
		t.Fatal("no candidate")
	}
	table.IntroduceBy("a", netPeer("one more", 9, 9, &Region{}), netAt(3)) // while the attempt is open
	table.Proven(netProof(p), netAt(4))
	if got := table.Sources(p.ID); !reflect.DeepEqual(got, []string{"card 1"}) {
		t.Error("the new contact has the sources", got)
	}
}

// ---- contacts (MSH-027, MSH-029, MSH-032) ----

func TestReviewFirstContactHasNoRegion(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Introduce(netPeer("a", 0, 1, nil), "card", netAt(0))
	table.Proven(netProof(netPeer("a", 0, 1, nil)), netAt(1))
	for _, when := range []string{"now", "after a restart"} {
		if state, _ := StateOf(true, table.Contacts(), false, nil, netAt(2)); state != StateLinked {
			t.Errorf("%s the state is %s, although a proven node answers", when, state)
		}
		if n := len(table.Live(netAt(2))); n != 1 {
			t.Errorf("%s %d live contacts", when, n)
		}
		if _, ok := table.NextContact(netAt(2)); !ok {
			t.Errorf("%s there is nobody to ask for near", when)
		}
		table = netReload(t, table)
	}
}

func TestReviewGroupLimitHoldsInAFullList(t *testing.T) {
	table := NewTable("self", "public", netRegion(t, "0/1"), netRnd())
	for i := range ownPlaces { // all from one address group, before there were eight
		table.Proven(netProof(netPeer(fmt.Sprint("same", i), 0, 1+i, netRegion(t, "0/1")), "card"), netAt(int64(i)))
	}
	for i := range 10 {
		table.Proven(netProof(netPeer(fmt.Sprint("side", i), 1+i, 1, netRegion(t, "8/1")), "card"), netAt(100))
	}
	placed := 0
	for i := range 60 {
		if table.Proven(netProof(netPeer(fmt.Sprint("new", i), 20+i, 1, netRegion(t, "0/1")), "card"), netAt(200+int64(i))) {
			placed++
		}
	}
	if placed != ownPlaces-groupPlaces {
		t.Errorf("one address group holds the whole list: %d of 60 nodes in other networks got a place", placed)
	}
	if n := len(table.Contacts()); n != ownPlaces+10 {
		t.Error(n, "contacts")
	}
}

func TestReviewNobodyIsRemovedWhileNobodyAnswers(t *testing.T) {
	table := NewTable("self", "public", nil, netRnd())
	table.Proven(netProof(netPeer("a", 0, 1, nil), "card"), netAt(0))
	table.Proven(netProof(netPeer("b", 1, 1, nil), "card"), netAt(0))
	table.Failed("a", netAt(100)) // one lost packet
	table.Answered("b", netAt(120))
	for _, s := range []int64{300, 500, 900, 3000} { // then the cable of this node is cut
		table.Failed("b", netAt(s))
		if table.Failed("a", netAt(s)) {
			t.Fatalf("a contact is removed after %d s, although nobody has answered since 120 s", s)
		}
	}
}

// ---- lookups (MSH-033) ----

// An answer that was stored with a clock that was ahead is no sign that somebody
// answers now.
func TestReviewAnswerFromTheFuture(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	for i := range 3 {
		table.Proven(netProof(netPeer(fmt.Sprint("c", i), i, 1, &Region{})), netAt(0).Add(netYears))
	}
	for s := int64(0); s <= 1800; s += 300 { // the clock is right again, and the cable is cut
		for i := range 3 {
			if table.Failed(fmt.Sprint("c", i), netAt(s)) {
				t.Fatalf("c%d is removed after %d s, and nobody has answered", i, s)
			}
		}
	}
}

// One owner has 12 nodes in one address group. In near each has an address first
// that nobody can use, or that is dead, in 12 other groups. A lookup that goes by
// what `near` says ends after 9 of them, with "8 address groups".
func TestReviewHiddenAddressGroup(t *testing.T) {
	target := OfKey(Key{1})
	for name, decoy := range map[string]string{"inner": "https://10.%d.0.1", "dead": "https://40.%d.0.1"} {
		table := NewTable("self", "public", &Region{}, netRnd())
		table.Proven(netProof(netPeer("first", 0, 1, &Region{}), "card"), netAt(0))
		liars := make([]Peer, 12)
		for i := range liars {
			liars[i] = Peer{fmt.Sprint("liar ", i), []Address{
				{"https", fmt.Sprintf(decoy, i)},
				{"https", fmt.Sprintf("https://198.51.100.%d", i+1)}}, &Region{}}
		}
		l := table.Lookup(target, Goal{Slot: true})
		for p, ok := l.Next(); ok; p, ok = l.Next() {
			near := liars
			if p.ID != "first" {
				near = nil
				l.Reached(p.ID, "198.51.0.0/16") // the connection went to the second address
			}
			l.Answer(p.ID, true, nil, near, 1, 0)
		}
		if n, groups, asked, _ := l.Result(); groups != 2 || l.End() != EndDone || asked != map[string]int{"inner": 9, "dead": 13}[name] {
			t.Errorf("%s: %d nodes at one address group count as %d groups, and the lookup ends with %q after %d", name, n, groups, l.End(), asked)
		}
	}
}

// Without a word from the caller, an address that the mesh never uses is not the
// first one that the client can use: the group limit L holds for the liars.
func TestReviewInnerAddressIsNoGroup(t *testing.T) {
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Proven(netProof(netPeer("first", 0, 1, &Region{}), "card"), netAt(0))
	l := table.Lookup(OfKey(Key{1}), Goal{Slot: true})
	l.Next()
	l.Answer("first", true, nil, []Peer{{"liar", []Address{{"https", "https://10.0.0.1"}, {"https", "https://198.51.100.1"}}, &Region{}},
		{"nowhere", []Address{{"https", "https://127.0.0.1"}}, &Region{}}}, 1, 0)
	p, ok := l.Next()
	if !ok || p.ID != "liar" {
		t.Fatal("asks", p.ID)
	}
	l.Answer("liar", true, nil, nil, 1, 0)
	if _, groups, _, _ := l.Result(); groups != 2 || !l.covered("198.51.0.0/16") {
		t.Error("the group is that of an address that is never used")
	}
	if p, ok := l.Next(); ok {
		t.Error("asks", p.ID, "which has no address that is ever used")
	}
}

func (l *Lookup) covered(group string) bool { _, groups := l.covering(); return groups[group] }

func TestReviewAnswerAfterTheEnd(t *testing.T) {
	l := NewLookup("self", OfKey(Key{1}), []Contact{netProof(netPeer("a", 0, 1, &Region{}), "card")}, 0, Goal{Slot: true})
	l.Next()
	l.Answer("a", true, nil, []Peer{netPeer("b", 1, 1, &Region{}), netPeer("c", 2, 1, &Region{})}, 1, 0)
	l.Next() // b is open
	l.Answer("a", true, nil, nil, 1, 0)
	if n, _, _, _ := l.Result(); n != 1 {
		t.Errorf("one node counts as %d", n)
	}
	if p, ok := l.Next(); ok {
		t.Errorf("%s is asked while the question of its path is open", p.ID)
	}
}

// ---- repair (MSH-036, MSH-038) ----

func TestReviewCandidatesThatCannotBeTried(t *testing.T) {
	own, side := netRegion(t, "0/1"), netRegion(t, "8/1")
	table := NewTable("self", "public", own, netRnd())
	for i := range 8 { // 8 contacts in N(0): more than 3 and fewer than 12
		table.Proven(netProof(netPeer(fmt.Sprint("n", i), i/2, 1+i, side), "card"), netAt(0))
	}
	for i := range 6 {
		table.Proven(netProof(netPeer(fmt.Sprint("own", i), 10+i, 1, own), "card"), netAt(0))
	}
	for name, p := range map[string]Peer{
		"without an address":               {"x", nil, side},
		"with an inner address":            {"x", []Address{{"https", "https://192.168.1.1"}}, side},
		"in an address group that is full": netPeer("x", 0, 99, side),
	} {
		one := netReload(t, table)
		one.IntroduceBy("n0", p, netAt(1))
		if _, ok := one.NextCandidate(netAt(2)); !ok && one.CandidatesIn(*side) {
			t.Errorf("one invented node %s stops the repair for good", name)
		}
	}
	one := netReload(t, table)
	victim := []Address{{"https", "https://198.51.100.7"}}
	for i := range 200 {
		one.IntroduceBy("n0", Peer{fmt.Sprint("x", i), victim, side}, netAt(1))
	}
	for s := int64(0); s < 7200; s += 60 {
		if p, ok := one.NextCandidate(netAt(s)); ok {
			_ = one.Try(netip.MustParseAddr(HostOf("https", p.At[0].Address)), netAt(s))
		}
	}
	if one.CandidatesIn(*side) {
		t.Error("200 names for one dead host stop the repair for weeks: 3 attempts in 24 hours")
	}
	for s := int64(7200); s < 2*86400; s += 60 { // on the next day the host may be tried again
		one.Proven(netProof(netPeer("own0", 10, 1, own)), netAt(s))
		if one.MayAttempt("203.0.113.9", netAt(s)); s > 86400+7200 && !one.CandidatesIn(*side) {
			t.Fatal("197 candidates are left, and their host is free again")
		}
	}
}

func TestReviewChecksGoOnWhenTheRegionChanges(t *testing.T) {
	own := *netRegion(t, "68/5")
	var c Checks
	far := 0
	for range 4 { // the region changes again and again
		for _, bits := range []int{5, 4} {
			for range 2 {
				i, _ := c.Next(bits)
				if c.Done(i, own.First(bits), nil, true) && i == 0 {
					return // the third check in a row that found fewer than 4 widens
				}
				if i == 0 {
					far++
				}
			}
		}
	}
	t.Errorf("16 checks in turn never widened. N(0) was checked %d times", far)
}

func TestReviewLongWait(t *testing.T) {
	if w := Wait(4, math.MaxInt64, netRnd()); w < 90*time.Second {
		t.Error("the wait after too many bytes is", w)
	}
}

func TestReviewOwnRecordIsMetAgain(t *testing.T) { // MSH-064
	covers, guard := NewCovers(&Region{}, netAt(0)), OwnGuard{}
	guard.Seen(2, 1, covers, netAt(0))
	covers.Copied("x", Region{})
	guard.Seen(2, 1, covers, netAt(10)) // every holder returns the same record
	covers.Copied("y", Region{})
	if !covers.Covers(&Region{}, netAt(20)) || guard.MaySign() {
		t.Error("each meeting begins the copying again")
	}
}

// ---- lines that could be changed without a test that failed ----

func TestLimitAttempts(t *testing.T) { // MSH-028
	var a Attempts
	for i := range 8 {
		if !a.Begin() {
			t.Fatal("only", i, "attempts at once")
		}
	}
	if a.Begin() {
		t.Error("a ninth attempt at once")
	}
	if a.End(); !a.Begin() || a.Begin() {
		t.Error("the end of an attempt makes room for one")
	}
	most, rnd := time.Duration(0), netRnd()
	for range 1000 {
		most = max(most, FirstAttemptWait(rnd))
	}
	if most > 60*time.Second || most < 55*time.Second {
		t.Error("the longest wait for the first attempt is", most)
	}
}

func TestLimitMemoryOfHosts(t *testing.T) {
	h := newHosts()
	for i := range 2 * nodesKept {
		h.Attempted(fmt.Sprint("node ", i), true, netAt(int64(i)))
	}
	if len(h.nodes) > nodesKept || !h.May(fmt.Sprint("node ", 2*nodesKept-1), netAt(2*nodesKept)) {
		t.Error("remembers", len(h.nodes), "hosts of nodes, and not the last one")
	}
	for i := range triesKept + 1000 {
		h.Attempted(fmt.Sprint("host ", i), false, netAt(20000))
	}
	if len(h.tries) != triesKept || h.May("host 0", netAt(20001)) || h.May("new", netAt(20001)) {
		t.Error("remembers attempts to", len(h.tries), "hosts, and allows one that it could not remember")
	}
	if !h.May("new", netAt(20000+86400)) || len(h.tries) != 0 {
		t.Error("the attempts are 24 hours old, and", len(h.tries), "of them are remembered")
	}
	for i := range nodesKept + 1 { // all at one instant
		h.Attempted(fmt.Sprint("again ", i), true, netAt(200000))
	}
	if len(h.nodes) > nodesKept {
		t.Error("remembers", len(h.nodes), "hosts of nodes")
	}
}

func TestLimitGroupOfAMailbox(t *testing.T) { // section 2: a binding without IP address is one group
	for _, binding := range []string{"mailbox", "bpv7"} {
		if g := Group(binding, "x", netip.MustParseAddr("198.51.100.7")); g != binding {
			t.Error(binding, "is in the group", g)
		}
	}
}

func TestLimitInstantAhead(t *testing.T) { // the 300 s of MSH-031
	c := Contact{Answered: netAt(300)}
	if !c.Live(netAt(0)) || since(netAt(300), netAt(0)) != -300*time.Second {
		t.Error("two clocks that differ by 300 s are both right")
	}
	c.Answered = netAt(301)
	if c.Live(netAt(0)) {
		t.Error("an answer that comes in 301 s counts")
	}
}

func TestLimitFormer(t *testing.T) { // MSH-029: the last 1,024
	table := NewTable("self", "public", &Region{}, netRnd())
	for i := range 1024 + 1 {
		table.former.add(&Contact{ID: fmt.Sprint("n", i), Answered: netAt(0)})
	}
	if n := len(table.Former()); n != 1024 || table.former.get("n0") != nil || table.former.get("n1") == nil {
		t.Error("keeps", n, "former contacts")
	}
}

func TestLimitMemoryOfOneTable(t *testing.T) { // nothing that a stranger sends may grow without bound
	own := OfKey(Key{}).First(4)
	table := NewTable("self", "public", &own, netRnd())
	five := Peer{ID: "five", Region: &own}
	for i := range 5 {
		five.At = append(five.At, Address{"https", fmt.Sprintf("https://%d.1.0.1", 30+i)})
	}
	table.Introduce(five, "card", netAt(0))
	if at := table.candidates[0].At; len(at) != 4 {
		t.Error("a candidate has", len(at), "addresses")
	}
	proof := netProof(five)
	table.Proven(proof, netAt(0))
	if at := table.Get("five").Peer().At; len(at) != 4 {
		t.Error("an entry of near has", len(at), "addresses")
	}
	for i := range 40 {
		table.Introduce(five, fmt.Sprint("card ", i), netAt(0))
		table.addSource("five", fmt.Sprint("card ", i))
		table.Proven(netProof(netPeer(fmt.Sprint("bare ", i), 100+i, 1, nil)), netAt(int64(i)))
	}
	if n := len(table.Sources("five")); n != 16 {
		t.Error("remembers", n, "sources of one node")
	}
	if n := len(table.Contacts()); n != 1+16 {
		t.Error("holds", n-1, "contacts without a region")
	}
	for i := range 200 {
		table.unplaced.add(&Contact{ID: fmt.Sprint("n", i)})
	}
	if n := len(table.unplaced.list); n != 64 {
		t.Error("remembers", n, "proven nodes without a place")
	}
}

func TestLimitFailures(t *testing.T) { // MSH-032: three in a row over at least 10 minutes
	table := NewTable("self", "public", &Region{}, netRnd())
	table.Proven(netProof(netPeer("a", 0, 1, &Region{})), netAt(0))
	table.Proven(netProof(netPeer("b", 1, 1, &Region{})), netAt(0))
	for s := int64(100); s <= 700; s += 10 { // asked more often than the waits allow
		table.Answered("b", netAt(s))
		removed := table.Failed("a", netAt(s))
		if removed != (s == 700) {
			t.Fatalf("removed is %v at %d s, and the first failure was at 100 s", removed, s)
		}
		if a := table.Get("a"); a != nil && len(a.Fails) > 10 {
			t.Fatal("remembers", len(a.Fails), "failures")
		}
	}
}

func TestLimitContactThatMoves(t *testing.T) { // a contact that loses its place is a former contact
	own := OfKey(Key{}).First(4)
	side := own.Neighbour(0)
	table := NewTable("self", "public", &own, netRnd())
	for i := range neighbourPlaces {
		table.Proven(netProof(netPeer(fmt.Sprint("old ", i), i, 1, &side)), netAt(0))
	}
	table.Proven(netProof(netPeer("moves", 50, 1, &own)), netAt(10))
	if table.Proven(netProof(netPeer("moves", 50, 1, &side)), netAt(20)) || table.Get("moves") != nil {
		t.Fatal("it has a place in a list that is full of older ones")
	}
	if f := table.Former(); len(f) != 1 || f[0].ID != "moves" || !f[0].Known.Equal(netAt(10)) {
		t.Error("it is forgotten")
	}
}

// netSide is a table with an own region of 4 bits and a list N(0) with n old contacts,
// which have the source "old".
func netSide(n int) (table *Table, side Region) {
	own := OfKey(Key{}).First(4)
	side = own.Neighbour(0)
	table = NewTable("self", "public", &own, netRnd())
	for i := range n {
		table.Proven(netProof(netPeer(fmt.Sprint("old ", i), i, 1, &side), "old"), netAt(0))
	}
	return table, side
}

func TestLimitSourcesOfAFormerContact(t *testing.T) { // section 2: remembering and naming add none
	table, side := netSide(4)
	table.Proven(netProof(netPeer("friend", 50, 1, &side), "card"), netAt(0))
	table.lose(table.Get("friend"))
	table.IntroduceBy("old 0", netPeer("friend", 50, 1, &side), netAt(10))
	table.Proven(netProof(netPeer("friend", 50, 1, &side)), netAt(20))
	if got := table.Sources("friend"); !reflect.DeepEqual(got, []string{"card"}) {
		t.Error("it has the sources", got)
	}
}

func TestLimitWanted(t *testing.T) { // whom to try when the list is full
	table, side := netSide(neighbourPlaces - 1)
	table.Introduce(netPeer("late", 50, 1, &side), "card", netAt(1))
	table.Proven(netProof(netPeer("last", 51, 1, &side)), netAt(2)) // now the list is full
	if p, ok := table.NextCandidate(netAt(3)); ok {
		t.Error("tries", p.ID, "for which there is no place")
	}
	if table.Proven(netProof(netPeer("late", 50, 1, &side)), netAt(4)) || table.unplaced.get("late") == nil {
		t.Fatal("there is a place")
	}
	if table.IntroduceBy("old 0", netPeer("late", 50, 1, &side), netAt(5)) {
		t.Error("a node without a place, proven a second ago, is a candidate again")
	}
	table.former.add(&Contact{ID: "older", Known: netAt(-100), Answered: netAt(-50)})
	table.IntroduceBy("old 0", netPeer("older", 52, 1, &side), netAt(6))
	if p, _ := table.NextCandidate(netAt(7)); p.ID != "older" {
		t.Error("a former contact that is known longest of all is not tried")
	}
}

func TestLimitNamedWithoutARegion(t *testing.T) { // tried only by a node that has fewer than 4 contacts
	for _, n := range []int{3, 4} {
		table, _ := netSide(n)
		table.IntroduceBy("old 0", netPeer("bare", 50, 1, nil), netAt(1))
		if _, ok := table.NextCandidate(netAt(2)); ok != (n < 4) {
			t.Errorf("with %d contacts it is tried: %v", n, ok)
		}
	}
}

func TestLimitWhoPays(t *testing.T) { // MSH-028: 256 places for one source
	table, side := netSide(1)
	other := table.own.Neighbour(1)
	fill := func(source string, n int, r *Region) {
		for i := range n {
			table.addCandidate(netPeer(fmt.Sprint(source, " ", i), 20+i, 1, r), []string{source}, true, netAt(0))
		}
	}
	fill("x", 3, &side)
	fill("y", 1, &side)
	table.addCandidate(netPeer("both", 19, 1, &side), []string{"x", "y"}, true, netAt(0))
	if table.paid["x"] != 3 || table.paid["y"] != 2 {
		t.Error("the source with more places pays:", table.paid)
	}
	fill("z", sourcePlaces, &side)
	tried := table.named["z 7"]
	tried.Tries, tried.Tried = 1, netAt(0)
	for i := range neighbourPlaces { // the list N(0) is full, so nobody in it is wanted
		table.Proven(netProof(netPeer(fmt.Sprint("more ", i), 300+i, 1, &side)), netAt(1))
	}
	if table.addCandidate(netPeer("unwanted", 19, 2, &side), []string{"z"}, true, netAt(700)) {
		t.Error("one that has no chance takes the place of another one")
	}
	if !table.addCandidate(netPeer("wanted", 19, 3, &other), []string{"z"}, true, netAt(1)) || table.paid["z"] != sourcePlaces {
		t.Error("nobody makes room for one that has a chance, and", table.paid["z"], "places are used")
	}
	if table.named["z 7"] == nil {
		t.Error("the one whose attempt is open is gone")
	}
}

func TestLimitOpenAttemptStays(t *testing.T) { // the card of a person takes the newest place, but no open one
	table, side := netSide(1)
	for i := range sourcePlaces {
		table.addCandidate(netPeer(fmt.Sprint("z ", i), 20+i, 1, &side), []string{"card"}, true, netAt(0))
	}
	last := table.candidates[sourcePlaces-1]
	last.Tries, last.Tried = 1, netAt(0)
	if !table.Introduce(netPeer("friend", 19, 1, nil), "card", netAt(1)) || table.named[last.ID] == nil {
		t.Error("the one whose attempt is open is gone")
	}
}

func TestLimitTurnsOfSources(t *testing.T) { // the source that had no turn for longest comes first
	first := map[string]bool{}
	for seed := range uint64(10) {
		table, side := netSide(1)
		table.rnd = rand.New(rand.NewPCG(seed, 1))
		for i := range 200 {
			table.addCandidate(netPeer(fmt.Sprint("many ", i), 20+i, 1, &side), []string{"many"}, true, netAt(0))
		}
		for i := range 2 {
			table.addCandidate(netPeer(fmt.Sprint("few ", i), 10+i, 1, &side), []string{"few"}, true, netAt(0))
		}
		few := 0
		for i := range int64(4) {
			p, _ := table.NextCandidate(netAt(i))
			if first[p.ID] = true; p.ID[:3] == "few" {
				few++
			}
		}
		if few != 2 {
			t.Fatal("the source with 200 candidates has", 4-few, "of 4 turns")
		}
	}
	if len(first) < 10 {
		t.Error("the choice is not random:", first)
	}
}

func TestLimitFailuresFromTheFuture(t *testing.T) {
	table, _ := netSide(2)
	table.Failed("old 0", netAt(0).Add(netYears))
	for s := int64(100); s <= 700; s += 300 {
		table.Answered("old 1", netAt(s))
		if removed := table.Failed("old 0", netAt(s)); removed != (s == 700) {
			t.Errorf("removed is %v after three failures", removed)
		}
	}
}

func TestLimitOrderOfCandidates(t *testing.T) {
	for seed := range uint64(5) {
		table, side := netSide(2)
		table.rnd = rand.New(rand.NewPCG(seed, 1))
		table.IntroduceBy("old 0", netPeer("bare", 50, 1, nil), netAt(1))
		table.IntroduceBy("old 0", netPeer("useful", 51, 1, &side), netAt(1))
		if p, _ := table.NextCandidate(netAt(2)); p.ID != "useful" {
			t.Fatal("a node without a region is tried before one that fills a list")
		}
	}
	table, side := netSide(2) // MSH-038: after three attempts nobody is left to try
	table.IntroduceBy("old 0", netPeer("dead", 50, 1, &side), netAt(1))
	table.candidates[0].Tries, table.candidates[0].Tried = candidateTries, netAt(1)
	if table.CandidatesIn(side) {
		t.Error("one that was tried three times is left to try")
	}
}

func TestLimitStarts(t *testing.T) { // MSH-033: inside a source the highest level for the key first
	for seed := range uint64(5) {
		table, side := netSide(12)
		table.rnd = rand.New(rand.NewPCG(seed, 1))
		table.Proven(netProof(netPeer("fits", 50, 1, table.Own()), "old"), netAt(0))
		if starts := table.StartsFor(table.Own()); len(starts) != 8 || starts[0].ID != "fits" {
			t.Fatal("a lookup in the own region does not start with the contact that covers it")
		}
		if starts := table.StartsFor(&side); starts[0].ID == "fits" {
			t.Fatal("a lookup in N(0) starts with a node of the own region")
		}
	}
	table := NewTable("self", "public", nil, netRnd()) // all contacts are lost, and one node is remembered
	table.unplaced.add(&Contact{ID: "last", Answered: netAt(0)})
	if starts := table.StartsFor(nil); len(starts) != 1 {
		t.Error("a lookup has", len(starts), "nodes to start with")
	}
}

func TestLimitAddressesOfACard(t *testing.T) { // MSH-028 speaks of a remote record: a person may name a host in the own network
	table := NewTable("self", "public", &Region{}, netRnd())
	inner := Peer{"printer", []Address{{"https", "https://192.168.1.5"}}, nil}
	if !table.Introduce(inner, "card", netAt(0)) {
		t.Error("the card with an inner address is refused")
	}
	if p, _ := table.NextCandidate(netAt(1)); p.ID != "printer" {
		t.Error("and it is not tried")
	}
	c := netProof(netPeer("a", 1, 1, &Region{}))
	c.At = []Address{{"https", "https://31.1.0.1"}} // its record no longer has the address that was used
	table.Proven(c, netAt(1))
	if table.Introduce(netPeer("a", 1, 1, nil), "card", netAt(2)); table.named["a"] != nil {
		t.Error("a contact is a candidate for the address at which it answers")
	}
}

func TestLimitPlacing(t *testing.T) { // MSH-035: no ninth copy when 8 lie in 4 groups
	var starts []Contact
	for i := range 8 {
		starts = append(starts, netProof(netPeer(fmt.Sprint("s", i), i, 1, &Region{})))
	}
	l := NewLookup("self", OfKey(Key{1}), starts, 0, Goal{})
	n := 0
	for p, ok := l.Next(); ok; p, ok = l.Next() {
		l.Answer(p.ID, false, nil, []Peer{netPeer(fmt.Sprint("n", n), 20+n, 1, &Region{})}, 0, 0)
		if n++; n == 20 {
			break
		}
	}
	offers := l.Placing()
	kept := 0
	for p, ok := offers.Next(); ok; p, ok = offers.Next() {
		kept++
		offers.Kept(Group("https", p.At[0].Address, netip.Addr{}))
	}
	if kept != 8 { // the number of the text and not the constant, or the test cannot fail
		t.Error(kept, "copies")
	}
}

func TestLimitOneGroupInALookup(t *testing.T) { // MSH-033: L counts the group of the connection
	starts := []Contact{netProof(netPeer("a", 0, 1, &Region{})), netProof(netPeer("b", 1, 1, &Region{}))}
	l := NewLookup("self", OfKey(Key{1}), starts, 0, Goal{Slot: true})
	l.Next()
	was, other := starts[0].At[0], "198.51.0.0/16"
	g := Group("https", was.Address, netip.Addr{})
	if l.groups[g] != 1 {
		t.Fatal("the group of the asked node is not counted:", l.groups)
	}
	if l.Reached("a", other); l.groups[g] != 0 || l.groups[other] != 1 {
		t.Error("the groups after the connection:", l.groups)
	}
}

func TestLimitNextOfAPath(t *testing.T) { // MSH-033
	far := OfKey(Key{0xff}).First(8)
	starts := []Contact{netProof(netPeer("start", 0, 1, &far))}
	l := NewLookup("self", OfKey(Key{1}), starts, 8, Goal{Slot: true})
	l.Next()
	l.Answer("start", false, nil, []Peer{
		{"self", []Address{{"https", "https://50.1.0.1"}}, nil}, netPeer("one", 1, 1, &far), netPeer("two", 2, 1, &far)}, 0, 0)
	var order []string
	for p, ok := l.Next(); ok; p, ok = l.Next() {
		order = append(order, p.ID)
		near := []Peer{}
		if p.ID == "one" {
			near = append(near, netPeer("three", 3, 1, &far))
		}
		l.Answer(p.ID, false, nil, near, 0, 0)
	}
	// Among nodes that do not fit the oldest answer decides. How many were taken from an
	// answer counts among fitting ones only. The asking node is never asked.
	if !reflect.DeepEqual(order, []string{"one", "two", "three"}) {
		t.Error("asks", order)
	}
}

func TestLimitReadBack(t *testing.T) { // MSH-027: read back within the last 24 hours
	for age, want := range map[int64]string{86399: StateJoined, 86400: StateLinked} {
		var contacts []*Contact
		for i := range 4 {
			c := netProof(netPeer(fmt.Sprint("c", i), i, 1, nil), fmt.Sprint("card ", i))
			c.Group, c.Answered = fmt.Sprint(i), netAt(age)
			contacts = append(contacts, &c)
		}
		state, reasons := StateOf(true, contacts, true, []time.Time{netAt(age), netAt(age), netAt(0)}, netAt(age))
		if state != want {
			t.Errorf("read back %d s ago: %s %v", age, state, reasons)
		}
	}
}

func TestLimitFirstActionWithFewContacts(t *testing.T) { // MSH-036: every second action, beginning with the first
	var timer Timer
	work := map[int]bool{TaskPublish: true}
	for i, live := range []int{0, 0, 0, 4, 0, 0, 3} {
		want := []int{TaskCandidate, TaskPublish, TaskCandidate, TaskPublish, TaskCandidate, TaskPublish, TaskCandidate}[i]
		if got := timer.Next(work, live, nil); got != want {
			t.Errorf("action %d with %d live contacts is task %d", i, live, got)
		}
	}
}

func TestLimitFormerTurn(t *testing.T) { // MSH-036: only the turn of task 6 that is one in 12
	timer := Timer{NearTurns: 11}
	if timer.Next(map[int]bool{TaskNear: true}, 4, nil) != TaskNear || !timer.Former {
		t.Error("the turn 12 tries no former contact")
	}
	if timer.Next(nil, 0, nil) != TaskCandidate || timer.Former {
		t.Error("the action after it tries one too")
	}
}

func TestLimitThinChecks(t *testing.T) { // MSH-038: below 4 in three checks in a row, whatever candidates are left
	own := OfKey(Key{}).First(1)
	side := own.Neighbour(0)
	few := []*Contact{{ID: "a", Group: "a", Region: &side}}
	many := append(few, &Contact{ID: "b", Group: "b", Region: &side},
		&Contact{ID: "c", Group: "c", Region: &side}, &Contact{ID: "d", Group: "d", Region: &side})
	var checks Checks
	checks.Next(own.Bits)
	for n, contacts := range [][]*Contact{few, few, many, few, few, few} {
		if widen := checks.Done(0, own, contacts, true); widen != (n == 5) {
			t.Errorf("check %d: widens %v", n+1, widen)
		}
	}
}

func TestLimitWhomToAsk(t *testing.T) { // MSH-038: 8 contacts, those in N(0) first, longest silence first
	table, side := netSide(3)
	for i, answered := range []int64{30, 10, 20} {
		table.Get(fmt.Sprint("old ", i)).Answered = netAt(answered)
	}
	table.Proven(netProof(netPeer("waits", 40, 1, &side)), netAt(5))
	table.Get("waits").Retry = netAt(200)
	table.Proven(netProof(netPeer("covers", 41, 1, &Region{})), netAt(1)) // too wide for a fitting node
	for i := range 10 {
		far := table.own.Neighbour(1 + i%3)
		table.Proven(netProof(netPeer(fmt.Sprint("far ", i), 50+i, 1, &far)), netAt(2))
	}
	var got []string
	for _, c := range table.ToCheck(0, netAt(100)) {
		got = append(got, c.ID)
	}
	if len(got) != 8 || !reflect.DeepEqual(got[:3], []string{"old 1", "old 2", "old 0"}) || slices.Contains(got, "waits") {
		t.Error("asks", got)
	}
	last := 1000
	for _, c := range table.ToCheck(0, netAt(100))[3:] {
		if level := Level(c.Region, side, table.Reference()); level > last {
			t.Error("a lower level comes before a higher one:", got)
		} else {
			last = level
		}
	}
}

func TestLimitPartThatIsNew(t *testing.T) { // MSH-037: a region that grows is new for 24 hours, however long there were contacts
	own := OfKey(Key{}).First(4)
	c := NewCovers(&own, netAt(0))
	at := int64(0)
	alive := func(until int64) {
		for ; at <= until; at += 600 {
			c.Answered(netAt(at))
		}
	}
	alive(3 * 86400)
	wide := own.First(3)
	c.SetRegion(&wide, netAt(at))
	from := at
	if alive(from + 3600); c.Covers(&wide, netAt(at)) || !c.Covers(&own, netAt(at)) {
		t.Error("after an hour the new part counts, or the old one does not")
	}
	if alive(from + 86400); !c.Covers(&wide, netAt(at)) {
		t.Error("after 24 hours the new part does not count")
	}
}

func TestLimitPlaceInAList(t *testing.T) { // section 3.3: 0 <= index < count. One more would read behind the tile
	for _, count := range []int64{1, 15, 16, 17, 256, 257} {
		names := netNames(count)
		root := Root(names)
		for _, index := range []uint64{uint64(count), uint64(count) + 1, 1 << 63, ^uint64(0)} {
			if CheckPath(names[count-1], index, uint64(count), Path(names, uint64(count-1)), root) == nil {
				t.Errorf("place %d in a list of %d is accepted", index, count)
			}
		}
	}
}

func TestLimitFailedContactsLast(t *testing.T) { // a path starts with one that failed only when no other is left
	table, side := netSide(lookupPaths + 1)
	table.Failed("old 4", netAt(1))
	for _, c := range table.StartsFor(&side) {
		if c.ID == "old 4" {
			t.Error("a lookup starts with the contact that did not answer")
		}
	}
}

func TestLimitThinChecksOfAnotherRegion(t *testing.T) { // a node that widens and narrows again can come into the other half
	deep := OfKey(Key{0xff}).First(6)
	checks := Checks{Bits: 6, Low: map[int]int{1: 2, 5: 2}}
	checks.Next(4)
	checks.Next(6)
	if checks.Done(5, deep, nil, true) {
		t.Error("two thin checks of another N(5) count")
	}
	if !checks.Done(1, deep, nil, true) {
		t.Error("the thin checks of N(1), which is the same region, are forgotten")
	}
}
