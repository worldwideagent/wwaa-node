package mesh

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

var relayTestNow = time.Unix(1_800_000_000, 0).UTC()

// placeAt is a place in the mesh: direct, or behind a relay at the same address.
func placeAt(binding, ip string) (Address, netip.Addr) {
	return Address{Binding: binding, Address: "https://" + ip + ":443"}, netip.MustParseAddr(ip)
}

func relayTable() *Table {
	t := NewTable("self", "test-mesh", &Region{}, rand.New(rand.NewPCG(1, 2)))
	t.Now = true
	t.Usable = func(a Address) bool { return a.Binding == "https" || a.Binding == RelayBinding }
	return t
}

func contactAt(id, binding, ip string) Contact {
	a, host := placeAt(binding, ip)
	return Contact{ID: id, At: []Address{a}, Used: a, IP: host, Region: &Region{}, PinMatched: true, Group: Group(a.Binding, a.Address, host)}
}

// The contacts behind one relay stand in the group of the relay, and at most two of them have a place.
func TestRelayContactsKeepTheGroupLimit(t *testing.T) {
	if got := Group(RelayBinding, "https://192.0.2.1:443", netip.Addr{}); got != "192.0.0.0/16" {
		t.Fatalf("group of a named relay address: %q", got)
	}
	table := relayTable()
	for i := 1; i <= 8; i++ { // from eight groups on the limit counts
		if !table.Proven(contactAt(fmt.Sprint("d", i), "https", fmt.Sprintf("198.%d.1.1", i)), relayTestNow) {
			t.Fatalf("direct contact %d has no place", i)
		}
	}
	placed := 0
	for i := 1; i <= 6; i++ {
		if table.Proven(contactAt(fmt.Sprint("r", i), RelayBinding, "192.0.2.1"), relayTestNow) {
			placed++
		}
	}
	if placed != groupPlaces {
		t.Fatalf("%d contacts behind one relay have a place, want %d", placed, groupPlaces)
	}
}

// A contact behind a relay adds no address group: not in the table, not in a lookup, not in the count of a region.
func TestRelayContactsAddNoGroup(t *testing.T) {
	table, all := relayTable(), []*Contact{}
	for i := 1; i <= 8; i++ {
		c := contactAt(fmt.Sprint("r", i), RelayBinding, fmt.Sprintf("198.%d.1.1", i))
		if !table.Proven(c, relayTestNow) {
			t.Fatalf("relay contact %d has no place", i)
		}
		all = append(all, &c)
	}
	for i := 1; i <= 3; i++ {
		c := contactAt(fmt.Sprint("d", i), "https", fmt.Sprintf("192.0.2.%d", i))
		if !table.Proven(c, relayTestNow) {
			t.Fatalf("direct contact %d has no place: the relay contacts switched the group limit on", i)
		}
		all = append(all, &c)
	}
	if got := CountIn(Region{}, 0, all); got != 11 {
		t.Fatalf("CountIn = %d, want 11", got)
	}
	table.SetRegion(&Region{})
	if got := len(table.Contacts()); got != 11 || len(table.groups) != 1 {
		t.Fatalf("after a new region: %d contacts, groups %v", got, table.groups)
	}

	var starts []Contact
	for i := 1; i <= 4; i++ {
		starts = append(starts, contactAt(fmt.Sprint("r", i), RelayBinding, fmt.Sprintf("198.%d.1.1", i)))
	}
	l := NewLookup("self", Region{}, starts, 0, Goal{})
	l.Usable = table.Usable
	for p, ok := l.Next(); ok; p, ok = l.Next() {
		l.Reached(p.ID, Group(p.At[0].Binding, p.At[0].Address, netip.Addr{}))
		l.OverRelay(p.ID)
		l.Take(p.ID, true, &Region{}, nil, 0, 0)
	}
	if n, groups, _, _ := l.Result(); n != 4 || groups != 0 {
		t.Fatalf("lookup: %d nodes in %d groups, want 4 in 0", n, groups)
	}
	p := l.Placing()
	for range 8 {
		p.Kept("")
	}
	if len(p.groups) != 0 {
		t.Fatalf("copies behind a relay count in the groups %v", p.groups)
	}
	if peer, more := p.Next(); more {
		t.Fatalf("a ninth copy goes to %s behind a relay, which adds no group", peer.ID)
	}
}

// Each node behind a relay has its own attempts, and the host of the relay keeps its limit for all of them.
func TestAttemptsBehindARelay(t *testing.T) {
	table := relayTable()
	a, ip := placeAt(RelayBinding, "192.0.2.1")
	begin := func(id string, after time.Duration) bool {
		ok, _ := table.BeginAttempt(table.hostKey(ip), AttemptKey(a, id), id, relayTestNow.Add(after))
		return ok
	}
	if !begin("one", 0) {
		t.Fatal("the first attempt is refused")
	}
	table.FailedHost(ip, AttemptKey(a, "one"), "one")
	if begin("one", time.Second) {
		t.Fatal("the same node is tried again at once")
	}
	if !begin("two", time.Second) {
		t.Fatal("a node that is off closed the relay for another one")
	}
	direct, _ := placeAt("https", "192.0.2.1")
	if AttemptKey(direct, "one") != direct.Address {
		t.Fatal("the key of a direct address changed")
	}
	more := 0
	for i := range 40 {
		if begin(fmt.Sprint("n", i), 2*time.Second) {
			more++
		}
	}
	if more > 4 {
		t.Fatalf("%d more attempts are open at one host", more)
	}
}

// What comes from the address of a relay says nothing about the nodes behind it.
func TestTheHostOfARelayIsNotItsContacts(t *testing.T) {
	table := relayTable()
	c := contactAt("behind", RelayBinding, "192.0.2.1")
	if !table.Proven(c, relayTestNow) {
		t.Fatal("no place")
	}
	table.Failed("behind", relayTestNow)
	wait := table.Get("behind").Retry
	if wait.IsZero() {
		t.Fatal("a failed contact has no wait")
	}
	table.Heard(table.hostKey(c.IP), relayTestNow)
	if got := table.Get("behind").Retry; !got.Equal(wait) {
		t.Fatalf("a connection from the relay ended the wait: %v, was %v", got, wait)
	}
	if got := table.AtHost(table.hostKey(c.IP)); got != nil {
		t.Fatalf("%s counts as the node at the host of its relay", got.ID)
	}
}

// A node that was named only behind a relay whose keys are not known has no turn, and that is no attempt. A person's
// candidate waits for its record. One from a list of another node goes.
func TestCandidateWithoutTheKeysOfItsRelay(t *testing.T) {
	table, known := relayTable(), false
	table.NoWay = func(p Peer) bool { return !known && p.At[0].Binding == RelayBinding }
	a, _ := placeAt(RelayBinding, "192.0.2.1")
	if !table.Proven(contactAt("contact", "https", "198.51.100.1"), relayTestNow) {
		t.Fatal("no place")
	}
	if !table.IntroduceBy("contact", Peer{ID: "named", At: []Address{a}, Region: &Region{}}, relayTestNow) || !table.Introduce(Peer{ID: "given", At: []Address{a}}, "card", relayTestNow) {
		t.Fatal("no candidate")
	}
	if p, ok := table.NextCandidate(relayTestNow); ok {
		t.Fatalf("%s has a turn", p.ID)
	}
	if table.named["given"] == nil || table.named["given"].Tries != 0 {
		t.Fatal("the candidate of a person left, or it has an attempt")
	}
	known = true
	if p, ok := table.NextCandidate(relayTestNow); !ok || p.ID != "given" {
		t.Fatalf("%v %v", p, ok)
	}
}

// A connection from the address of a relay does not end the wait of a candidate behind it.
func TestTheHostOfARelayIsNotItsCandidates(t *testing.T) {
	for _, binding := range []string{RelayBinding, "https"} {
		table := relayTable()
		a, ip := placeAt(binding, "192.0.2.1")
		table.Introduce(Peer{ID: "given", At: []Address{a}}, "card", relayTestNow)
		table.Trying("given", relayTestNow)
		if table.named["given"].Next.IsZero() {
			t.Fatal("no wait after an attempt")
		}
		table.Heard(table.hostKey(ip), relayTestNow)
		if ended := table.named["given"].Next.IsZero(); ended != (binding == "https") {
			t.Fatalf("%s: the wait ended: %v", binding, ended)
		}
	}
}

// The extension with the keys of the relays in a node record: its form, and that it is never critical.
func TestRelayPinsInANodeRecord(t *testing.T) {
	pin := wwap.RawDigest([]byte("key"))
	entry := func(i, pins int) any {
		list := []any{}
		for k := range pins {
			list = append(list, wwap.RawDigest(fmt.Append(nil, k)))
		}
		return map[string]any{"address": fmt.Sprintf("https://192.0.2.%d:8443", i), "pins": list}
	}
	many := func(count int) (list []any) {
		for i := range count {
			list = append(list, entry(i+1, 1))
		}
		return list
	}
	more := map[string]any{"address": "https://192.0.2.1:8443", "pins": []any{pin}, "name": "x"}
	for _, c := range []struct {
		name     string
		value    any
		critical bool
		good     bool
	}{
		{"one", many(1), false, true}, {"eight", many(8), false, true}, {"four pins", []any{entry(1, 4)}, false, true},
		{"critical", many(1), true, false}, {"none", []any{}, false, false}, {"nine", many(9), false, false}, {"no list", "x", false, false},
		{"not sorted", []any{entry(2, 1), entry(1, 1)}, false, false}, {"twice", []any{entry(1, 1), entry(1, 1)}, false, false},
		{"no pin", []any{entry(1, 0)}, false, false}, {"five pins", []any{entry(1, 5)}, false, false}, {"another member", []any{more}, false, false},
		{"no address", []any{map[string]any{"address": "", "pins": []any{pin}}}, false, false},
		{"long address", []any{map[string]any{"address": "https://" + strings.Repeat("a", 505), "pins": []any{pin}}}, false, false},
		{"space in address", []any{map[string]any{"address": "https://192.0.2.1 /r", "pins": []any{pin}}}, false, false},
		{"dup pin", []any{map[string]any{"address": "https://192.0.2.1:8443", "pins": []any{pin, pin}}}, false, false},
		{"bad pin", []any{map[string]any{"address": "https://192.0.2.1:8443", "pins": []any{"not-a-digest"}}}, false, false},
	} {
		o := plainNode(holdNode, "https://192.0.2.100:8443", testStart)
		o["extensions"], o["critical_extensions"] = map[string]any{wwap.ExtRelayPins: c.value}, []any{}
		if c.critical {
			o["critical_extensions"] = []any{wwap.ExtRelayPins}
		}
		_, err := wwap.CheckRecord(formSigned(o, "AAAA"), "wwap.node")
		if c.good && err != nil || !c.good && wwap.CodeOf(err) != wwap.Malformed {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// A withdrawal must not carry the extension.
	w := plainNode(holdNode, "https://192.0.2.100:8443", testStart)
	w["withdrawn"], w["at"], w["region"], w["listed"] = true, []any{}, nil, true
	w["expires_at"] = wwap.FormatInstant(testStart.Add(wwap.SlotLife))
	w["extensions"], w["critical_extensions"] = map[string]any{wwap.ExtRelayPins: many(1)}, []any{}
	if _, err := wwap.CheckRecord(formSigned(w, "AAAA"), "wwap.node"); wwap.CodeOf(err) != wwap.Malformed {
		t.Errorf("withdrawal with relay pins: %v", err)
	}
}
