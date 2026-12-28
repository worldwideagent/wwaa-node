package node

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The cases of the groups repairs and timers whose rules stand in this package. The package mesh runs the others.

type nodeCase map[string]json.RawMessage

func (c nodeCase) read(t *testing.T, name string, into any) {
	t.Helper()
	if raw, ok := c[name]; ok {
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestVectorsOfTheNode(t *testing.T) {
	run := map[string]func(*testing.T, nodeCase) any{"own_records": caseOffer, "last": caseCopyFrom, "due": caseTurns, "copies_and_refusals": caseFewest,
		"ran_last": caseAgain, "life": caseRenew, "leaves": caseLeaving, "first": caseFirstTurn, "first_turn": caseFirstOffers}
	for _, group := range []string{"repairs", "timers"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "mesh", group+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var file struct{ Cases []nodeCase }
		if err := json.Unmarshal(raw, &file); err != nil {
			t.Fatal(err)
		}
		done := 0
		for _, c := range file.Cases {
			for member, f := range run {
				if _, ok := c[member]; !ok || member == "last" && c["contacts"] == nil || member == "first" && c["moved"] == nil {
					continue
				}
				var id string
				c.read(t, "id", &id)
				done++
				t.Run(group+"/"+id, func(t *testing.T) {
					have, _ := json.Marshal(f(t, c))
					var a, b any
					_ = json.Unmarshal(have, &a)
					_ = json.Unmarshal(c["expect"], &b)
					if !reflect.DeepEqual(a, b) {
						t.Fatalf("want %s\n have %s", c["expect"], have)
					}
				})
			}
		}
		t.Logf("GROUP %s: %d cases here", group, done)
	}
}

func caseNode(t *testing.T) *Node {
	c := config(t, 1)
	c.Final, c.Speed = true, 1
	n, _ := opened(t, c)
	n.records = nil
	return n
}

func regionOf(t *testing.T, s string) mesh.Region {
	t.Helper()
	r, err := mesh.ParseRegion(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// copiesOf makes a list of n known copies at nodes that do not come up in a case.
func copiesOf(n int) map[string]bool {
	set := map[string]bool{}
	for i := range n {
		set[fmt.Sprint("copy ", i)] = true
	}
	return set
}

// caseOffer puts own records of the wanted sizes into the node and asks offerFor (MSH-035).
func caseOffer(t *testing.T, c nodeCase) any {
	var list []struct {
		ID     string
		Size   int
		Copies map[string]int
	}
	var receiver, key string
	var refuses, over []string
	var left int64
	c.read(t, "own_records", &list)
	c.read(t, "receiver", &receiver)
	c.read(t, "refuses", &refuses)
	c.read(t, "passed_over", &over)
	c.read(t, "left", &left)
	c.read(t, "key", &key)
	n, peer := caseNode(t), mesh.Peer{ID: "receiver"}
	r := regionOf(t, receiver)
	peer.Region = &r
	all := map[*own]string{}
	left += int64(sizeOf(n.self.Evidence)+100) + int64(len(list)*resultSize) // a case counts the records alone
	for _, x := range list {
		o := &own{rec: &wwap.Record{Type: "wwap.listing", Obj: padded(max(x.Size, 8))}, kept: map[string]time.Time{}, over: map[string]bool{}}
		if slices.Contains(over, x.ID) {
			o.over[peer.ID] = true
		}
		for _, at := range slices.Sorted(maps.Keys(x.Copies)) {
			o.keys = append(o.keys, &ownKey{ListKey: mesh.ListKey{Kind: at}, at: regionOf(t, at), known: copiesOf(x.Copies[at]), refused: map[string]bool{}})
		}
		n.records, all[o] = append(n.records, o), x.ID
	}
	f := n.offerFor(n.records[0], peer, newLoad(left))
	f.key = n.records[0].keys[0]
	for _, k := range n.records[0].keys {
		if k.Kind == key {
			f.key = k
		}
	}
	offered, copies := []string{}, map[string]int{}
	for i, o := range f.records {
		offered = append(offered, all[o])
		if slices.Contains(refuses, all[o]) {
			n.refusedBy(f, i, peer, "")
			continue
		}
		n.hasCopy(o, peer)
		if i == 0 { // as publishKey does for the key whose turn it is
			f.key.known[peer.ID] = true
		}
	}
	for o := range all {
		for _, k := range o.keys {
			copies[k.Kind] = len(k.known)
		}
	}
	return obj{"offered": offered, "copies": copies}
}

// padded is an object whose canonical form has so many bytes.
func padded(n int) obj { return obj{"x": strings.Repeat("a", n-8)} }

func ownRecord(t *testing.T, n *Node, id string) *wwap.Record {
	t.Helper()
	r, err := n.self.Slot(n.listing(id, "/lab/topic", "title"), n.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func caseCopyFrom(t *testing.T, c nodeCase) any {
	var list []struct {
		ID     string
		Region *string
		Wait   int64
	}
	var own string
	var last *string
	c.read(t, "contacts", &list)
	c.read(t, "own", &own)
	c.read(t, "last", &last)
	n, now := caseNode(t), time.Time{}
	n.mu.Lock()
	defer n.mu.Unlock()
	now = n.clock.Now()
	region := regionOf(t, own)
	n.table.SetRegion(&region)
	after := -1
	for i, x := range list {
		syntheticLiveContact(n, x.ID)
		contact := n.table.Get(x.ID)
		if contact.Region = nil; x.Region != nil {
			r := regionOf(t, *x.Region)
			contact.Region = &r
		}
		if last != nil && x.ID == *last {
			after = i
		}
	}
	for i, x := range list { // the one after the last one was copied from longest ago
		part, ok := mesh.CopyFrom(region, n.table.Get(x.ID).Region)
		if !ok {
			continue
		}
		turn := (i - after - 1 + len(list)) % len(list)
		// These inputs give a single wait for the contact, applicable to both kinds.
		progress := copyProgress{Last: now.Add(time.Duration(turn-len(list)) * time.Minute), Waits: mesh.Waits{Next: now.Add(time.Duration(x.Wait) * time.Second)}}
		n.copies[x.ID] = &copyFrom{Region: part.String(), copyProgress: progress, Notices: &progress}
	}
	n.heldBack = n.covers.Held
	best := n.nextCopy(now)
	if best == nil {
		return obj{"from": nil, "region": nil}
	}
	part, _ := mesh.CopyFrom(region, best.Region)
	return obj{"from": best.ID, "region": part.String()}
}

// caseTurns gives the key that task 1 takes at each instant.
func caseTurns(t *testing.T, c nodeCase) any {
	var due map[string]int64
	var waiting []string
	var turns []int64
	c.read(t, "due", &due)
	c.read(t, "waiting", &waiting)
	c.read(t, "turns_at", &turns)
	n := caseNode(t)
	n.mu.Lock()
	defer n.mu.Unlock()
	syntheticLiveContact(n, "contact")
	add := func(name string, looked bool) {
		n.records = append(n.records, &own{rec: ownRecord(t, n, name), done: true, keys: []*ownKey{{ListKey: mesh.ListKey{Kind: name}, looked: looked, known: copiesOf(8), then: map[string]bool{"contact": true}}}})
	}
	for _, name := range waiting {
		add(name, false)
	}
	for _, name := range slices.Sorted(maps.Keys(due)) {
		add(name, true)
	}
	keys := []any{}
	for _, at := range turns { // the clock stands, and the instants come nearer
		now := n.clock.Now()
		for _, o := range n.records {
			if k := o.keys[0]; k.looked {
				k.waits.Next = now.Add(time.Duration(due[k.Kind]-at) * time.Second)
			}
		}
		_, k := n.nextKey(false)
		if k == nil {
			keys = append(keys, nil)
			continue
		}
		keys = append(keys, k.Kind)
		k.looked, due[k.Kind] = true, at+28800
	}
	return obj{"keys": keys}
}

func caseFewest(t *testing.T, c nodeCase) any {
	var keys map[string][2]int
	c.read(t, "copies_and_refusals", &keys)
	n := caseNode(t)
	n.mu.Lock()
	defer n.mu.Unlock()
	syntheticLiveContact(n, "contact")
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		k := &ownKey{ListKey: mesh.ListKey{Kind: name}, looked: true, known: copiesOf(keys[name][0]), refused: copiesOf(keys[name][1])}
		n.records = append(n.records, &own{rec: ownRecord(t, n, name), done: true, keys: []*ownKey{k}})
	}
	_, k := n.nextKey(true)
	return obj{"publishes": k.Kind}
}

func caseAgain(t *testing.T, c nodeCase) any {
	var ran *int64
	c.read(t, "ran_last", &ran)
	n := caseNode(t)
	last := time.Time{}
	now := n.clock.Now()
	if ran != nil {
		last = now.Add(-time.Duration(*ran) * time.Second)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.goOn(nil, last, now)
	return obj{"only_by_timer": n.again}
}

func caseRenew(t *testing.T, c nodeCase) any {
	var life int64
	var withdrawn bool
	c.read(t, "life", &life)
	c.read(t, "withdrawn", &withdrawn)
	n := caseNode(t)
	if withdrawn {
		if _, err := n.withdraw(labListing); err != nil {
			t.Fatal(err)
		}
		o := n.listing(labListing, labTopic+n.cfg.Name, n.cfg.Name)
		r := n.current(o, n.clock.Now())
		n.clock.offset.Add(int64(life/2) * 1000)
		if err := n.signRecords(); err != nil {
			t.Fatal(err)
		}
		if current := n.current(o, n.clock.Now()); current == nil || current.Digest() != r.Digest() {
			t.Fatal("the withdrawal was signed again")
		}
		return obj{"signs_next": nil}
	}
	if c["delegation"] != nil {
		var remaining int64
		c.read(t, "delegation", &remaining)
		r := recordBeforeExpiry(t, n, time.Duration(remaining)*time.Second)
		if span := int64(r.Time("expires_at").Sub(r.Time("issued_at")) / time.Second); span != life {
			t.Fatalf("record lifetime %d, want %d", span, life)
		}
		window := int64(n.renewalLife(r) / time.Second)
		return obj{"signs_next": []int64{window / 4, window / 2}}
	}
	least, most := int64(math.MaxInt64), int64(0)
	for i := range 60 {
		r := ownRecord(t, n, fmt.Sprint("r", i))
		if have := int64(r.Time("expires_at").Sub(r.Time("issued_at")) / time.Second); have != life {
			t.Fatalf("this node signs for %d seconds, not for %d", have, life)
		}
		s := int64(n.renewAt(r).Sub(r.Time("issued_at")) / time.Second)
		least, most = min(least, s), max(most, s)
	}
	if end := (life/4 + life/2) / 2; least < life/4 || most > life/2 || least > end || most < end {
		t.Fatalf("from %d to %d", least, most)
	}
	return obj{"signs_next": []int64{life / 4, life / 2}}
}

func caseLeaving(t *testing.T, _ nodeCase) any {
	n := caseNode(t)
	before := n.timer
	n.leave()
	if !n.leaving.Load() || n.timer != before {
		t.Fatal("leaving used the background timer")
	}
	select {
	case <-n.working.Done():
	default:
		t.Fatal("the node is still working after leaving")
	}
	return obj{"wait": []int64{0, 0}}
}

func caseFirstTurn(t *testing.T, c nodeCase) any {
	n := caseNode(t)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	syntheticLiveContact(n, "contact")
	n.armNow()
	n.mu.Unlock()
	var live, moved int64
	c.read(t, "live", &live)
	c.read(t, "moved", &moved)
	wait := mesh.WaitNew(int(live), moved, n.rnd)
	begin := time.Now()
	n.await(wait)
	if elapsed := time.Since(begin); elapsed > 500*time.Millisecond {
		t.Fatalf("the first turn waited %v", elapsed)
	}
	return obj{"wait": []int64{0, 0}}
}

// caseFirstOffers replays one publication. Only the replies on the wire
// are supplied. The live table, revision change and placement decide
// whom to offer to, including peers that already have this revision.
func caseFirstOffers(t *testing.T, c nodeCase) any {
	type peer struct {
		ID       string
		Region   *mesh.Region
		Returned bool
		Status   string
	}
	var first, chooses bool
	var met, found []peer
	var key mesh.Region
	c.read(t, "key", &key)
	c.read(t, "first_turn", &first)
	c.read(t, "chooses", &chooses)
	c.read(t, "met", &met)
	c.read(t, "found_by_lookup", &found)
	n := caseNode(t)
	makeRecord := func(rev int64) *own {
		k := newKey(mesh.ListKey{Kind: "id", Value: n.self.ID})
		k.at = key
		rec := &wwap.Record{Type: "wwap.node", Obj: obj{"issuer": n.self.ID, "revision": rev}}
		return &own{rec: rec, keys: []*ownKey{k}, kept: map[string]time.Time{}, over: map[string]bool{}}
	}
	o := makeRecord(1)
	k := o.keys[0]
	contacts := func(list []peer) []mesh.Contact {
		var out []mesh.Contact
		for i, x := range list {
			a := mesh.Address{Binding: "https", Address: fmt.Sprintf("https://20.%d.0.1:443", i)}
			out = append(out, mesh.Contact{ID: x.ID, Used: a, At: []mesh.Address{a}, Group: x.ID, Region: x.Region})
		}
		return out
	}
	before, after := []string{}, []string{}
	r := &round{holders: map[string]string{}}
	kept := func(x peer) bool { return x.Status == "kept" || x.Status == "known" }
	if first {
		answers := map[string]peer{}
		for i, contact := range contacts(met) {
			if !n.table.Proven(contact, n.clock.Now()) {
				t.Fatal("no place for", contact.ID)
			}
			answers[contact.ID] = met[i]
		}
		for _, p := range n.metLocked(k) {
			before = append(before, p.ID)
			if kept(answers[p.ID]) {
				r.holders[p.ID] = p.ID
			}
		}
		slices.Sort(before)
	}
	l := mesh.NewLookup(n.self.ID, key, contacts(found), 0, mesh.Goal{})
	r.look = &looking{l: l}
	answers := map[string]peer{}
	for _, x := range found {
		p, ok := l.Next()
		if !ok || p.ID != x.ID {
			t.Fatalf("asked %q, want %q", p.ID, x.ID)
		}
		answers[p.ID] = x
		if x.Returned {
			r.holders[x.ID] = x.ID
		}
		l.Take(x.ID, x.Region != nil && x.Region.Contains(key), x.Region, nil, 0, 0)
	}
	if chooses {
		n.records = []*own{makeRecord(2)}
		o, k = n.nowSays(o, k, r)
		if o == nil {
			t.Fatal("could not switch to the new revision")
		}
	}
	if !n.enough(o, k, r) {
		for p := r.nextOffer(); p != nil; p = r.nextOffer() {
			after = append(after, p.ID)
			if kept(answers[p.ID]) {
				r.placing.Kept(p.ID)
			}
		}
	}
	return obj{"before_the_lookup": before, "after_the_lookup": after}
}
