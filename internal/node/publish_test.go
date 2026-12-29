package node

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// A card can arrive before the node has finished its first signature. The
// very first Find must let the caller prove the node at the address on it.
func TestFirstContactWhileSigning(t *testing.T) {
	a, b := config(t, 1), config(t, 2)
	a.Speed, b.Speed = 1, 1
	caller := quietly(t, a).goes()
	n, log := opened(t, b)
	peer := mesh.Peer{ID: n.self.ID, At: []mesh.Address{handAddress(b.Listen)}}
	n.signing.Lock()
	release := sync.OnceFunc(n.signing.Unlock)
	end := make(chan error, 1)
	go func() { end <- n.Run() }()
	defer func() {
		release()
		n.stop()
		if err := <-end; err != nil {
			t.Error(err)
		}
	}()
	eventually(t, "node has bound its address", 5*time.Second, func() bool {
		return len(events(log, "start")) > 0
	})
	reply := make(chan error, 1)
	go func() { reply <- caller.prove(t.Context(), peer, "test") }()
	select {
	case err := <-reply:
		t.Fatalf("answered before the first signature: %v", err)
	case <-time.After(250 * time.Millisecond):
	}
	release()
	select {
	case err := <-reply:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer after signing")
	}
}

// still is a node that answers others and does nothing by itself, so that a test takes one action at a time.
type still struct {
	*Node
	log *sink

	mu    sync.Mutex
	asked map[string][]obj                              // the bodies that came, by the last part of the path
	say   func(http.ResponseWriter, *http.Request) bool // a test can answer in place of the node
}

func quietly(t *testing.T, cfg Config) *still {
	t.Helper()
	n, log := opened(t, cfg)
	s := &still{Node: n, log: log, asked: map[string][]obj{}}
	honest := n.server.http.Handler
	n.server.http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		var body obj
		_ = json.Unmarshal(b, &body)
		s.mu.Lock()
		s.asked[r.URL.Path] = append(s.asked[r.URL.Path], body)
		say := s.say
		s.mu.Unlock()
		if say == nil || !say(w, r) {
			honest.ServeHTTP(w, r)
		}
	})
	if err := n.server.listen(cfg.Listen); err != nil {
		t.Fatal(err)
	}
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	for _, o := range n.records { // nothing is published before the test says so
		o.done = true
	}
	return s
}

// ready lets the node open connections.
func (s *still) goes() *still { close(s.ready); close(s.begun); return s }

func (s *still) bodies(what string) []obj {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked["/wwap/v1/mesh/"+what])
}

func (s *still) forget() { s.mu.Lock(); defer s.mu.Unlock(); clear(s.asked) }

func (s *still) peer() mesh.Peer {
	return mesh.Peer{ID: s.self.ID, At: []mesh.Address{handAddress(s.listen)}, Region: s.table.Own()}
}

// meets proves the others, so that they are contacts.
func (s *still) meets(t *testing.T, others ...*still) {
	t.Helper()
	for _, o := range others {
		if err := s.prove(t.Context(), o.peer(), "test"); err != nil {
			t.Fatal(err)
		}
	}
}

// has tells whether a node keeps a record.
func (s *still) has(name string) bool {
	s.Node.mu.Lock()
	defer s.Node.mu.Unlock()
	_, ok := s.hold.Get(name)
	return ok
}

func (s *still) record(recordType string) *own {
	for _, o := range s.records {
		if o.rec.Type == recordType {
			return o
		}
	}
	return nil
}

func (k *ownKey) holds(others ...*still) bool {
	return len(k.known) == len(others) && !slices.ContainsFunc(others, func(o *still) bool { return !k.known[o.self.ID] })
}

// limited gives the context of one action that may move so many bytes.
func limitedTo(limit int64) (context.Context, *load) {
	l := newLoad(limit)
	return withPurpose(context.Background(), purpose{load: l}), l
}

func sized(a *load) string {
	return fmt.Sprintf("%d bytes, largest %d, limit %d", a.bytes.Load(), a.largest.Load(), a.limit)
}

// MSH-035: after reading back, the record is offered to each node where it would be published now and that
// did not show it. With -offer few it is only counted.
func TestOfferPlace(t *testing.T) {
	t.Parallel()
	for i, offer := range []string{"few", "place"} {
		c := config(t, 10*i+1)
		c.Offer = offer
		a, b, far := quietly(t, c).goes(), quietly(t, config(t, 10*i+2)).goes(), quietly(t, config(t, 10*i+3)).goes()
		a.meets(t, b)
		o := a.record("wwap.listing")
		if !a.publishKey(t.Context(), o, o.keys[0], false) || !b.has(o.rec.Digest()) || !o.keys[0].holds(b) {
			t.Fatalf("%s: not published at the only contact: %v", offer, o.keys[0])
		}
		b.meets(t, far) // now b names it
		if !a.publishKey(t.Context(), o, o.keys[0], false) {
			t.Fatal("not at its end")
		}
		if got := far.has(o.rec.Digest()); got != (offer == "place") || !o.keys[0].holds(b) && !got || got && !o.keys[0].holds(b, far) {
			t.Fatalf("%s: a node that did not show the record has it: %v, and the known copies are %v", offer, got, o.keys[0].known)
		}
	}
}

// Reading back needs names only (MSH-035), and still shows who has the record.
func TestReadBackAsksForNames(t *testing.T) {
	t.Parallel()
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	o := a.record("wwap.listing")
	a.publishKey(t.Context(), o, o.keys[0], false)
	b.forget()
	ctx, load := limitedTo(65536)
	a.publishKey(ctx, o, o.keys[0], false)
	list := b.bodies("find")
	if len(list) != 1 || list[0]["record"].(obj)["bytes"] != float64(0) || len(b.bodies("put")) != 0 {
		t.Fatalf("%d questions, %v", len(list), list)
	}
	if !o.keys[0].holds(b) || a.readBack[b.self.ID].IsZero() || load.bytes.Load() > 4096 {
		t.Fatalf("known %v, %s", o.keys[0].known, sized(load))
	}
}

// A newer record under the own name is still noticed (MSH-064), although an answer has only its name.
func TestReadBackMeetsANewerOwnRecord(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	a, b := quietly(t, c).goes(), quietly(t, config(t, 2)).goes()
	c.Dir, c.Listen = t.TempDir(), freePort(t)
	twin, _ := opened(t, c)
	twin.clock.offset.Store(60_000)
	if err := twin.signRecords(); err != nil {
		t.Fatal(err)
	}
	a.meets(t, b)
	b.Node.mu.Lock()
	b.hold.Offer(mesh.Put{Evidence: twin.self.Evidence, Records: []obj{twin.own("wwap.node").Obj}}, "test", b.clock.Now())
	b.Node.mu.Unlock()
	o := a.record("wwap.node")
	a.publishKey(t.Context(), o, o.keys[0], false)
	a.Node.mu.Lock()
	defer a.Node.mu.Unlock()
	if r := a.hold.Ahead(); r == nil || r.Digest() != twin.own("wwap.node").Digest() {
		t.Fatalf("%v", r)
	}
}

// more signs further listings.
func (s *still) more(t *testing.T, k int) {
	t.Helper()
	for i := range k {
		r, err := s.signSlot(s.listing(fmt.Sprintf("more-%d", i), "/lab/more", "more"), true)
		if err == nil {
			err = s.keepOwn(r, true)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, o := range s.records {
		o.done = true
	}
}

// With ,pack an offer has the other own records too, and each one that is kept counts for its own keys.
func TestOfferPack(t *testing.T) {
	t.Parallel()
	for i, offer := range []string{"place", "place,pack"} {
		c := config(t, 10*i+1)
		c.Offer = offer
		a, b := quietly(t, c).goes(), quietly(t, config(t, 10*i+2)).goes()
		a.meets(t, b)
		a.publishKey(t.Context(), a.record("wwap.node"), a.record("wwap.node").keys[0], false)
		puts, copies, keys := b.bodies("put"), 0, 0
		for _, o := range a.records {
			for _, k := range o.keys {
				copies, keys = copies+len(k.known), keys+1
			}
		}
		if len(puts) != 1 {
			t.Fatalf("%s: %d offers", offer, len(puts))
		}
		if k := len(puts[0]["records"].([]any)); offer == "place" && (k != 1 || copies != 1) || offer != "place" && (k != 2 || copies != keys || !b.has(a.own("wwap.listing").Digest())) {
			t.Fatalf("%s: %d records in one offer, %d known copies at %d keys", offer, k, copies, keys)
		}
	}
}

// An operator can publish a signed listing for an offline seller. The
// publishing node still includes its own covered records (MSH-035).
func TestOfferPackWithAnotherIssuer(t *testing.T) {
	c := config(t, 1)
	c.Offer = "place,pack"
	a := quietly(t, c).goes()
	b := quietly(t, config(t, 2)).goes()
	seller := quietly(t, config(t, 3)).goes()
	listing := seller.own("wwap.listing")
	body, err := wwap.Canonical(obj{"record": listing.Obj, "evidence": seller.self.EvidenceSnapshot()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.PutBytes(body); err != nil {
		t.Fatal(err)
	}
	imported := a.records[len(a.records)-1]
	if !imported.foreign || imported.rec.Digest() != listing.Digest() {
		t.Fatal("the signed listing was not scheduled")
	}
	imported.done = true // as in quietly, publish only when the test asks
	a.meets(t, b)
	b.forget()
	// Leave just the node record eligible. A refusal of the local
	// listing applies even when it would travel with another issuer.
	a.record("wwap.listing").notWanted = map[string]time.Time{b.self.ID: a.clock.Now()}
	local := a.record("wwap.node")
	one := a.offerFor(imported, b.peer(), newLoad(1))
	if len(one.records) != 1 || len(one.evidence["identity_records"].([]any)) != 1 {
		t.Fatal("no room for another record or its evidence")
	}
	both := a.offerFor(imported, b.peer(), nil)
	want := int64(sizeOf(listing.Obj) + sizeOf(local.rec.Obj) + sizeOf(both.evidence) + 100 + 2*resultSize)
	if len(both.records) != 2 || both.size != want || len(a.offerFor(imported, b.peer(), newLoad(want-1)).records) != 1 {
		t.Fatalf("got %d records and %d bytes, want two in %d bytes", len(both.records), both.size, want)
	}
	ctx, load := limitedTo(262144)
	offer := a.offerFor(imported, b.peer(), newLoad(want))
	offer.key = imported.keys[0]
	if _, kept := a.put(ctx, b.peer(), offer); !kept {
		t.Fatalf("listing not kept, records %d, puts %d", len(offer.records), len(b.bodies("put")))
	}
	puts := b.bodies("put")
	if len(puts) != 1 || !b.has(listing.Digest()) || !b.has(local.rec.Digest()) ||
		!imported.keys[0].known[b.self.ID] || !local.keys[0].known[b.self.ID] {
		t.Fatalf("puts %d, listing %v, node %v", len(puts), b.has(listing.Digest()), b.has(local.rec.Digest()))
	}
	if body := puts[0]; len(body["evidence"].(obj)["identity_records"].([]any)) != 2 ||
		body["records"].([]any)[0].(obj)["issuer"] != seller.self.ID || load.bytes.Load() > 262144 {
		t.Fatal("the original issuer, both signers' evidence and the transfer limit must be preserved")
	}
}

// An offer stays within 16 records and within what the action may still move.
func TestOfferPackLimits(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	c.Offer = "place,pack"
	a, b := quietly(t, c).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	a.more(t, 36)
	ctx, load := limitedTo(65536)
	first := a.record("wwap.node")
	if !a.publishKey(ctx, first, first.keys[0], false) || load.bytes.Load() > 65536 {
		t.Fatal(sized(load))
	}
	if k := len(b.bodies("put")[0]["records"].([]any)); k < 4 || k > 15 {
		t.Fatalf("%d records in an offer of at most 65,536 bytes", k)
	}
	b.forget()
	last := a.records[len(a.records)-1]
	a.publishKey(t.Context(), last, last.keys[0], false)
	if puts := b.bodies("put"); len(puts) != 1 || len(puts[0]["records"].([]any)) > 16 {
		t.Fatalf("%d offers", len(puts))
	}
	for _, o := range a.records {
		for _, k := range o.keys {
			if k.known[b.self.ID] != b.has(o.rec.Digest()) {
				t.Fatalf("%s %s: known %v", o.rec.Str("listing_id"), k.Kind, k.known)
			}
		}
	}
}

// The first action has room for just one complete offer. The second contact
// should still see the offer before the lookup (MSH-036).
func TestFirstOffersContinueBeforeLookup(t *testing.T) {
	c := config(t, 1)
	c.Offer = "place"
	a := quietly(t, c).goes()
	b, d := quietly(t, config(t, 2)).goes(), quietly(t, config(t, 3)).goes()
	a.meets(t, b, d)
	b.forget()
	d.forget()
	o := a.record("wwap.listing")
	k := o.keys[0]
	size := a.offerFor(o, b.peer(), nil).size
	for turn := range 2 {
		ctx, load := limitedTo(size)
		load.meet = turn == 0
		if a.publishKey(ctx, o, k, true) {
			t.Fatal("expected the lookup to need another turn")
		}
		puts := len(b.bodies("put")) + len(d.bodies("put"))
		finds := len(b.bodies("find")) + len(d.bodies("find"))
		if puts != turn+1 || finds != 0 {
			t.Fatalf("turn %d: %d offers, %d questions, %s", turn+1, puts, finds, sized(load))
		}
	}
	if !k.holds(b, d) {
		t.Fatal("expected a copy at each contact")
	}
	if !a.publishKey(t.Context(), o, k, true) {
		t.Fatal("the lookup did not finish")
	}
	for _, peer := range []*still{b, d} {
		if len(peer.bodies("put")) != 1 || len(peer.bodies("find")) != 1 {
			t.Fatal("expected one offer and one lookup per contact")
		}
	}
}

// When a turn resumes, only live contacts from the original set qualify.
func TestFirstOffersRecheckContacts(t *testing.T) {
	a := quietly(t, config(t, 1)).goes()
	b, d := quietly(t, config(t, 2)).goes(), quietly(t, config(t, 3)).goes()
	a.meets(t, b)
	b.forget()
	o := a.record("wwap.listing")
	k := o.keys[0]
	ctx, load := limitedTo(65536)
	load.meet = true
	load.add(65000) // not even the first offer fits
	if a.publishKey(ctx, o, k, true) {
		t.Fatal("expected an unfinished turn")
	}
	a.meets(t, d)
	d.forget()
	a.mu.Lock()
	a.table.Get(b.self.ID).Answered = a.clock.Now().Add(-time.Hour)
	a.mu.Unlock()
	if !a.offerToMet(t.Context(), o, k, k.round) || len(k.round.first) != 0 {
		t.Fatal("an expired contact held up the lookup")
	}
	if len(b.bodies("put"))+len(d.bodies("put")) != 0 {
		t.Fatal("the first offer went to a stale contact or a later arrival")
	}
}

// What an action moves, lookups included, stays within its limit, and the next turn goes on where it stopped (MSH-036).
func TestAnActionStopsAtItsLimit(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	c.Offer, c.Hedge = "place", 5000
	a := quietly(t, c).goes()
	var others []*still
	for i := range 5 {
		b := quietly(t, config(t, i+2)).goes()
		a.meets(t, b)
		others = append(others, b)
	}
	for _, b := range others {
		b.forget()
	}
	o := a.record("wwap.listing")
	k, turns, over := o.keys[0], 0, false
	for ; !over && turns < 40; turns++ {
		ctx, load := limitedTo(askSize + 1500)
		over = a.publishKey(ctx, o, k, false)
		asked := 0
		for _, b := range others {
			asked += len(b.bodies("find"))
		}
		if turns == 0 && (asked == 0 || asked > 3) {
			t.Fatalf("%d of 5 questions in the first turn: %s", asked, sized(load))
		}
		if moved := load.bytes.Load(); moved > load.limit && moved-load.largest.Load() > load.limit {
			t.Fatalf("turn %d: %s", turns, sized(load))
		}
	}
	if !over || turns < 5 || !k.holds(others...) {
		t.Fatalf("over %v after %d turns, known %d", over, turns, len(k.known))
	}
	for i, b := range others {
		if len(b.bodies("find")) != 1 || len(b.bodies("put")) != 1 {
			t.Fatalf("node %d got %d questions and %d offers in one round", i, len(b.bodies("find")), len(b.bodies("put")))
		}
	}
}

// An answer that is larger than the action may read is no failed question.
func TestAnswerAboveTheLimit(t *testing.T) {
	t.Parallel()
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	b.say = func(w http.ResponseWriter, r *http.Request) bool { _, _ = w.Write(make([]byte, 300000)); return true }
	ctx, load := limitedTo(20000)
	if _, err := a.ask(ctx, b.peer(), question{limit: 1}); err != errLimit || load.bytes.Load() > 30000 {
		t.Fatal(err, sized(load))
	}
	if x := a.table.Get(b.self.ID); len(x.Fails) != 0 || a.waits(b.self.ID) {
		t.Fatal("it counts as a failure")
	}
}

// A new node takes the key with the fewest known copies, whatever its turn.
func TestKeyOfANewNode(t *testing.T) {
	t.Parallel()
	n, _ := opened(t, config(t, 1))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	var want *ownKey
	for i, o := range n.records {
		for j, k := range o.keys {
			k.known, k.looked, k.last = map[string]bool{}, true, n.clock.Now()
			for x := range 6 + i + j {
				k.known[fmt.Sprint(x)] = true
			}
			want = k
		}
	}
	want.known = map[string]bool{"1": true, "2": true, "3": true}
	for range 4 {
		if _, k := n.nextKey(true); k != want {
			t.Fatalf("%v with %d copies", k.ListKey, len(k.known))
		}
	}
	if !n.poor() {
		t.Fatal("a key with 3 copies is one with fewer than 4")
	}
	want.known["4"] = true
	if n.poor() {
		t.Fatal("all keys have 4 copies")
	}
}

// ---- what arrives ----

// The next copy is not taken from a contact that waits for its retry.
func TestNextCopyLeavesOutWhoWaits(t *testing.T) {
	t.Parallel()
	a, b, c := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes(), quietly(t, config(t, 3)).goes()
	a.meets(t, b, c)
	a.Node.mu.Lock()
	defer a.Node.mu.Unlock()
	now := a.clock.Now()
	first := a.nextCopy(now)
	other := b.self.ID
	if first.ID == other {
		other = c.self.ID
	}
	a.silent[first.ID] = &quiet{next: now.Add(20 * time.Second)} // as after an open question that somebody else asked
	if x := a.nextCopy(now); x == nil || x.ID != other {
		t.Fatalf("%v", x)
	}
	delete(a.silent, first.ID)
	a.table.Get(first.ID).Retry = now.Add(20 * time.Second)
	if x := a.nextCopy(now); x == nil || x.ID != other {
		t.Fatalf("%v", x)
	}
	a.table.Get(other).Retry = now.Add(20 * time.Second)
	if x := a.nextCopy(now); x != nil {
		t.Fatalf("%v", x)
	}
}

// A node that comes as a record has the sources of the contact that gave it, whether it copied or offered the record,
// and whether the record was known already.
func TestCandidatesHaveSources(t *testing.T) {
	t.Parallel()
	for i, way := range []string{"copied", "fetched", "offered", "known", "stranger"} {
		conf := config(t, 10*i+1)
		conf.Intake = "record"
		a, b, c := quietly(t, conf).goes(), quietly(t, config(t, 10*i+2)).goes(), quietly(t, config(t, 10*i+3)).goes()
		if way != "stranger" {
			a.meets(t, b)
		}
		r := c.record("wwap.node").rec
		put := mesh.Put{Evidence: c.self.Evidence, Records: []obj{r.Obj}}
		if way == "known" {
			a.hold.Offer(put, "test", a.clock.Now())
		}
		if way == "copied" || way == "fetched" { // in an answer, or by name because it did not fit there
			limit := map[string]int64{"copied": 262144, "fetched": 65536}[way]
			b.hold.Offer(put, "test", b.clock.Now())
			for range 6 { // identities and books come first, and one action moves only so many bytes
				a.actCopy(withPurpose(t.Context(), purpose{load: newLoad(limit)}), "")
			}
		} else if _, _, err := b.client.call(t.Context(), "https://"+a.listen, "/wwap/v1/mesh/put", nil,
			obj{"evidence": put.Evidence, "records": []any{r.Obj}, "objects": []any{}, "receipt": false}, 0); err != nil {
			t.Fatal(err)
		}
		a.Node.mu.Lock()
		if got := a.table.Sources(c.self.ID); a.table.Candidates() != 1 || way != "stranger" && !slices.Equal(got, []string{"test"}) || way == "stranger" && len(got) != 0 {
			t.Fatalf("%s: %d candidates with the sources %q", way, a.table.Candidates(), got)
		}
		a.Node.mu.Unlock()
	}
}

// post sends a body and gives the status and the code of the answer.
func post(t *testing.T, from, to *still, path string, body obj) (int, string) {
	t.Helper()
	b, err := wwap.Canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	r, err := from.client.do(t.Context(), "POST", "https://"+to.listen, "/wwap/v1/mesh/"+path, nil, b, 0)
	if err != nil {
		t.Fatal(err)
	}
	var o obj
	_ = json.Unmarshal(r.body, &o)
	code, _ := o["code"].(string)
	return r.status, code
}

func TestCodesOfRefusals(t *testing.T) {
	t.Parallel()
	a, b, c := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes(), quietly(t, config(t, 3))
	records := make([]any, 17)
	for i := range records {
		records[i] = b.record("wwap.node").rec.Obj
	}
	if status, code := post(t, b, a, "put", obj{"evidence": b.self.Evidence, "records": records, "objects": []any{}, "receipt": false}); status != 400 || code != wwap.Malformed {
		t.Fatalf("17 records: %d %s", status, code)
	}
	key := mesh.OfKey(mesh.KeyOf("id", b.self.ID))
	q, err := b.findRecord(question{region: &key, limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		to     *still
		status int
		code   string
	}{{c, 422, wwap.BindingMismatch}, {a, 200, ""}} {
		o := obj{}
		for k, v := range q.Obj {
			o[k] = v
		}
		o["issuer"], o["audience"] = b.self.ID, x.to.self.ID
		r, err := b.self.work.signed(o)
		if err != nil {
			t.Fatal(err)
		}
		if status, code := post(t, b, a, "find", obj{"record": r.Obj, "evidence": b.self.Evidence}); status != x.status || code != x.code {
			t.Fatalf("a message for %s: %d %s, want %d %q", x.to.cfg.Name, status, code, x.status, x.code)
		}
	}
}

// Only so many large bodies are read at the same time. Small ones always get through.
func TestBodiesAtTheSameTime(t *testing.T) {
	t.Parallel()
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	put, _ := wwap.Canonical(obj{"evidence": b.self.Evidence, "records": []any{b.record("wwap.node").rec.Obj}, "objects": []any{}, "receipt": false})
	put = append(put, bytes.Repeat([]byte(" "), 2*smallBody)...)
	honest := a.server.http.Handler
	mux := http.NewServeMux() // without the reader of quietly, which would wait for the whole body
	mux.HandleFunc("POST /wwap/v1/mesh/find", a.server.find)
	mux.HandleFunc("POST /wwap/v1/mesh/put", a.server.put)
	a.server.http.Handler = mux
	defer func() { a.server.http.Handler = honest }()
	plain := &http.Client{Transport: b.client.http("https://"+a.listen, nil).Transport.(*http.Transport).Clone()}
	plain.Transport.(*http.Transport).MaxConnsPerHost = 0
	plain.Transport.(*http.Transport).DialContext = nil
	send := func(body io.Reader) (int, error) {
		r, err := plain.Post("https://"+a.listen+"/wwap/v1/mesh/put", "application/json", body)
		if err != nil {
			return 0, err
		}
		defer r.Body.Close()
		return r.StatusCode, nil
	}
	var open []*io.PipeWriter
	for range bodiesEach {
		r, w := io.Pipe()
		open = append(open, w)
		go func() { _, _ = send(r) }()
		if _, err := w.Write(put[:smallBody+1000]); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "8 large bodies are open", 5*time.Second, func() bool {
		a.server.mu.Lock()
		defer a.server.mu.Unlock()
		return a.server.body[""] == bodiesEach
	})
	if status, err := send(bytes.NewReader(put)); err != nil || status != 429 {
		t.Fatalf("one more: %d %v", status, err)
	}
	if status, code := post(t, b, a, "find", obj{"record": must(b.findRecord(question{limit: 1})).Obj, "evidence": emptyEvidence()}); status != 200 {
		t.Fatalf("a small body: %d %s", status, code)
	}
	for _, w := range open {
		_ = w.CloseWithError(io.ErrUnexpectedEOF)
	}
	eventually(t, "the places are free again", 5*time.Second, func() bool {
		a.server.mu.Lock()
		defer a.server.mu.Unlock()
		return len(a.server.body) == 0
	})
	if status, err := send(bytes.NewReader(bytes.TrimSpace(put))); err != nil || status != 200 {
		t.Fatalf("after that: %d %v", status, err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// BUSY is an answer: no question has failed (MSH-032). But the node is left alone for as long as it said, until it
// opens a connection itself (MSH-028).
func TestBusyIsNoFailure(t *testing.T) {
	t.Parallel()
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	b.say = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"busy","status":429,"code":"BUSY","retry_after_seconds":100}`))
		return true
	}
	b.forget()
	ask := func() error { _, err := a.ask(t.Context(), b.peer(), question{limit: 1}); return err }
	if _, ok := isBusy(ask()); !ok {
		t.Fatal("not BUSY")
	}
	contact := func() *mesh.Contact { a.Node.mu.Lock(); defer a.Node.mu.Unlock(); return a.table.Get(b.self.ID) }
	if len(contact().Fails) != 0 || contact().Due(a.clock.Now().Add(90*time.Second)) || !contact().Due(a.clock.Now().Add(101*time.Second)) {
		t.Fatalf("%+v", contact())
	}
	if err := ask(); err != errWaiting || len(b.bodies("find")) != 1 {
		t.Fatalf("asked again at once: %v, %d questions", err, len(b.bodies("find")))
	}
	if _, ok := a.put(t.Context(), b.peer(), &offer{records: a.records[:1]}); ok || len(b.bodies("put")) != 0 {
		t.Fatal("an offer to a node that is busy")
	}
	b.say = nil
	if _, code := post(t, b, a, "find", obj{"record": must(b.findRecord(question{limit: 1})).Obj, "evidence": emptyEvidence()}); code != "" {
		t.Fatal(code)
	}
	if err := ask(); err != nil {
		t.Fatalf("after a connection from there: %v", err)
	}
}
