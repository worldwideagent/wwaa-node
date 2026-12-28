package node

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestFirstOfferAfterARecordChanges(t *testing.T) {
	a, recent, stale := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes(), quietly(t, config(t, 3)).goes()
	a.meets(t, recent, stale)
	for _, own := range a.records {
		for _, k := range own.keys {
			k.looked = true // the earlier revision was published already
		}
	}
	a.clock.offset.Add(1000)
	r, err := a.signSlot(a.listing(labListing, "/lab/changed", "changed"), true)
	if err == nil {
		err = a.keepOwn(r, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	now := a.clock.Now()
	a.mu.Lock()
	a.table.Get(recent.self.ID).Answered = now.Add(-23 * time.Hour)
	a.table.Get(stale.self.ID).Answered = now.Add(-25 * time.Hour)
	a.mu.Unlock()
	var recentEarly, stalePutsBeforeFind atomic.Int64
	a.firstWait = 30 * time.Second
	recent.say = func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, "/mesh/put") {
			time.Sleep(300 * time.Millisecond) // a lookup that does not wait comes before it
		} else if strings.HasSuffix(req.URL.Path, "/mesh/find") {
			if recent.has(r.Digest()) {
				recentEarly.CompareAndSwap(0, 1)
			} else {
				recentEarly.CompareAndSwap(0, -1)
			}
		}
		return false
	}
	stale.say = func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, "/mesh/find") {
			stalePutsBeforeFind.Store(int64(len(stale.bodies("put"))))
		}
		return false
	}
	o := ownOf(a.Node, "wwap.listing")
	if !a.publishKey(t.Context(), o, o.keys[0], false) {
		t.Fatal("the changed record did not finish publishing")
	}
	if recentEarly.Load() != 1 || !recent.has(r.Digest()) {
		t.Fatal("the contact from 23 hours ago did not have the revision before its lookup answer")
	}
	if got := stalePutsBeforeFind.Load(); got != 0 {
		t.Fatalf("the contact from 25 hours ago got %d early offers", got)
	}
}

func TestFirstOfferOrderAndRetryWait(t *testing.T) {
	n := caseNode(t)
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock.Now()
	for _, id := range []string{"older", "waiting", "newest", "stale"} {
		syntheticLiveContact(n, id)
	}
	n.table.Get("older").Answered = now.Add(-23 * time.Hour)
	n.table.Get("newest").Answered = now.Add(-time.Hour)
	n.table.Get("waiting").Retry = now.Add(time.Minute)
	n.table.Get("stale").Answered = now.Add(-25 * time.Hour)
	k := newKey(mesh.ListKey{Kind: "topic", Value: "/example/demo"})
	got := n.metLocked(k)
	if len(got) != 2 || got[0].ID != "newest" || got[1].ID != "older" {
		t.Fatalf("early offers go to %v", got)
	}
}

type silentOffers struct {
	*httptest.Server
	puts  chan time.Time
	finds chan time.Time
}

func newSilentOffers(t *testing.T) *silentOffers {
	t.Helper()
	s := &silentOffers{puts: make(chan time.Time, 16), finds: make(chan time.Time, 16)}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // only then the server notices that the other side has gone
		switch {
		case strings.HasSuffix(r.URL.Path, "/mesh/put"):
			s.puts <- time.Now()
		case strings.HasSuffix(r.URL.Path, "/mesh/find"):
			s.finds <- time.Now()
		}
		<-r.Context().Done()
	}))
	t.Cleanup(s.Close)
	return s
}

func silentContact(n *Node, id, url string, answered time.Time) {
	a := mesh.Address{Binding: "https", Address: url}
	r := mesh.Region{}
	n.mu.Lock()
	n.table.Proven(mesh.Contact{ID: id, At: []mesh.Address{a}, Used: a, Region: &r}, n.clock.Now())
	n.table.ProvedHostAt(netip.MustParseAddr("127.0.0.1"), url, id, n.clock.Now()) // like every contact (MSH-028)
	n.table.Get(id).Answered = answered
	n.mu.Unlock()
}

// goneURL is the address of a machine that brings no byte any more.
func goneURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return "https://" + l.Addr().String()
}

func silentPublisher(t *testing.T, contacts int) (*Node, []*silentOffers, *own) {
	t.Helper()
	c := config(t, 1)
	c.Final = true
	n, _ := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	close(n.ready)
	servers := make([]*silentOffers, contacts)
	for i := range servers {
		servers[i] = newSilentOffers(t)
		silentContact(n, fmt.Sprint("silent-", i), servers[i].URL, n.clock.Now())
	}
	return n, servers, ownOf(n, "wwap.listing")
}

func TestFirstOfferSilenceReleasesLookupAfterOneSecond(t *testing.T) {
	n, servers, o := silentPublisher(t, 1)
	ctx, cancel := context.WithCancel(withPurpose(context.Background(), purpose{load: newLoad(65536)}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.publishKey(ctx, o, o.keys[0], false)
	}()
	var putAt time.Time
	select {
	case putAt = <-servers[0].puts:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("the silent contact got no early offer")
	}
	select {
	case findAt := <-servers[0].finds:
		if delay := findAt.Sub(putAt); delay < 800*time.Millisecond || delay > 2500*time.Millisecond {
			t.Fatalf("the lookup began %v after the silent early offer", delay)
		}
	case <-time.After(4 * time.Second):
		cancel()
		t.Fatal("the lookup waited for the silent contact")
	}
	cancel()
	<-done
}

// Eight silent contacts cost one waiting time together, and the lookup begins after one second.
func TestFirstOfferEightSilentContactsCostOneWaitingTime(t *testing.T) {
	n, servers, o := silentPublisher(t, 8)
	ctx, load := limitedTo(262144)
	begin, r := time.Now(), &round{holders: map[string]string{}, offered: map[string]bool{}}
	first := n.offerFirst(ctx, o, o.keys[0], r)
	<-first.ready
	if took := time.Since(begin); took > 1500*time.Millisecond {
		t.Errorf("the lookup waited %v", took)
	}
	for i, s := range servers {
		if len(s.puts) != 1 {
			t.Errorf("contact %d got %d offers", i, len(s.puts))
		}
	}
	if !load.fits(askSize) {
		t.Errorf("no room for the lookup: %s, reserved %d", sized(load), load.reserved.Load())
	}
	<-first.done
	if took := time.Since(begin); took > 12*time.Second {
		t.Errorf("the eight offers took %v", took)
	}
	if left := load.reserved.Load(); left != 0 {
		t.Errorf("%d bytes stay reserved", left)
	}
}

// Eight contacts that are gone hold back nobody: after one second they count no more, neither here nor among the 8
// attempts of MSH-028, and the next one gets its offer.
func TestFirstOfferGoneOnesHoldBackNobody(t *testing.T) {
	n, _, o := silentPublisher(t, 0)
	for i := range 8 {
		silentContact(n, fmt.Sprint("gone-", i), goneURL(t), n.clock.Now())
	}
	b := quietly(t, config(t, 9)).goes()
	if err := n.prove(t.Context(), b.peer(), "test"); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.table.Get(b.self.ID).Answered = n.clock.Now().Add(-time.Hour) // so it is the last one
	n.mu.Unlock()
	begin, r := time.Now(), &round{holders: map[string]string{}, offered: map[string]bool{}}
	ctx, cancel := context.WithCancel(withPurpose(t.Context(), purpose{load: newLoad(262144)}))
	first := n.offerFirst(ctx, o, o.keys[0], r)
	<-first.ready
	if took := time.Since(begin); took > 1500*time.Millisecond {
		t.Errorf("the lookup waited %v", took)
	}
	eventually(t, "the offer to the ninth", 2*time.Second, func() bool { return b.has(o.rec.Digest()) })
	cancel()
	<-first.done
}

func ownDigest(n *Node, digest string) *own {
	for _, o := range n.records {
		if o.rec.Digest() == digest {
			return o
		}
	}
	return nil
}

func arrivalCount(t *testing.T, a *arrivals, r *wwap.Record) int {
	t.Helper()
	body, err := json.Marshal(r.Obj)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.records[string(body)]
}

func TestFirstOfferAtMostEightOfTwelveTakeIt(t *testing.T) {
	a := quietly(t, config(t, 1)).goes()
	o := a.record("wwap.listing")
	var receivers []*arrivals
	for i := range 12 {
		b := quietly(t, config(t, i+2)).goes()
		seen := &arrivals{next: b.server.http.Handler, records: map[string]int{}}
		b.server.http.Handler = seen
		receivers = append(receivers, seen)
		a.meets(t, b)
	}
	a.firstWait = 30 * time.Second // a slow computer is no silent contact
	// The first offers alone: all 12 lie in one address group, so the lookup would go on to the others (MSH-035).
	r := &round{holders: map[string]string{}, offered: map[string]bool{}}
	<-a.offerFirst(t.Context(), o, o.keys[0], r).done
	took := 0
	for _, seen := range receivers {
		if arrivalCount(t, seen, o.rec) == 1 {
			took++
		}
	}
	if took != 8 { // the number of the rule, not the constant of the program
		t.Fatalf("%d of 12 contacts took the early offer, want 8", took)
	}
}

func TestFirstOfferNeverArrivesTwice(t *testing.T) {
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	seen := &arrivals{next: b.server.http.Handler, records: map[string]int{}}
	b.server.http.Handler = seen
	a.meets(t, b)
	o := a.record("wwap.listing")
	if !a.publishKey(t.Context(), o, o.keys[0], false) {
		t.Fatal("publishing did not end")
	}
	if got := arrivalCount(t, seen, o.rec); got != 1 {
		t.Fatalf("the receiving node got the same revision %d times", got)
	}
}

func TestFirstOfferFullActionContinuesInTheNext(t *testing.T) {
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	o := a.record("wwap.listing")
	k := o.keys[0]
	limit := a.offerFor(o, b.peer(), nil).size + 1000
	ctx, load := limitedTo(limit)
	if a.turnOf(ctx, o, k, false) {
		t.Fatal("the record and its lookup fit into one action")
	}
	if moved := load.bytes.Load(); moved == 0 || moved > limit {
		t.Fatalf("the action moved %d bytes of %d", moved, limit)
	}
	if !b.has(o.rec.Digest()) {
		t.Fatal("the contact did not get the first offer")
	}
	a.mu.Lock()
	alone := a.continueKey == k
	task := a.nextTask(a.clock.Now(), 1, true)
	_, next := a.nextKey(false)
	a.mu.Unlock()
	if !alone || task != mesh.TaskPublish || next != k {
		t.Fatalf("the next action does not go on with the key: task %d", task)
	}
	ctx, _ = limitedTo(262144)
	if !a.turnOf(ctx, o, k, false) {
		t.Fatal("the lookup did not end in the next action")
	}
	if a.continueKey != nil {
		t.Fatal("the key goes first once more")
	}
}

// A node with many records gives each of its contacts the new one, and its lookup still finds room.
func TestFirstOfferManyRecordsLeaveRoomForAll(t *testing.T) {
	c := config(t, 1)
	c.Offer = "place,pack"
	a := quietly(t, c).goes()
	var others []*still
	for i := range 2 {
		b := quietly(t, config(t, i+2)).goes()
		a.meets(t, b)
		others = append(others, b)
	}
	a.more(t, 36)
	o := a.records[len(a.records)-1]
	ctx, load := limitedTo(65536) // with fewer than 4 live contacts
	<-a.offerFirst(ctx, o, o.keys[0], &round{holders: map[string]string{}, offered: map[string]bool{}}).done
	for i, b := range others {
		if !b.has(o.rec.Digest()) {
			t.Errorf("contact %d did not get the new record", i)
		}
	}
	if !load.fits(askSize) {
		t.Errorf("no room for the lookup: %s", sized(load))
	}
}

// A record above the limit of the action gets no first offer, and the lookup comes first as before.
func TestFirstOfferNeverGoesAboveTheLimit(t *testing.T) {
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	o := a.record("wwap.listing")
	b.forget()
	ctx, load := limitedTo(askSize + 1500)
	<-a.offerFirst(ctx, o, o.keys[0], &round{holders: map[string]string{}, offered: map[string]bool{}}).done
	if len(b.bodies("put")) != 0 || load.bytes.Load() != 0 {
		t.Fatalf("%d offers, %s", len(b.bodies("put")), sized(load))
	}
}

func TestFirstOfferSecondKeyLeavesOutHolder(t *testing.T) {
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	body := a.listing("two-keys", "/lab/one", "two keys")
	body["topics"] = []any{"/lab/one", "/lab/two"}
	r, err := a.signSlot(body, true)
	if err == nil {
		err = a.keepOwn(r, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	o := ownDigest(a.Node, r.Digest())
	if len(o.keys) < 2 {
		t.Fatalf("the record has %d keys", len(o.keys))
	}
	if !a.publishKey(t.Context(), o, o.keys[0], false) || !b.has(r.Digest()) {
		t.Fatal("the first key did not publish")
	}
	b.forget()
	if !a.publishKey(t.Context(), o, o.keys[1], false) {
		t.Fatal("the second key did not publish")
	}
	if got := len(b.bodies("put")); got != 0 {
		t.Fatalf("the holder got %d more offers at the second key", got)
	}
}

func TestFirstOfferLeavesOutForeignAndUnlistedRecords(t *testing.T) {
	t.Run("foreign", func(t *testing.T) {
		a, b, other := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes(), quietly(t, config(t, 3)).goes()
		a.meets(t, b)
		r := other.record("wwap.listing").rec
		a.mu.Lock()
		a.hold.Offer(mesh.Put{Evidence: other.self.EvidenceSnapshot(), Records: []obj{r.Obj}}, "test", a.clock.Now())
		err := a.keepForeignLocked(r, a.clock.Now())
		a.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		var foreign *own
		for _, o := range a.records {
			if o.foreign {
				foreign = o
			}
		}
		var beforeFind atomic.Int64
		beforeFind.Store(-1)
		b.say = func(w http.ResponseWriter, req *http.Request) bool {
			if strings.HasSuffix(req.URL.Path, "/mesh/find") {
				beforeFind.Store(int64(len(b.bodies("put"))))
			}
			return false
		}
		if foreign == nil || !a.publishKey(t.Context(), foreign, foreign.keys[0], false) {
			t.Fatal("the foreign record did not publish")
		}
		if got := beforeFind.Load(); got != 0 {
			t.Fatalf("the foreign record got %d early offers", got)
		}
	})
	t.Run("unlisted", func(t *testing.T) {
		c, d := config(t, 1), config(t, 2)
		c.Unlisted, c.Final, d.Final = true, true, true // its key is looked up only to choose the region
		a, b := quietly(t, c).goes(), quietly(t, d).goes()
		a.meets(t, b)
		o := a.record("wwap.node")
		if !a.publishKey(t.Context(), o, o.keys[0], false) {
			t.Fatal("the unlisted record did not finish")
		}
		if got := len(b.bodies("put")); got != 0 {
			t.Fatalf("the unlisted record got %d early offers", got)
		}
	})
}

func TestFirstOfferReadBackMakesNone(t *testing.T) {
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	o := a.record("wwap.listing")
	if !a.publishKey(t.Context(), o, o.keys[0], false) {
		t.Fatal("the first publish did not end")
	}
	b.forget()
	late := quietly(t, config(t, 3)).goes() // a contact since then, so it does not have the record
	a.meets(t, late)
	var early atomic.Int64
	early.Store(-1)
	late.say = func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, "/mesh/find") {
			early.CompareAndSwap(-1, int64(len(late.bodies("put"))))
		}
		return false
	}
	if !a.publishKey(t.Context(), o, o.keys[0], false) {
		t.Fatal("read-back did not end")
	}
	if got := len(b.bodies("put")); got != 0 || early.Load() != 0 {
		t.Fatalf("read-back made %d early offers, and %d to a contact that does not have it", got, early.Load())
	}
}

func TestFirstOfferStopLeavesNoGoroutine(t *testing.T) {
	before := runtime.NumGoroutine()
	n, servers, o := silentPublisher(t, 1)
	ctx, cancel := context.WithCancel(withPurpose(context.Background(), purpose{load: newLoad(65536)}))
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.publishKey(ctx, o, o.keys[0], false)
	}()
	select {
	case <-servers[0].puts:
	case <-time.After(3 * time.Second):
		t.Fatal("no offer is open")
	}
	begin := time.Now()
	n.Close()
	if took := time.Since(begin); took > 3*time.Second {
		t.Errorf("the node stopped after %v", took)
	}
	servers[0].Close()
	<-done
	eventually(t, "all early-offer goroutines end", 3*time.Second, func() bool {
		return runtime.NumGoroutine() <= before
	})
}
