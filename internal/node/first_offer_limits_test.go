package node

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func newRound() *round { return &round{holders: map[string]string{}, offered: map[string]bool{}} }

func finalConfig(t *testing.T, i int) Config { c := config(t, i); c.Final = true; return c }

// closedURL is the address of a machine that is there, but on which the program does not run any more.
func closedURL(t *testing.T) string { t.Helper(); return "https://" + freePort(t) }

// putsOf counts the offers that had this record.
func putsOf(b *still, r *wwap.Record) (k int) {
	want, _ := json.Marshal(r.Obj)
	for _, body := range b.bodies("put") {
		for _, x := range body["records"].([]any) {
			if got, _ := json.Marshal(x); string(got) == string(want) {
				k++
			}
		}
	}
	return k
}

// ownListing signs a listing with these topics. Its publishing waits for the test.
func ownListing(t *testing.T, s *still, id string, topics ...any) *own {
	t.Helper()
	body := s.listing(id, topics[0].(string), id)
	body["topics"] = topics
	r, err := s.signSlot(body, true)
	if err == nil {
		err = s.keepOwn(r, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	o := ownDigest(s.Node, r.Digest())
	o.done = true
	return o
}

// inAction does one turn as the timer does, and ends its context afterwards.
func inAction(n *still, o *own, k *ownKey, limit int64) (over bool, moved *load) {
	ctx, moved := limitedTo(limit)
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return n.turnOf(ctx, o, k, false), moved
}

func full(b *still) { b.Node.mu.Lock(); b.hold.Limits.Records = 1; b.Node.mu.Unlock() }

// The offers after the lookup of one key and the first offers of another key of the same record use the same maps.
// Without the lock the process ends with a fatal error, or the race detector reports it.
func TestFirstOfferTwoKeysAtOnce(t *testing.T) {
	c := config(t, 1)
	c.Offer = "place,pack"
	a, b := quietly(t, c).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	for i := range 6 { // a learns of them in its lookup, so they get their offer after it
		b.meets(t, quietly(t, config(t, i+3)).goes())
	}
	silentContact(a.Node, "gone", closedURL(t), a.clock.Now())
	o, other := ownListing(t, a, "two-keys", "/lab/one", "/lab/two"), newRound()
	var stop atomic.Bool
	var wait sync.WaitGroup
	wait.Go(func() { // what the first offers of the second key do for each contact
		for !stop.Load() {
			a.Node.mu.Lock()
			a.firstOfferExcludedLocked(o, other, "gone")
			a.Node.mu.Unlock()
		}
	})
	a.publishKey(t.Context(), o, o.keys[0], true)
	stop.Store(true)
	wait.Wait()
	if got := len(o.keys[0].known); got < 2 {
		t.Fatalf("%d copies: no offer came after the lookup", got)
	}
}

// Contacts that are gone move no bytes, so they take no room from those that run. This holds in the first action, with
// the largest signatures that a node can have.
func TestFirstOfferGoneContactsTakeNoRoom(t *testing.T) {
	for _, x := range []struct {
		name          string
		gone, running int
		url           func(*testing.T) string
	}{{"refused", 12, 8, closedURL}, {"silent", 7, 8, goneURL}, {"small limit", 2, 1, closedURL}} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			c := finalConfig(t, 1)
			c.Suite, c.Speed = "slh-dsa-shake-128s", 1
			a := quietly(t, c).goes()
			var good []*still
			for i := range x.running {
				d := finalConfig(t, 10+i)
				d.Speed = 1
				good = append(good, quietly(t, d).goes())
			}
			a.meets(t, good...)
			now := a.clock.Now()
			a.Node.mu.Lock()
			a.choosing = false
			for _, b := range good {
				a.table.Get(b.self.ID).Answered = now.Add(-10 * time.Minute)
			}
			a.Node.mu.Unlock()
			for i := range x.gone {
				silentContact(a.Node, fmt.Sprint("gone-", i), x.url(t), now.Add(-time.Minute)) // they come first
			}
			limit := mesh.ActionLimit(x.gone + x.running)
			o := a.record("wwap.listing")
			one := a.offerFor(o, good[0].peer(), newLoad(1)).size
			_, moved := inAction(a, o, o.keys[0], limit)
			have := 0
			for _, b := range good {
				if b.has(o.rec.Digest()) {
					have++
				}
			}
			if want := min(x.running, int((limit-askSize)/one)); have < want {
				t.Errorf("%d of %d running contacts have the record after the first action, want %d; one offer has %d bytes, %s", have, x.running, want, one, sized(moved))
			}
			if left := moved.reserved.Load(); left != 0 || moved.bytes.Load() > limit {
				t.Errorf("%s, %d bytes stay reserved", sized(moved), left)
			}
		})
	}
}

// An action that ends cuts an open first offer. The contact did not answer it, so it gets one after the lookup.
func TestFirstOfferCutOffComesAgain(t *testing.T) {
	a, b, slowly := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes(), quietly(t, config(t, 3)).goes()
	a.meets(t, b, slowly)
	o := a.record("wwap.listing")
	k := o.keys[0]
	var held atomic.Int64
	slowly.say = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/mesh/put") && held.Add(1) == 1 {
			<-r.Context().Done() // the asker has gone, and the node keeps nothing
			return true
		}
		return false
	}
	over, _ := inAction(a, o, k, 2*a.offerFor(o, b.peer(), nil).size+askSize+200)
	if over || held.Load() != 1 {
		t.Fatalf("over %v after %d offers: the first action did not end while one was open", over, held.Load())
	}
	for range 3 {
		if over {
			break
		}
		over, _ = inAction(a, o, k, 262144)
	}
	if !over || !slowly.has(o.rec.Digest()) || !k.holds(b, slowly) {
		t.Fatalf("over %v, the contact has it %v, %d known copies", over, slowly.has(o.rec.Digest()), len(k.known))
	}
}

// The only contact is busy when the first offer comes. Nobody has the record, so the key does not count as published:
// it comes again when a contact may be asked, and then the others get the record too.
func TestFirstOfferBusyKeepsTheKeyDue(t *testing.T) {
	for _, x := range []struct {
		name  string
		final bool
		ends  func(a, c *still, wait time.Duration)
	}{
		{"after the wait", true, func(a, _ *still, wait time.Duration) { a.clock.offset.Add(int64(wait/time.Millisecond) + 1000) }},
		{"after the wait, short waits", false, func(a, _ *still, wait time.Duration) { a.clock.offset.Add(int64(wait/time.Millisecond) + 1000) }},
		{"it asks this node", true, func(a, _ *still, _ time.Duration) { a.heardFrom("127.0.0.1") }},
		{"another contact", true, func(a, c *still, _ time.Duration) { a.meets(t, c) }},
	} {
		t.Run(x.name, func(t *testing.T) {
			node := func(i int) *still { c := config(t, i); c.Final = x.final; return quietly(t, c).goes() }
			a, b, c := node(1), node(2), node(3)
			b.meets(t, c)
			a.meets(t, b)
			a.choosing = false
			var busy atomic.Bool
			busy.Store(true)
			b.say = func(w http.ResponseWriter, r *http.Request) bool {
				if busy.Load() && strings.HasSuffix(r.URL.Path, "/mesh/put") {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"code":"BUSY","retry_after_seconds":60}`))
					return true
				}
				return false
			}
			b.forget()
			o := a.record("wwap.listing")
			k := o.keys[0]
			turn := func() (due bool) { // whether a turn takes the key, when nothing else is there
				a.Node.mu.Lock()
				defer a.Node.mu.Unlock()
				for _, r := range a.records {
					for _, other := range r.keys {
						other.busy = other != k
					}
				}
				_, next := a.nextKey(false)
				_, young := a.nextKey(true)
				for _, r := range a.records {
					for _, other := range r.keys {
						other.busy = false
					}
				}
				if next != young {
					t.Errorf("a new node and an old one differ")
				}
				return next == k
			}
			inAction(a, o, k, 262144)
			a.Node.mu.Lock()
			wait, looked := k.again.Sub(a.clock.Now()), k.looked
			a.Node.mu.Unlock()
			if looked || turn() || wait < 30*time.Second || len(b.bodies("put")) != 1 || len(b.bodies("find")) != 0 {
				t.Fatalf("looked %v, wait %v, %d offers and %d questions to the busy contact", looked, wait, len(b.bodies("put")), len(b.bodies("find")))
			}
			busy.Store(false)
			if x.ends(a, c, wait); !turn() {
				t.Fatal("the key gets no turn")
			}
			if over, _ := inAction(a, o, k, 262144); !over || x.final && !c.has(o.rec.Digest()) || !k.looked || x.name != "another contact" && !b.has(o.rec.Digest()) {
				t.Fatalf("over %v looked %v, the contact has it %v, the other node has it %v", over, k.looked, b.has(o.rec.Digest()), c.has(o.rec.Digest()))
			}
		})
	}
}

// A contact answered BUSY and asked this node before its answer was counted. Its wait has ended, and the key stays due.
func TestFirstOfferBusyWithoutAWait(t *testing.T) {
	a, b := quietly(t, finalConfig(t, 1)).goes(), quietly(t, finalConfig(t, 2)).goes()
	a.meets(t, b)
	a.Node.mu.Lock()
	defer a.Node.mu.Unlock()
	now := a.clock.Now()
	later := now.Add(time.Hour)
	a.silent["waits"], a.silent["asked"] = &quiet{next: later}, &quiet{}
	if got := a.busyUntil("waits"); !got.Equal(later) {
		t.Errorf("%v instead of the wait that it asked for", got.Sub(now))
	}
	for _, id := range []string{"asked", "unknown"} {
		if got := a.busyUntil(id); got.Before(now) || !got.Before(later) {
			t.Errorf("%s: %v is not now, so the key counts as published and nobody has it", id, got)
		}
	}
}

// Only a new revision goes on before the other tasks. A key that is read back waits for its turn like the others.
func TestFirstOfferOnlyANewRevisionGoesOnFirst(t *testing.T) {
	a, b := quietly(t, finalConfig(t, 1)).goes(), quietly(t, finalConfig(t, 2)).goes()
	a.meets(t, b)
	a.choosing = false
	o := a.record("wwap.listing")
	k := o.keys[0]
	if over, _ := inAction(a, o, k, 262144); !over || !k.looked {
		t.Fatal("publishing did not end")
	}
	if over, _ := inAction(a, o, k, askSize-1); over || a.continueKey != nil {
		t.Fatalf("over %v, a reading that did not end goes first %v", over, a.continueKey != nil)
	}
}

// A contact with several addresses has one reserve. Together they stay below the limit of the action.
func TestFirstOfferSeveralAddressesStayBelowTheLimit(t *testing.T) {
	at := func(urls ...string) (l []mesh.Address) {
		for _, u := range urls {
			l = append(l, mesh.Address{Binding: "https", Address: u})
		}
		return l
	}
	t.Run("nobody there", func(t *testing.T) {
		a := quietly(t, finalConfig(t, 1)).goes()
		for i := range 4 {
			urls := at(closedURL(t), closedURL(t), closedURL(t), closedURL(t))
			silentContact(a.Node, fmt.Sprint("gone-", i), urls[0].Address, a.clock.Now())
			a.table.Get(fmt.Sprint("gone-", i)).At = urls
		}
		o := a.record("wwap.listing")
		ctx, moved := limitedTo(65536)
		<-a.offerFirst(ctx, o, o.keys[0], newRound()).done
		if moved.bytes.Load() != 0 || moved.reserved.Load() != 0 {
			t.Errorf("%s, %d reserved, and nothing was sent", sized(moved), moved.reserved.Load())
		}
	})
	t.Run("silent and good", func(t *testing.T) {
		a, b := quietly(t, finalConfig(t, 1)).goes(), quietly(t, finalConfig(t, 2)).goes()
		a.meets(t, b)
		s := newSilentOffers(t)
		a.table.Get(b.self.ID).At = at(s.URL, b.peer().At[0].Address)
		a.table.Get(b.self.ID).Used = at(s.URL)[0]
		o := a.record("wwap.listing")
		one := a.offerFor(o, b.peer(), newLoad(1)).size
		ctx, moved := limitedTo(one + 500)
		b.forget()
		<-a.offerFirst(ctx, o, o.keys[0], newRound()).done
		if len(s.puts) != 1 || len(b.bodies("put")) != 0 || moved.bytes.Load() > moved.limit || moved.reserved.Load() != 0 {
			t.Errorf("%d offers to the first address, %d to the second, %s", len(s.puts), len(b.bodies("put")), sized(moved))
		}
	})
}

// net/http sends a body once more when a connection broke before the answer. Both leave the machine, so both count, and
// the second one goes only when the action has room. The answer leaves the reserve when it is counted.
func TestFirstOfferCountsWhatLeaves(t *testing.T) {
	n := caseNode(t)
	for _, x := range []struct {
		limit, room, moved int64
		ok                 bool
	}{{10000, 1200, 1000 + 1000 + 300, true}, {10000, 2600, 1000 + 1000 + 300, true}, {1500, 1200, 1000, false}} {
		load := newLoad(x.limit)
		kept := load.keep(x.room)
		n.client.pool = map[string]*pooled{}
		n.client.http("https://192.0.2.1:7000", nil)
		for _, p := range n.client.pool {
			p.c.Transport = twice{t, load}
		}
		ctx := withPurpose(t.Context(), purpose{load: load, kept: kept})
		_, err := n.client.do(ctx, http.MethodPost, "https://192.0.2.1:7000", "/", nil, make([]byte, 1000), 0)
		if (err == nil) != x.ok || load.bytes.Load() != x.moved {
			t.Errorf("limit %d: %v, %s, want %d", x.limit, err, sized(load), x.moved)
		}
		if left := load.reserved.Load(); left != kept.size || left != max(x.room-x.moved, 0) {
			t.Errorf("limit %d, room for %d: %d bytes reserved, %d in the reserve", x.limit, x.room, left, kept.size)
		}
	}
}

// twice stands for a transport that sends each request two times.
type twice struct {
	t    *testing.T
	load *load
}

func (w twice) RoundTrip(r *http.Request) (*http.Response, error) {
	if w.load.bytes.Load() != 0 {
		w.t.Error("the body counts before it leaves")
	}
	if _, err := io.ReadAll(r.Body); err != nil {
		return nil, err
	}
	again, err := r.GetBody()
	if err == nil {
		_, err = io.ReadAll(again)
	}
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat(" ", 300)))}, nil
}

// A lookup has questions open. A first offer that begins now leaves their room free.
func TestFirstOfferLeavesRoomForOpenQuestions(t *testing.T) {
	load := newLoad(4 * askSize)
	if !load.asks(3) || load.keep(askSize+1) != nil || load.keep(askSize) == nil {
		t.Errorf("%s, %d reserved beside three open questions", sized(load), load.reserved.Load())
	}
	if load.asks(4) || !load.asks(0) || load.keep(3*askSize) == nil {
		t.Errorf("%s, %d reserved after the lookup", sized(load), load.reserved.Load())
	}
}

// The first address of a contact breaks off after the listing was withdrawn. The second one does not get the old revision.
func TestFirstOfferSecondAddressAfterAWithdrawal(t *testing.T) {
	a, b := quietly(t, finalConfig(t, 1)).goes(), quietly(t, finalConfig(t, 2)).goes()
	a.meets(t, b)
	o := a.record("wwap.listing")
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		withdraw(t, a.Node, o)
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(s.Close)
	first := mesh.Address{Binding: "https", Address: s.URL}
	a.table.Get(b.self.ID).At = []mesh.Address{first, b.peer().At[0]}
	a.table.Get(b.self.ID).Used = first
	b.forget()
	<-a.offerFirst(t.Context(), o, o.keys[0], newRound()).done
	if got := putsOf(b, o.rec); got != 0 || !a.replacedLocked(o) {
		t.Errorf("the second address got the withdrawn listing %d times", got)
	}
}

// withdraw signs the withdrawal of a record.
func withdraw(t *testing.T, n *Node, o *own) {
	next := maps.Clone(o.rec.Obj)
	next["withdrawn"] = true
	r, err := n.signSlot(next, true)
	if err == nil {
		err = n.keepOwn(r, true)
	}
	if err != nil {
		t.Error(err)
	}
}

// A contact that refuses the record gets it once in the round of a key, and no first offer at the next key.
func TestFirstOfferRefusedOnce(t *testing.T) {
	for _, final := range []bool{false, true} {
		t.Run(fmt.Sprint("final=", final), func(t *testing.T) {
			c, d := config(t, 1), config(t, 2)
			c.Final, d.Final = final, final
			a, b := quietly(t, c).goes(), quietly(t, d).goes()
			a.meets(t, b)
			o := ownListing(t, a, "two-keys", "/lab/one", "/lab/two")
			full(b)
			a.publishKey(t.Context(), o, o.keys[0], false)
			if got := putsOf(b, o.rec); got != 1 {
				t.Errorf("the contact that refuses got it %d times at the first key", got)
			}
			b.forget()
			var early atomic.Int64
			early.Store(-1)
			b.mu.Lock()
			b.say = func(w http.ResponseWriter, r *http.Request) bool {
				if strings.HasSuffix(r.URL.Path, "/mesh/find") {
					early.CompareAndSwap(-1, int64(putsOf(b, o.rec)))
				}
				return false
			}
			b.mu.Unlock()
			a.publishKey(t.Context(), o, o.keys[1], false)
			if early.Load() != 0 {
				t.Errorf("the contact that refuses got %d first offers at the second key", early.Load())
			}
		})
	}
}

// Eight contacts refuse. They do not count towards the 8, so the ninth gets the record.
func TestFirstOfferRefusalsDoNotCount(t *testing.T) {
	a, last := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, last)
	for i := range 8 {
		b := quietly(t, config(t, i+3)).goes()
		full(b)
		a.meets(t, b)
	}
	a.Node.mu.Lock()
	a.table.Get(last.self.ID).Answered = a.clock.Now().Add(-time.Hour)
	a.Node.mu.Unlock()
	o := a.record("wwap.listing")
	<-a.offerFirst(t.Context(), o, o.keys[0], newRound()).done
	if !last.has(o.rec.Digest()) {
		t.Error("the ninth contact got no offer after eight refusals")
	}
}

// Those who have the revision count towards the 8 at its next key.
func TestFirstOfferHoldersCountAtTheNextKey(t *testing.T) {
	a := quietly(t, config(t, 1)).goes()
	a.firstWait = 30 * time.Second
	var others []*still
	for i := range 10 {
		b := quietly(t, config(t, i+2)).goes()
		a.meets(t, b)
		others = append(others, b)
	}
	o := ownListing(t, a, "two-keys", "/lab/one", "/lab/two")
	for _, k := range o.keys[:2] {
		<-a.offerFirst(t.Context(), o, k, newRound()).done
		have := 0
		for _, b := range others {
			if b.has(o.rec.Digest()) {
				have++
			}
		}
		if have != 8 {
			t.Errorf("%d contacts have the record after the first offers of %s, want 8", have, k.Value)
		}
	}
	o = ownListing(t, a, "four-have-it", "/lab/three")
	for i, b := range others {
		if b.forget(); i < 4 {
			o.kept[b.self.ID] = a.clock.Now()
		}
	}
	<-a.offerFirst(t.Context(), o, o.keys[0], newRound()).done
	more := 0
	for i, b := range others {
		if got := putsOf(b, o.rec); i >= 4 {
			more += got
		} else if got != 0 {
			t.Errorf("contact %d has the record and got %d offers", i, got)
		}
	}
	if more != 4 {
		t.Errorf("%d more contacts got the record beside four that have it, want 4", more)
	}
}

// The answer to the first offer comes after 2.5 s. The lookup does not wait for it, but the round does.
func TestFirstOfferLateAnswerCounts(t *testing.T) {
	a, b := quietly(t, finalConfig(t, 1)).goes(), quietly(t, finalConfig(t, 2)).goes()
	var puts, open, atFind atomic.Int64
	atFind.Store(-1)
	a.meets(t, b)
	b.say = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/mesh/put") {
			puts.Add(1)
			open.Add(1)
			time.Sleep(2500 * time.Millisecond)
			open.Add(-1)
		} else if strings.HasSuffix(r.URL.Path, "/mesh/find") {
			atFind.CompareAndSwap(-1, open.Load())
		}
		return false
	}
	o := a.record("wwap.listing")
	k := o.keys[0]
	if !a.publishKey(t.Context(), o, k, false) || puts.Load() != 1 || open.Load() != 0 || !k.holds(b) || atFind.Load() != 1 {
		t.Errorf("%d offers, %d open at the end, %d open at the lookup, %d known copies", puts.Load(), open.Load(), atFind.Load(), len(k.known))
	}
}

// 24 contacts are gone, and new offers begin each second. The lookup begins after the first second all the same.
func TestFirstOfferLookupBeginsWhileOthersFollow(t *testing.T) {
	n, _, o := silentPublisher(t, 0)
	n.firstWait = 2 * time.Second
	for i := range 24 {
		silentContact(n, fmt.Sprint("gone-", i), goneURL(t), n.clock.Now())
	}
	ctx, cancel := context.WithCancel(withPurpose(t.Context(), purpose{load: newLoad(262144)}))
	begin := time.Now()
	first := n.offerFirst(ctx, o, o.keys[0], newRound())
	<-first.ready
	took := time.Since(begin)
	cancel()
	<-first.done
	if took < 1900*time.Millisecond || took > 3500*time.Millisecond {
		t.Fatalf("the lookup began after %v with a waiting time of 2 s", took)
	}
}

// The action after an interrupted one goes on with that key, although an older round of another key is open. It does
// so once.
func TestFirstOfferGoesOnOnceWithThisKey(t *testing.T) {
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	o := a.record("wwap.listing")
	k := o.keys[0]
	inAction(a, o, k, a.offerFor(o, b.peer(), nil).size+1000)
	second := ownListing(t, a, "second", "/lab/second") // it is interrupted too, before the next action of the timer
	inAction(a, second, second.keys[0], a.offerFor(second, b.peer(), nil).size+1000)
	if a.continueKey != k || second.keys[0].round.continued {
		t.Fatal("the second interrupted key took the turn of the first")
	}
	other := a.records[0].keys[0]
	if other == k {
		t.Fatal("the test needs another key")
	}
	k.last, other.round = a.clock.Now(), newRound()
	other.round.begun = k.last.Add(-time.Minute)
	a.Node.mu.Lock()
	task := a.nextTask(a.clock.Now(), 1, true)
	_, next := a.nextKey(false)
	a.Node.mu.Unlock()
	if task != mesh.TaskPublish || next != k {
		t.Fatalf("task %d, and not the interrupted key", task)
	}
	if over, _ := inAction(a, o, k, 100); over || a.continueKey != nil {
		t.Fatalf("over %v, the key goes first once more %v", over, a.continueKey != nil)
	}
}

// Without a live contact the task of the timer comes first, and the interrupted key keeps its turn.
func TestFirstOfferGoesOnOnlyWithALiveContact(t *testing.T) {
	n := quietly(t, config(t, 1)).goes()
	n.Node.mu.Lock()
	defer n.Node.mu.Unlock()
	k := n.records[0].keys[0]
	n.continueKey = k
	if task := n.nextTask(n.clock.Now(), 0, false); task != mesh.TaskCandidate || n.continueKey != k {
		t.Errorf("task %d without a live contact, the key keeps its turn %v", task, n.continueKey == k)
	}
	before := n.timer
	if task := n.nextTask(n.clock.Now(), 1, false); task != mesh.TaskPublish || n.timer != before {
		t.Errorf("task %d with a live contact", task)
	}
	n.continueKey = newKey(k.ListKey)
	if n.nextTask(n.clock.Now(), 1, false); n.continueKey != nil || n.timer == before {
		t.Error("a key that was replaced goes first")
	}
}

// A contact kept this revision and did not return it later (MSH-035). It gets no first offer at another key.
func TestFirstOfferLeavesOutWhoDidNotReturnIt(t *testing.T) {
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	o := a.record("wwap.listing")
	a.Node.mu.Lock()
	o.kept[b.self.ID], o.over[b.self.ID] = a.clock.Now(), true
	a.Node.mu.Unlock()
	<-a.offerFirst(t.Context(), o, o.keys[0], newRound()).done
	if got := putsOf(b, o.rec); got != 0 {
		t.Errorf("%d first offers to a contact that kept it before", got)
	}
	last := quietly(t, config(t, 4)).goes() // eight such contacts do not count towards the 8
	a.meets(t, last)
	for i := range 8 {
		id := fmt.Sprint("over-", i)
		silentContact(a.Node, id, closedURL(t), a.clock.Now().Add(time.Second))
		o.kept[id], o.over[id] = a.clock.Now(), true
	}
	<-a.offerFirst(t.Context(), o, o.keys[0], newRound()).done
	if !last.has(o.rec.Digest()) {
		t.Error("the ninth contact got no offer after eight that lost the record")
	}
}

// The listing is withdrawn while contacts that are gone hold the first offers. Nobody gets the old revision any more.
func TestFirstOfferEndsWithAWithdrawal(t *testing.T) {
	n, _, o := silentPublisher(t, 0)
	b := quietly(t, config(t, 9)).goes()
	if err := n.prove(t.Context(), b.peer(), "test"); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.table.Get(b.self.ID).Answered = n.clock.Now().Add(-time.Hour)
	n.mu.Unlock()
	for i := range 8 {
		silentContact(n, fmt.Sprint("gone-", i), goneURL(t), n.clock.Now())
	}
	ctx, cancel := context.WithCancel(withPurpose(t.Context(), purpose{load: newLoad(262144)}))
	defer cancel()
	first := n.offerFirst(ctx, o, o.keys[0], newRound())
	withdraw(t, n, o)
	<-first.ready
	time.Sleep(500 * time.Millisecond)
	cancel()
	<-first.done
	if got := putsOf(b, o.rec); got != 0 {
		t.Errorf("the contact got the withdrawn listing %d times", got)
	}
}

// The listing is withdrawn while its first offer is open. No lookup follows for the old revision.
func TestFirstOfferNoLookupAfterAWithdrawal(t *testing.T) {
	a, b := quietly(t, finalConfig(t, 1)).goes(), quietly(t, finalConfig(t, 2)).goes()
	a.meets(t, b)
	o := a.record("wwap.listing")
	var once sync.Once
	b.say = func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/mesh/put") {
			once.Do(func() { withdraw(t, a.Node, o) })
		}
		return false
	}
	b.forget()
	over, _ := inAction(a, o, o.keys[0], 262144)
	if !over || len(b.bodies("find")) != 0 || len(b.bodies("put")) != 1 || o.keys[0].round != nil {
		t.Errorf("over %v, %d questions and %d offers for a listing that was withdrawn", over, len(b.bodies("find")), len(b.bodies("put")))
	}
}

// The action is full before the lookup. Its first offers end with it, also when nobody ends its context (publishSoon).
func TestFirstOfferEndsWithItsAction(t *testing.T) {
	n, _, o := silentPublisher(t, 0)
	for i := range 12 {
		silentContact(n, fmt.Sprint("gone-", i), goneURL(t), n.clock.Now())
	}
	ctx, _ := limitedTo(n.offerFor(o, mesh.Peer{}, nil).size + 1000)
	k := o.keys[0]
	if n.turnOf(ctx, o, k, true) {
		t.Fatal("the record and its lookup fit into one action")
	}
	select {
	case <-k.round.first.done:
	case <-time.After(2 * time.Second):
		t.Error("first offers go on after their action")
	}
}

// Only a round with first offers goes on before the other tasks: not the record of somebody else, and not the first
// revision of a new node, which has chosen its region meanwhile.
func TestFirstOfferWhatDoesNotGoOnFirst(t *testing.T) {
	t.Run("foreign", func(t *testing.T) {
		a, b, other := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes(), quietly(t, config(t, 3)).goes()
		a.meets(t, b)
		r := other.record("wwap.listing").rec
		a.Node.mu.Lock()
		a.hold.Offer(mesh.Put{Evidence: other.self.EvidenceSnapshot(), Records: []obj{r.Obj}}, "test", a.clock.Now())
		err := a.keepForeignLocked(r, a.clock.Now())
		a.Node.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		o := ownDigest(a.Node, r.Digest())
		if over, _ := inAction(a, o, o.keys[0], askSize-1); over || a.continueKey != nil {
			t.Errorf("over %v, it goes first %v", over, a.continueKey != nil)
		}
	})
	t.Run("before the choice", func(t *testing.T) {
		c := finalConfig(t, 1)
		c.Suite = "slh-dsa-shake-128s" // so that a second offer does not fit into what the lookup leaves
		a, b := quietly(t, c).goes(), quietly(t, finalConfig(t, 2)).goes()
		a.meets(t, b)
		o := a.record("wwap.node")
		k := o.keys[0]
		if !a.choosing || k.Kind != "id" {
			t.Fatal("the test needs a node without a region")
		}
		over, moved := inAction(a, o, k, a.offerFor(o, b.peer(), nil).size+askSize+200)
		if over || a.choosing || a.continueKey != nil || k.round != nil {
			t.Errorf("over %v, chosen %v, the old key goes first %v, %s", over, !a.choosing, a.continueKey != nil, sized(moved))
		}
	})
}

// A new node leaves before it has a region. It chooses none now, each contact gets the withdrawal once, and all copies
// count.
func TestFirstOfferLeavingNodeChoosesNoRegion(t *testing.T) {
	a, b, c := quietly(t, finalConfig(t, 1)).goes(), quietly(t, finalConfig(t, 2)).goes(), quietly(t, finalConfig(t, 3)).goes()
	a.meets(t, b, c)
	a.leaving.Store(true)
	next := maps.Clone(a.record("wwap.node").rec.Obj)
	next["withdrawn"] = true
	withdrawNode(next)
	r, err := a.signSlot(next, true)
	if err == nil {
		err = a.keepOwn(r, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	copies := a.publishAll(t.Context(), r)
	if copies != 2 || !a.choosing || putsOf(b, r) != 1 || putsOf(c, r) != 1 {
		t.Errorf("%d copies, still without a region %v, %d and %d offers", copies, a.choosing, putsOf(b, r), putsOf(c, r))
	}
}

// An offer whose room was given back goes only when its answer has room too.
func TestFirstOfferAnswerHasRoom(t *testing.T) {
	for used, want := range map[int]bool{8700: true, 8701: false} {
		load := newLoad(10000)
		kept := load.keep(1300)
		kept.answer = 300
		kept.free()
		load.add(used)
		if got := load.sent(1000, kept); got != want {
			t.Errorf("%d bytes used: sent %v", used, got)
		}
		if load.got(300, kept); want && (load.bytes.Load() != 10000 || load.reserved.Load() != 0) {
			t.Errorf("%s, %d reserved", sized(load), load.reserved.Load())
		}
	}
}
