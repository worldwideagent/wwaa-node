package node

import (
	"context"
	"flag"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// ---- the switches ----

func TestSwitches(t *testing.T) {
	t.Parallel()
	read := func(args ...string) (Config, rules, error) {
		c, f := Config{}, flag.NewFlagSet("", flag.ContinueOnError)
		c.Flags(f)
		if err := f.Parse(args); err != nil {
			t.Fatal(err)
		}
		r, err := c.resolve()
		return c, r, err
	}
	none := obj{"intake": "near", "attempts": "text", "quick": "0", "offer": "few", "again": "now", "paths": "any", "waits": "short"}
	all := obj{"intake": "record", "attempts": "asked", "quick": "12,met,now", "offer": "place,pack", "again": "timer", "paths": "every", "waits": "long"}
	less := maps.Clone(all)
	less["quick"], less["offer"] = "0", "place"
	for _, x := range []struct {
		args []string
		said obj
		want rules
	}{
		{nil, none, rules{}},
		{[]string{"-final"}, all, rules{record: true, asked: true, quick: 12, met: true, now: true, place: true, pack: true, every: true, long: true, timer: true}},
		{[]string{"-intake", "record", "-attempts", "asked", "-quick", "12,met,now", "-offer", "place,pack", "-again", "timer", "-paths", "every", "-waits", "long"}, all,
			rules{record: true, asked: true, quick: 12, met: true, now: true, place: true, pack: true, every: true, long: true, timer: true}},
		{[]string{"-quick", "0", "-final", "-offer", "place"}, less, rules{record: true, asked: true, place: true, every: true, long: true, timer: true}},
	} {
		c, r, err := read(x.args...)
		if err != nil || r != x.want || !maps.Equal(c.switched(), x.said) {
			t.Fatalf("%v: %+v, %v, %v", x.args, r, c.switched(), err)
		}
	}
	for _, wrong := range [][]string{{"-offer", "all"}, {"-offer", "pack"}, {"-quick", "x"}, {"-quick", "12,"}, {"-quick", "-1"}, {"-quick", "12,mett"}, {"-again", "never"}, {"-intake", "all"}, {"-paths", "all"}, {"-attempts", "all"}, {"-waits", "all"}} {
		if _, _, err := read(wrong...); err == nil {
			t.Fatalf("%v is taken", wrong)
		}
	}
}

func TestStartEventNamesTheSwitches(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	c.Intake, c.Final = "", true
	r := start(t, c)
	eventually(t, "the start", 10*time.Second, func() bool { return len(events(r.log, "start")) == 1 })
	r.kill()
	if s := events(r.log, "start")[0]["switches"].(obj); fmt.Sprint(s) != "map[again:timer attempts:asked intake:record offer:place,pack paths:every quick:12,met,now waits:long]" {
		t.Fatal(s)
	}
}

// ---- open files and idle connections ----

func TestShareOfFiles(t *testing.T) {
	t.Parallel()
	for _, files := range []uint64{0, 48, 256, 1024, 4096, 4097, 1 << 40} {
		in, out, idle := shareOf(files)
		if few := in < connections || out < maxClients; in < 1 || out < 1 || in > connections || out > maxClients || files >= 48 && uint64(in+out) > files-30 || files < 2048 && !few || few != (idle > 0) {
			t.Fatalf("%d files: %d, %d, %v", files, in, out, idle)
		}
	}
}

func TestIdleTimeFollowsTheSpeed(t *testing.T) {
	t.Parallel()
	for speed, want := range map[float64]time.Duration{0: 30 * time.Second, 1: 30 * time.Second, 20: 1500 * time.Millisecond, 600: 200 * time.Millisecond} {
		c := NewClient(netip.MustParseAddr("127.0.0.1"), "wwapmesh-lab", &Counters{}, newPeaks(func(string, obj) {}))
		if _, _, idle := share(); idle > 0 { // this process may open only few files
			want = max(want/10, 200*time.Millisecond)
		}
		c.speed = speed
		for _, k := range []*Client{c, c.fresh()} {
			if got := k.http("https://192.0.2.1:7000", nil).Transport.(*http.Transport).IdleConnTimeout; got != want {
				t.Fatalf("speed %v: %v, want %v", speed, got, want)
			}
		}
	}
}

// ---- a new node (MSH-036) ----

// Without anybody around, so that each action is short. The number goes on over a restart within an hour.
func TestTheFirstTwelveActions(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	c.Quick, c.Speed = "12", 100
	r := start(t, c)
	eventually(t, "5 actions", 20*time.Second, func() bool { return len(events(r.log, "action")) >= 5 })
	time.Sleep(1200 * time.Millisecond) // the state is stored within a second
	r.kill()
	news := func(list []obj) (k int) {
		for i, e := range list {
			short := number(e, "wait_ms") < 3000.5
			if e["new"] == true {
				if k++; number(e, "wait_ms") < 1000 || !short || k <= i {
					t.Fatalf("action %d: %v", i, e)
				}
			} else if number(e, "wait_ms") < 5000 {
				t.Fatalf("action %d: %v", i, e)
			}
		}
		return k
	}
	first := news(events(r.log, "action"))
	r = start(t, r.cfg)
	eventually(t, "the number is reached", 30*time.Second, func() bool {
		list := events(r.log, "action")
		return len(list) > 0 && list[len(list)-1]["new"] == false
	})
	r.kill()
	// The last actions before the end may not be stored any more.
	if second := news(events(r.log, "action")); first+second < 12 || second > 12 || first >= 5 && second >= 12 {
		t.Fatalf("%d and %d quick actions, want 12 together", first, second)
	}
}

func TestActionsOfTheLastHourCount(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	c.Final, c.Intake = true, ""
	now := time.Now()
	for _, x := range []struct {
		young []time.Duration
		last  time.Duration
		acted int
		again bool
	}{
		{nil, 0, 0, false},
		{[]time.Duration{-70 * time.Minute, -61 * time.Minute, -59 * time.Minute, -time.Minute, 5 * time.Minute}, -time.Minute, 3, true},
		{[]time.Duration{-90 * time.Minute}, -61 * time.Minute, 0, false},
	} {
		n := &Node{}
		n.rules, _ = c.resolve()
		var young []time.Time
		for _, d := range x.young {
			young = append(young, now.Add(d))
		}
		last := time.Time{}
		if x.last != 0 {
			last = now.Add(x.last)
		}
		if n.goOn(young, last, now); n.acted != x.acted || n.again != x.again || !n.changed.Load() {
			t.Fatalf("%v: %d, %v", x, n.acted, n.again)
		}
	}
}

// With ,met the first actions do not run out while a node has nobody.
func TestActionsBeforeAnybodyDoNotCount(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	c.Quick, c.Speed = "3,met", 100
	r := start(t, c)
	eventually(t, "8 actions", 20*time.Second, func() bool { return len(events(r.log, "action")) >= 8 })
	r.mu.Lock()
	acted := r.acted
	r.mu.Unlock()
	if acted != 0 {
		t.Errorf("%d actions count", acted)
	}
	c = config(t, 2, r.cfg.Listen)
	c.Quick, c.Speed = "3,met", 100
	b := start(t, c)
	eventually(t, "a node that has met somebody is not new any more", 20*time.Second, func() bool {
		list := events(b.log, "action")
		return len(list) > 0 && list[len(list)-1]["new"] == false
	})
	b.kill()
	r.kill()
	if k := len(events(b.log, "action")); k > 6 || events(r.log, "action")[7]["new"] != true {
		t.Fatalf("%d actions", k)
	}
}

// A new node publishes in each action that has nobody to try, and every task keeps its turn.
func TestANewNodePublishes(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	c.Quick, c.Offer, c.Speed = "12", "place", 100
	other := config(t, 2)
	other.Speed = c.Speed // every node of a run has one clock
	a := start(t, other)
	defer a.kill()
	eventually(t, "the other one listens", 20*time.Second, func() bool { return len(events(a.log, "listening")) > 0 })
	c.Peers = []string{a.cfg.Listen}
	b := start(t, c)
	eventually(t, "its first actions", 20*time.Second, func() bool { return len(events(b.log, "action")) >= 10 })
	b.kill()
	met := false
	for i, e := range events(b.log, "action") {
		if met = met || number(e, "live") > 0; met && e["new"] == true && number(e, "task") != mesh.TaskPublish {
			t.Fatalf("action %d: %v", i, e)
		}
	}
	if !met {
		t.Fatal("it has met nobody")
	}
	n, _ := opened(t, config(t, 3))
	for i := range 4 {
		if err := n.signRecords(); err != nil {
			t.Fatal(err)
		}
		n.table.Proven(mesh.Contact{ID: fmt.Sprint(i), At: []mesh.Address{{Binding: "https", Address: fmt.Sprintf("https://192.0.2.%d:7000", i+1)}}, IP: netip.MustParseAddr("192.0.2.1")}, n.clock.Now())
	}
	n.timer.Last = mesh.TaskCheck
	for range 3 {
		if task := n.nextTask(n.clock.Now(), 4, true); task != mesh.TaskPublish {
			t.Fatal(task)
		}
	}
	if task := n.nextTask(n.clock.Now(), 4, false); task != mesh.TaskNear {
		t.Fatalf("the task near has lost its turn to %d", task)
	}
}

// ---- a node that starts again ----

func TestAgainWithTheTimer(t *testing.T) {
	t.Parallel()
	for i, again := range []string{"now", "timer"} {
		b := quietly(t, config(t, 10*i+2)).goes()
		c := config(t, 10*i+1)
		c.Again = again
		a := quietly(t, c).goes()
		a.meets(t, b)
		a.save()
		_ = a.hold.Close()
		a.server.close()
		b.forget()
		n, log := opened(t, c)
		if err := n.signRecords(); err != nil {
			t.Fatal(err)
		}
		n.begin()
		time.Sleep(300 * time.Millisecond)
		moved := len(b.bodies("find")) + len(b.bodies("put"))
		if again == "now" {
			if moved == 0 || len(events(log, "proven")) != 1 {
				t.Fatalf("%d questions at once", moved)
			}
			continue
		}
		if moved != 0 {
			t.Fatalf("%d questions and offers before the first turn", moved)
		}
		ctx, _ := limitedTo(65536)
		n.table.Get(b.self.ID).Answered = time.Time{} // a restart after some time
		if !n.actTry(ctx) || len(events(log, "proven")) != 1 || len(b.bodies("put")) != 0 {
			t.Fatalf("the first turn proves the contact and publishes nothing: %d proven, %d offers", len(events(log, "proven")), len(b.bodies("put")))
		}
		if n.actPublish(ctx, true); len(b.bodies("find")) == 0 {
			t.Fatal("a turn of the timer publishes")
		}
		r, err := n.signSlot(n.listing("new", "/lab/new", "new"), true)
		if err == nil {
			err = n.keepOwn(r, true)
		}
		if err != nil {
			t.Fatal(err)
		}
		n.publishSoon() // a new record does not wait
		eventually(t, "a new record is published at once", 5*time.Second, func() bool { return b.has(r.Digest()) })
	}
}

// ---- addresses that a person gave (MSH-028) ----

// A connection that comes from the address of an entry by hand ends its wait.
func TestAConnectionEndsTheWait(t *testing.T) {
	t.Parallel()
	c := config(t, 1, freePort(t))
	a, b := quietly(t, c).goes(), quietly(t, config(t, 2)).goes()
	h := a.hands[c.Peers[0]]
	for range 4 {
		_ = a.proveHand(t.Context(), c.Peers[0])
	}
	if h.Tries != 4 || len(events(a.log, "attempt")) != 4 {
		t.Fatalf("%d tries and %d attempts at once by hand", h.Tries, len(events(a.log, "attempt")))
	}
	h.Next = a.clock.Now().Add(time.Hour)
	if len(a.handsDue()) != 0 {
		t.Fatal("no wait")
	}
	if _, code := post(t, b, a, "find", obj{"record": must(b.findRecord(question{limit: 1})).Obj, "evidence": emptyEvidence()}); code != "" {
		t.Fatal(code)
	}
	if len(a.handsDue()) != 1 {
		t.Fatal("the wait goes on after a connection from there")
	}
	h.Given = a.clock.Now().Add(-25 * time.Hour)
	if len(a.handsDue()) != 0 {
		t.Fatal("after a day the limit for all hosts holds, and it has had 4 attempts")
	}
}

// ---- the own region (MSH-038) ----

// A region that would bring more records than the operator allows does not grow.
func TestTheRegionGrowsOnlyWithRoom(t *testing.T) {
	t.Parallel()
	for most, want := range map[int]int{0: 0, 1000: 0, 3: 1} {
		c := config(t, 1+most)
		c.MaxRecords = most
		a := quietly(t, c).goes()
		rnd := rand.New(rand.NewChaCha8([32]byte{}))
		own := mesh.FirstRegion(0, 0, rnd)
		own.Bits = 1
		a.table.SetRegion(&own)
		for range 6 { // three thin checks of N(0), which has nobody
			a.actCheck(withPurpose(context.Background(), purpose{load: newLoad(65536)}))
		}
		if got := a.table.Own().Bits; got != want {
			t.Fatalf("at most %d records with %d now: a region of %d bits, want %d", most, len(a.hold.Records(a.clock.Now())), got, want)
		}
	}
}

// Only the records with a key in its region are a reason to narrow it, and not everything that somebody brought (MSH-038).
func TestOnlyTheOwnRegionCounts(t *testing.T) {
	t.Parallel()
	a := quietly(t, config(t, 1)).goes()
	for i := range 6 {
		a.meets(t, quietly(t, config(t, i+2)).goes())
	}
	own := *a.table.Own()
	own.Bits = 2
	a.setRegion(own, "test")
	a.mu.Lock() // the node publishes its new record meanwhile
	defer a.mu.Unlock()
	now, inside := a.clock.Now(), 0
	all := a.hold.Records(now)
	for _, r := range all {
		for _, k := range r.Keys {
			if own.Contains(mesh.OfKey(k.Key())) {
				inside++
				break
			}
		}
	}
	if got := a.hold.Inside(now); got != inside || inside == len(all) {
		t.Fatalf("%d records count, %d have a key in the region, %d are held", got, inside, len(all))
	}
}

// A check that does not fit into one action goes on at the next turn, with the contacts that were not asked yet.
func TestACheckGoesOn(t *testing.T) {
	t.Parallel()
	a := quietly(t, config(t, 1)).goes()
	var others []*still
	for i := range 4 {
		b := quietly(t, config(t, i+2)).goes()
		a.meets(t, b)
		b.forget()
		others = append(others, b)
	}
	own := *a.table.Own()
	own.Bits = 1
	a.table.SetRegion(&own)
	asked := func() (k int) {
		for _, b := range others {
			k += len(b.bodies("find"))
		}
		return k
	}
	for turn := 1; turn <= 2; turn++ {
		ctx, load := limitedTo(askSize + 1500)
		if a.actCheck(ctx); asked() > 4 || turn == 1 && (asked() < 2 || asked() == 4 || a.checking == nil) || load.bytes.Load() > load.limit {
			t.Fatalf("turn %d: %d of 4 asked, %s", turn, asked(), sized(load))
		}
	}
	for range 3 {
		if a.checking != nil {
			ctx, _ := limitedTo(askSize + 1500)
			a.actCheck(ctx)
		}
	}
	if asked() != 4 || a.checking != nil {
		t.Fatalf("%d of 4 asked", asked())
	}
}

// MSH-036 counts the first twelve actions with live contacts, including
// those on which all the keys already had enough copies.
func TestLiveActionsAcrossRestarts(t *testing.T) {
	cfg := config(t, 1)
	cfg.Final, cfg.Speed = true, 1
	n, _ := opened(t, cfg)
	now := n.clock.Now()
	for i := range 14 {
		n.countAction(now.Add(time.Duration(i-14)*time.Minute), false)
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	stored, ok, err := n.read()
	if err != nil || !ok {
		t.Fatalf("reload: %v", err)
	}
	after := &Node{cfg: cfg, rules: n.rules}
	after.goOn(stored.Young, now, now)
	if after.acted != 12 || len(after.young) != 12 || !after.young[11].Equal(now.Add(-3*time.Minute)) {
		t.Fatalf("expected the first twelve live actions, got %v", after.young)
	}
	// At the next start the first action is exactly one hour old.
	next := &Node{cfg: cfg, rules: n.rules}
	next.goOn(after.young, now, now.Add(46*time.Minute))
	if next.acted != 11 {
		t.Fatalf("expected eleven actions younger than one hour, got %d", next.acted)
	}
}

func TestSameCardStartsANewCount(t *testing.T) {
	cfg := config(t, 1)
	cfg.Final, cfg.Speed = true, 1
	n, _ := opened(t, cfg)
	other := testOtherNode(t, n.cfg.Mesh)
	card, err := other.Card()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		n.mu.Lock()
		n.countAction(n.clock.Now(), true)
		n.nowDone = true
		n.mu.Unlock()
		if err := n.Join(card); err != nil {
			t.Fatal(err)
		}
		n.mu.Lock()
		acted, stored, done := n.acted, len(n.young), n.nowDone
		n.mu.Unlock()
		state, ok, err := n.read()
		if err != nil || !ok || len(state.Young) != 0 {
			t.Fatalf("stored turns after the card: %v (%v)", state.Young, err)
		}
		if acted != 0 || stored != 0 || !done {
			t.Fatalf("card %d: count %d, stored %d, first turn already taken %v", i+1, acted, stored, done)
		}
	}
}

// Reading join.wwap again at startup is not a new introduction by a person.
func TestSavedCardKeepsTheCount(t *testing.T) {
	cfg := config(t, 1)
	cfg.Final, cfg.Speed = true, 1
	n, _ := opened(t, cfg)
	other := testOtherNode(t, n.cfg.Mesh)
	card, err := other.Card()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(n.cfg.Dir, "join.wwap"), card, 0600); err != nil {
		t.Fatal(err)
	}
	n.countAction(n.clock.Now(), true)
	if err := n.joinSaved(); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.acted != 1 || len(n.young) != 1 {
		t.Fatal("reading the saved card restarted the count")
	}
}
