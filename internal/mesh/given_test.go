package mesh

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

func tableFor(t *testing.T) *Table {
	t.Helper()
	rnd := rand.New(rand.NewChaCha8([32]byte{7}))
	own := FirstRegion(0, 0, rnd)
	return NewTable("me", "wwapmesh-test", &own, rnd)
}

func at(host string) []Address {
	return []Address{{Binding: "https", Address: "https://" + host + ":7000"}}
}

// A card follows the row "Retry of a contact" for 24 hours, 30 s doubled each time, and then the row for all other hosts,
// 600 s and 3 times in 24 hours (MSH-028).
func TestACardIsRetriedForADay(t *testing.T) {
	table, begin := tableFor(t), time.Unix(1_800_000_000, 0)
	table.Introduce(Peer{ID: "friend", At: at("192.0.2.7")}, "card", begin)
	day, later := 0, 0
	last := begin
	for now := begin; now.Before(begin.Add(48 * time.Hour)); now = now.Add(5 * time.Second) {
		p, ok := table.NextCandidate(now)
		if !ok {
			continue
		}
		free := table.FromPerson(p.ID, p.At[0], now)
		if !free && !table.MayAttempt("192.0.2.7", now) {
			t.Fatalf("after %v: the limit for hosts says no", now.Sub(begin))
		}
		table.Attempted("192.0.2.7", false, now)
		switch first := now.Sub(begin) < GivenFor; {
		case first != free:
			t.Fatalf("after %v: free %v", now.Sub(begin), free)
		case first:
			day++
		default:
			if later++; later > 1 && now.Sub(last) < 600*time.Second {
				t.Fatalf("after %v: %v since the last one", now.Sub(begin), now.Sub(last))
			}
		}
		last = now
	}
	if day < 24 || later != 3 { // the waits grow up to 3,600 s, and on average they are half as long
		t.Fatalf("%d attempts on the first day and %d on the second", day, later)
	}
}

// The wait of a card ends when a connection comes from its host, and when the person gives it again. A stranger who is
// named by a node has none of this.
func TestWhatEndsTheWaitOfACard(t *testing.T) {
	table, now := tableFor(t), time.Unix(1_800_000_000, 0)
	table.Introduce(Peer{ID: "friend", At: at("192.0.2.7")}, "card", now)
	try := func() bool { _, ok := table.NextCandidate(now); return ok }
	for range 8 {
		for !try() {
			now = now.Add(time.Second)
		}
	}
	for i := 0; try(); i++ { // the wait is random, and can be zero
		if i > 20 {
			t.Fatal("no wait")
		}
	}
	if table.Heard("192.0.2.8", now); try() {
		t.Fatal("another host ends the wait")
	}
	if table.Heard("192.0.2.7", now); !try() {
		t.Fatal("a connection from there does not end the wait")
	}
	for try() {
	}
	if table.Introduce(Peer{ID: "friend", At: at("192.0.2.7")}, "card", now); !try() {
		t.Fatal("the person gave it again")
	}
	table.Proven(Contact{ID: "contact", At: at("192.0.2.1"), Used: at("192.0.2.1")[0], IP: netip.MustParseAddr("192.0.2.1")}, now)
	table.IntroduceBy("contact", Peer{ID: "stranger", At: at("192.0.2.9")}, now)
	if table.FromPerson("stranger", at("192.0.2.9")[0], now) {
		t.Fatal("a node is no person")
	}
}

// BUSY makes a contact wait, but no question has failed, and a connection from there ends the wait.
func TestWaitOfABusyContact(t *testing.T) {
	table, now := tableFor(t), time.Unix(1_800_000_000, 0)
	for i := range 2 {
		host := fmt.Sprintf("192.0.2.%d", i+1)
		table.Proven(Contact{ID: host, At: at(host), Used: at(host)[0], IP: netip.MustParseAddr(host)}, now)
	}
	c := table.Get("192.0.2.1")
	table.WaitUntil(c.ID, now.Add(time.Minute))
	table.WaitUntil(c.ID, now.Add(time.Second)) // a shorter wait does not end a longer one
	if c.Due(now.Add(59*time.Second)) || !c.Due(now.Add(time.Minute)) || len(c.Fails) != 0 {
		t.Fatalf("%+v", c)
	}
	if table.Heard("192.0.2.2", now); c.Due(now) {
		t.Fatal("another host ends the wait")
	}
	if table.Heard("192.0.2.1", now); !c.Due(now) {
		t.Fatal("a connection from there does not end the wait")
	}
	if table.AtHost("192.0.2.1") != c || table.AtHost("192.0.2.3") != nil {
		t.Fatal("AtHost")
	}
	table.Proven(Contact{ID: "second", At: at("192.0.2.1"), Used: Address{Binding: "https", Address: "https://192.0.2.1:7001"}, IP: netip.MustParseAddr("192.0.2.1")}, now)
	if table.Get("second") != nil && table.AtHost("192.0.2.1") != nil {
		t.Fatal("two contacts at one host, and nobody knows which one it was")
	}
}

func TestTurnsOfReplacedTasks(t *testing.T) {
	all := map[int]bool{TaskPublish: true, TaskCopy: true, TaskCheck: true, TaskNear: true}
	var timer Timer
	want := []int{TaskPublish, TaskCopy, TaskCheck, TaskNear, TaskPublish}
	for i := range 10 {
		before := timer
		task := timer.Next(all, 4, nil)
		if i%2 == 1 { // a new node publishes in place of every second one
			timer.Replaced(before)
			continue
		}
		if task != want[i/2] {
			t.Fatalf("turn %d: %d, want %d", i, task, want[i/2])
		}
	}
	timer, odd := Timer{}, 0
	for range 10 {
		before := timer
		if timer.Next(all, 0, nil) == TaskCandidate {
			odd++
			continue
		}
		timer.Replaced(before)
	}
	if odd != 5 {
		t.Fatalf("%d of 10 actions try a candidate, want every second", odd)
	}
	rnd := rand.New(rand.NewChaCha8([32]byte{}))
	for range 1000 {
		if w := WaitNew(9, 0, rnd); w < time.Second || w > 3*time.Second {
			t.Fatal(w)
		}
	}
	if w := WaitNew(0, 10*actionBytesLo, rnd); w < 10*time.Second {
		t.Fatalf("%v after an action of ten times the limit", w)
	}
}
