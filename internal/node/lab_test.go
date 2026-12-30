package node

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// events gives the events of one kind that a node has written.
func events(s *sink, ev string) (out []obj) {
	for line := range strings.Lines(s.String()) {
		var o obj
		if json.Unmarshal([]byte(line), &o) == nil && o["ev"] == ev {
			out = append(out, o)
		}
	}
	return out
}

func number(o obj, k string) float64 { v, _ := o[k].(float64); return v }

// opened gives a node that does not run, so that a test can set its clock.
func opened(t *testing.T, cfg Config) (*Node, *sink) {
	t.Helper()
	s := &sink{}
	cfg.Out = s
	n, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.stop(); n.server.close() })
	return n, s
}

func control(t *testing.T, n *Node) string {
	t.Helper()
	addr := freePort(t)
	if err := n.Control(addr); err != nil {
		t.Fatal(err)
	}
	return "http://" + addr
}

func get(t *testing.T, url string, into any) int {
	t.Helper()
	r, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if into != nil {
		if err := json.Unmarshal(b, into); err != nil {
			t.Fatalf("%s: %v: %s", url, err, b)
		}
	}
	return r.StatusCode
}

func contacts(r *running) int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.table.Contacts()) }

// ---- MSH-028: attempts ----

// An address that a person gave follows the row "Retry of a contact" for 24 hours, and then the row for all other
// hosts, also over a restart with the same -peers.
func TestHostLimitForEntriesByHand(t *testing.T) {
	t.Parallel()
	c := config(t, 1, freePort(t))
	c.Speed = 1000 // the loop of a second looks every 1,000 s of node time
	r := start(t, c)
	time.Sleep(5500 * time.Millisecond)
	r.save()
	r.kill()
	if list := events(r.log, "attempt"); len(list) < 4 {
		t.Fatalf("%d attempts within 5,500 s to an address that a person gave, want more than 3\n%s", len(list), r.log)
	}
	run := func(c Config, older time.Duration) (*running, []obj) {
		n, _ := opened(t, c)
		n.mu.Lock()
		for _, h := range n.hands {
			h.Given = h.Given.Add(-older)
		}
		n.mu.Unlock()
		n.save()
		_ = n.hold.Close()
		r := start(t, c)
		time.Sleep(5500 * time.Millisecond)
		return r, events(r.log, "attempt")
	}
	c = config(t, 2, freePort(t))
	c.Speed = 1000
	r, list := run(c, 25*time.Hour)
	r.save()
	r.kill()
	if len(list) != 3 {
		t.Fatalf("%d attempts within 5,500 s to a host that never answered, want 3\n%s", len(list), r.log)
	}
	for i, e := range list {
		if e["by"] != "hand" || e["host"] != "127.0.0.1" || number(e, "n24") != float64(i+1) || number(e, "open") != 1 || i > 0 && number(e, "gap_s") < 600 {
			t.Fatalf("attempt %d: %v", i, e)
		}
	}
	if first := events(r.log, "first_attempt"); len(first) != 1 {
		t.Fatalf("first attempt: %v", first)
	}
	r = start(t, r.cfg)
	time.Sleep(2500 * time.Millisecond)
	r.kill()
	if list := events(r.log, "attempt"); len(list) != 0 {
		t.Fatalf("the restart has forgotten the 3 attempts, or the day: %v", list)
	}
}

func TestSearchesOfAPersonAreNamedAndLimited(t *testing.T) {
	a := start(t, config(t, 1))
	b := start(t, config(t, 2, a.cfg.Listen))
	defer b.kill()
	eventually(t, "the search reaches the node", 10*time.Second, func() bool { return finds(b, "n001").Reached })
	reached := false
	for _, e := range events(b.log, "attempt") {
		reached = reached || e["by"] == "person" && number(e, "n24") == 0
	}
	if !reached {
		t.Fatalf("no attempt by a person to a host without a limit\n%s", b.log)
	}
	a.kill()
	// The same record at a host that never answered: one attempt, and then none for 600 s.
	c, log := opened(t, config(t, 3))
	close(c.ready)
	r, err := a.self.Slot(obj{"type": "wwap.node", "mesh": c.cfg.Mesh, "at": []any{obj{"binding": "https", "address": httpsAddress(a.cfg.Listen), "pins": []any{a.self.Pin}}},
		"region": "/0", "listed": true, "roles": []any{}, "profiles": []any{}, "log_days": int64(0), "place": nil, "withdrawn": false}, c.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		c.reach(as(t.Context(), "search", "person"), r, "test")
	}
	if list := events(log, "attempt"); len(list) != 1 || list[0]["by"] != "person" || number(list[0], "n24") != 1 {
		t.Fatalf("%v", list)
	}
}

func TestBootWaitHoldsBackEverything(t *testing.T) {
	t.Parallel()
	a := start(t, config(t, 1))
	defer a.kill()
	eventually(t, "own records", 10*time.Second, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return len(a.records) == 2 })
	pack, err := a.pack()
	if err != nil {
		t.Fatal(err)
	}
	c := config(t, 2, a.cfg.Listen)
	n, log := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	go n.watch()
	go n.background()
	if err := n.takePack(pack); err != nil {
		t.Fatal(err)
	}
	go n.search(t.Context(), "n001", "", false, true)
	go n.publishSoon()
	time.Sleep(1500 * time.Millisecond)
	if list := events(log, "attempt"); len(list)+len(events(log, "action")) != 0 {
		t.Fatalf("before the first attempt is allowed: %v", list)
	}
	close(n.ready)
	close(n.begun)
	eventually(t, "attempts and actions after the wait", 10*time.Second, func() bool { return len(events(log, "attempt")) > 0 && len(events(log, "action")) > 0 })
}

func TestBootWaitAtARestart(t *testing.T) {
	t.Parallel()
	a := start(t, config(t, 1))
	defer a.kill()
	c := config(t, 2, a.cfg.Listen)
	c.BootWait = true
	b := start(t, c)
	eventually(t, "a new node begins at once", 2*time.Second, func() bool { return len(events(b.log, "first_attempt")) == 1 })
	eventually(t, "a contact", 10*time.Second, func() bool { return contacts(b) == 1 })
	b.save()
	b.kill()
	n, log := opened(t, c)
	first, seed := time.Duration(0), uint64(0)
	for ; first < 40*time.Second; seed++ { // a random time of more than 40 s, which are 2 s here
		first = mesh.FirstAttemptWait(rand.New(rand.NewPCG(seed, 1)))
	}
	n.rnd = rand.New(rand.NewPCG(seed-1, 1))
	// Use the whole start path. A slow local signature must not postpone
	// the draw, and no connection may start while signing is blocked.
	done := make(chan error, 1)
	n.signing.Lock()
	go func() { done <- n.Run() }()
	defer func() {
		n.stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	func() {
		defer n.signing.Unlock()
		eventually(t, "wait chosen before signing", 3*time.Second, func() bool { return len(events(log, "first_wait")) == 1 })
		if len(events(log, "first_attempt")) != 0 {
			t.Fatal("attempt before the node was ready")
		}
	}()
	eventually(t, "the first attempt of the restart", 5*time.Second, func() bool { return len(events(log, "first_attempt")) == 1 })
	waits := events(log, "first_wait")
	if len(waits) != 1 || waits[0]["reason"] != "machine" || number(waits[0], "wait_ms") != float64(first.Milliseconds()) {
		t.Fatalf("expected one wait of %v after restart, got %v", first, waits)
	}
	due := number(waits[0], "due_ms")
	if ms := number(events(log, "first_attempt")[0], "after_start_ms"); ms < due || ms > 62000 {
		t.Fatalf("the first attempt came after %v ms, due at %v ms", ms, due)
	}
}

// ---- MSH-028: names ----

// nameServer answers every question for an A record with 127.0.0.1, or not at all.
func nameServer(t *testing.T) (addr string, silent *atomic.Bool, asked *atomic.Int64) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	silent, asked = &atomic.Bool{}, &atomic.Int64{}
	go func() {
		b := make([]byte, 1500)
		for {
			k, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			asked.Add(1)
			i := 12
			for i < k && b[i] != 0 {
				i += int(b[i]) + 1
			}
			if i += 5; silent.Load() || i > k {
				continue
			}
			out := append([]byte{}, b[:i]...)
			copy(out[2:], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
			if binary.BigEndian.Uint16(b[i-4:]) == 1 {
				out[7] = 1
				out = append(out, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1)
			}
			_, _ = c.WriteTo(out, from)
		}
	}()
	return c.LocalAddr().String(), silent, asked
}

func TestNamesInLocators(t *testing.T) {
	t.Parallel()
	dns, silent, asked := nameServer(t)
	ca := config(t, 1)
	ca.Domain, ca.OwnName = "lab.test", true
	a := start(t, ca)
	defer a.kill()
	_, port := splitPort(ca.Listen)
	c := config(t, 2, "n001.lab.test:"+port)
	c.DNS = dns
	b := start(t, c)
	eventually(t, "a contact by its name", 10*time.Second, func() bool { return contacts(b) == 1 })
	b.mu.Lock()
	used, ip := b.table.Contacts()[0].Used.Address, b.table.Contacts()[0].IP
	b.mu.Unlock()
	if used != "https://n001.lab.test:"+port || ip.String() != "127.0.0.1" || asked.Load() == 0 {
		t.Fatalf("used %s at %s", used, ip)
	}
	b.save()
	b.kill()

	// No name server answers, 30 entries wait for one, and the contact is known only by its name.
	silent.Store(true)
	c.Peers = nil
	for i := range 30 {
		c.Peers = append(c.Peers, fmt.Sprintf("x%d.lab.test:%s", i, port))
	}
	b = start(t, c)
	defer b.kill()
	eventually(t, "the remembered contact without a name server", 3*time.Second, func() bool { return b.live() == 1 })

	// The same for a new node with one address between the names.
	d := config(t, 3, append(append([]string{}, c.Peers...), ca.Listen)...)
	d.DNS = dns
	r := start(t, d)
	defer r.kill()
	eventually(t, "a contact by its address beside 30 names", 3*time.Second, func() bool { return r.live() == 1 })
	for _, x := range []*running{b, r} {
		for _, e := range events(x.log, "attempt") {
			if number(e, "waited_for_name_ms") != 0 || e["host"] != "127.0.0.1" {
				t.Fatalf("%v", e)
			}
		}
	}
}

func TestNameOfACardWithTheAddressInTheRecord(t *testing.T) {
	at := []mesh.Address{{Binding: "https", Address: "https://192.0.2.1:7000/p"}}
	ip := mustIP("192.0.2.1")
	if a, err := listed(at, mesh.Address{Binding: "https", Address: "https://n.lab.test:7000/p"}, ip); err != nil || a != at[0] {
		t.Fatal(a, err)
	}
	for _, x := range []string{"https://n.lab.test:7001/p", "https://192.0.2.2:7000/p"} {
		if _, err := listed(at, mesh.Address{Binding: "https", Address: x}, ip); err == nil {
			t.Fatal(x)
		}
	}
}

// Without -dns a name is no address that this node can use.
func TestWithoutNameServer(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	name := mesh.Address{Binding: "https", Address: "https://n001.lab.test:7000"}
	if n.usable(name) || !n.usable(mesh.Address{Binding: "https", Address: "https://192.0.2.1:7000"}) {
		t.Fatal("usable")
	}
	if ip, open := n.locate(name); ip.IsValid() || open != nil {
		t.Fatal("a lookup without a name server")
	}
}

// ---- MSH-031, MSH-035: signatures ----

func (n *Node) own(recordType string) *wwap.Record {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, o := range n.records {
		if o.rec.Type == recordType {
			return o.rec
		}
	}
	return nil
}

// Sign a normal listing with the test key at the given time before
// its delegation ends. The listing itself has the usual 90-day period.
func recordBeforeExpiry(t *testing.T, n *Node, remaining time.Duration) *wwap.Record {
	t.Helper()
	end, ok := n.self.delegationExpiry()
	if !ok {
		t.Fatal("test key has no delegation")
	}
	r, err := n.self.Slot(n.listing("late", "/lab/topic", "title"), end.Add(-remaining))
	if err != nil {
		t.Fatal(err)
	}
	if got := end.Sub(r.Time("issued_at")); got != remaining {
		t.Fatalf("remaining %v, want %v", got, remaining)
	}
	return r
}

func TestRenewalBeforeDelegationEnds(t *testing.T) {
	c := config(t, 1)
	c.Final, c.Speed = true, 1
	n, _ := opened(t, c)
	const remaining = 10 * 24 * time.Hour
	r := recordBeforeExpiry(t, n, remaining)
	at := n.renewAt(r)
	if wait := at.Sub(r.Time("issued_at")); wait < remaining/4 || wait > remaining/2 {
		t.Fatalf("renewing after %v with only ten days left", wait)
	}
	if !at.Equal(n.renewAt(r)) {
		t.Fatal("renewal time was drawn again")
	}
}

func TestRenewalAtARandomTime(t *testing.T) {
	c := config(t, 1)
	c.Speed = 1
	n, log := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	first, listing := n.own("wwap.node"), n.own("wwap.listing")
	at := n.renewAt(first).Sub(first.Time("issued_at"))
	if day := 24 * time.Hour; at < 90*day/4 || at > 90*day/2 || at == n.renewAt(listing).Sub(listing.Time("issued_at")) {
		t.Fatalf("renewed after %v", at)
	}
	later := func(d time.Duration) string {
		n.clock.offset.Store(d.Milliseconds())
		if n.signDue() {
			if err := n.signRecords(); err != nil {
				t.Fatal(err)
			}
		}
		return n.own("wwap.node").Digest()
	}
	if later(at-time.Hour) != first.Digest() || later(at+time.Hour) == first.Digest() {
		t.Fatal("not renewed at its time")
	}
	list := events(log, "renewed")
	if e := list[len(list)-1]; len(list) < 3 || list[0]["changed"] != true || e["changed"] != false {
		t.Fatalf("%v", list)
	}
	if again, _ := opened(t, c); again.renewAt(first).Sub(first.Time("issued_at")) != at {
		t.Fatal("a restart draws again")
	}
}

func TestSecondChangeOfAddress(t *testing.T) {
	c := config(t, 1)
	c.Speed = 1
	n, log := opened(t, c)
	address := func(n *Node) string {
		if n.signDue() {
			if err := n.signRecords(); err != nil {
				t.Fatal(err)
			}
		}
		at, _ := locators(n.own("wwap.node"))
		return trimScheme(at[0].Address)
	}
	if err := n.signRecords(); err != nil || address(n) != c.Listen {
		t.Fatal(err)
	}
	n.listen = "127.0.0.1:7002"
	if a := address(n); a != n.listen {
		t.Fatalf("the first change waits: %s", a)
	}
	n.listen = "127.0.0.1:7003"
	n.clock.offset.Store(599_000)
	if a := address(n); a != "127.0.0.1:7002" {
		t.Fatalf("the second change after 599 s: %s", a)
	}
	n.save()
	c.Listen = "127.0.0.1:7003"
	again, _ := opened(t, c)
	if err := again.signRecords(); err != nil || address(again) != "127.0.0.1:7002" {
		t.Fatalf("a restart publishes it too early: %v %s", err, address(again))
	}
	n.clock.offset.Store(601_000)
	if a := address(n); a != n.listen {
		t.Fatalf("the second change after 601 s: %s", a)
	}
	if list := events(log, "renewed"); list[len(list)-1]["addr"] != n.listen {
		t.Fatalf("%v", list)
	}
}

func TestClockConfirmationSavesReadBackTimes(t *testing.T) {
	cfg := config(t, 1)
	n, _ := opened(t, cfg)
	now := n.clock.Now()
	earlier := now.Add(-time.Hour)
	n.readBack["old"] = earlier
	n.readBack["ahead"] = now.Add(2 * time.Hour)
	n.guard.Blocked = mesh.ClockJumped
	if err := n.confirmClock(); err != nil {
		t.Fatal(err)
	}
	confirmed := n.guard.Stored
	if confirmed.Before(now) || confirmed.After(n.clock.Now()) {
		t.Fatal("confirmation did not read the current time")
	}
	again, _ := opened(t, cfg)
	for _, node := range []*Node{n, again} {
		if len(node.readBack) != 2 || !node.readBack["old"].Equal(earlier) || !node.readBack["ahead"].Equal(confirmed) {
			t.Errorf("read back %v after confirmation at %v", node.readBack, confirmed)
		}
	}
}

func TestClockCorrectionFromRecentContacts(t *testing.T) {
	cfg := config(t, 1)
	cfg.Final, cfg.Speed = true, 1
	n, _ := opened(t, cfg)
	farContacts(n, 0, 1, "/0")
	now := n.guard.Stored.Add(time.Second)
	ahead := now.Add(time.Hour)
	n.observeClockLocked(ahead)
	n.readBack["observed"] = ahead
	n.observeClockLocked(now)
	if n.guard.MaySign() || !n.readBack["observed"].Equal(ahead) {
		t.Fatal("corrected a timestamp before the doubt ended")
	}
	id := n.table.Contacts()[0].ID
	n.guard.Heard(id, now, now, n.clock.Forward())
	n.observeClockLocked(now)
	if !n.guard.MaySign() || !n.guard.Stored.Equal(now) || !n.readBack["observed"].Equal(now) {
		t.Fatal("did not correct the observation when the contact confirmed the clock")
	}
}

func TestNothingIsSignedWhileBlocked(t *testing.T) {
	a := start(t, config(t, 1))
	b := start(t, config(t, 2))
	defer b.kill()
	at := mesh.Address{Binding: "https", Address: httpsAddress(a.cfg.Listen)}
	ask := func(sign bool) (*answer, error) {
		return b.askAt(t.Context(), at, nil, a.self.ID, question{sign: sign, limit: 1}, false)
	}
	eventually(t, "a signed answer", 5*time.Second, func() bool { _, err := ask(true); return err == nil })
	a.mu.Lock()
	a.guard.Blocked = mesh.ClockJumped
	a.mu.Unlock()
	before := len(events(a.log, "renewed"))
	a.forgive()
	if _, err := ask(true); wwap.CodeOf(err) != wwap.Busy {
		t.Fatalf("a question with sign: %v", err)
	}
	if _, err := ask(false); err != nil {
		t.Fatalf("a question without sign: %v", err)
	}
	if _, err := a.withdraw("x"); wwap.CodeOf(err) != wwap.NotCurrent {
		t.Fatalf("withdraw: %v", err)
	}
	a.setRegion(mesh.Region{}, "widened")
	if k := len(events(a.log, "renewed")); k != before {
		t.Fatalf("%d signatures while blocked", k-before)
	}
	var said obj
	if get(t, control(t, a.Node)+"/do?what=confirm-clock", &said); said["ok"] != true {
		t.Fatal(said)
	}
	a.forgive()
	if _, err := ask(true); err != nil || len(events(a.log, "confirmed")) != 1 {
		t.Fatalf("after the confirmation: %v", err)
	}
	a.save()
	a.kill()

	// A clock that is earlier than the stored instant: not even a new delegation is signed.
	c := a.cfg
	c.ClockFile = filepath.Join(c.Dir, "clock")
	if err := os.WriteFile(c.ClockFile, []byte(fmt.Sprintf("offset %d", -(10*24*time.Hour).Milliseconds())), 0o600); err != nil {
		t.Fatal(err)
	}
	r := start(t, c)
	defer r.kill()
	time.Sleep(1500 * time.Millisecond)
	if list := events(r.log, "renewed"); len(list) != 0 || r.status()["clock"] != mesh.ClockWentBack || !strings.Contains(r.log.String(), mesh.ClockWentBack) {
		t.Fatalf("%v\n%s", list, r.log)
	}
}

// forgive empties the limits for strangers: one address gets one signed answer in 10 s.
func (r *running) forgive() { r.server.mu.Lock(); defer r.server.mu.Unlock(); clear(r.server.rate) }

// MSH-064: a newer record of this node arrives. The confirmation of the clock is not the one that this needs.
func TestNewerOwnRecord(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	n, log := opened(t, c)
	c.Dir = t.TempDir()
	second, _ := opened(t, c)
	second.clock.offset.Store(60_000)
	for _, x := range []*Node{n, second} {
		if err := x.signRecords(); err != nil {
			t.Fatal(err)
		}
	}
	go n.watch()
	n.mu.Lock()
	n.hold.Offer(mesh.Put{Evidence: second.self.Evidence, Records: []obj{second.own("wwap.node").Obj}}, "test", n.clock.Now())
	n.mu.Unlock()
	eventually(t, "the operator is told", 3*time.Second, func() bool { return n.status()["clock"] == ownNewer })
	before := len(events(log, "renewed"))
	if err := n.confirmClock(); wwap.CodeOf(err) != wwap.NotCurrent || len(events(log, "renewed")) != before {
		t.Fatalf("%v", err)
	}
	n.save()
	again, _ := opened(t, n.cfg)
	if again.maySign() == nil {
		t.Fatal("a restart is enough to sign again")
	}
}

// ---- the control port ----

func TestHeldAndSources(t *testing.T) {
	a := start(t, config(t, 1))
	defer a.kill()
	b := start(t, config(t, 2, a.cfg.Listen))
	defer b.kill()
	url := control(t, b.Node)
	// The store can already contain several pieces of evidence before the
	// listing arrives. Wait for the two records we actually need.
	eventually(t, "the peer's node record and listing on /held", 10*time.Second, func() bool {
		if contacts(b) != 1 {
			return false
		}
		var held []heldRecord
		get(t, url+"/held", &held)
		var node, listing bool
		for _, h := range held {
			if h.Issuer != a.self.ID || h.Withdrawn || h.Revision == "" || !strings.HasPrefix(h.Digest, "shake256-512:") {
				continue
			}
			node = node || h.Type == "wwap.node" && h.Slot == ""
			listing = listing || h.Type == "wwap.listing" && h.Slot == labListing
		}
		return node && listing
	})
	var s struct {
		Peers []struct {
			Sources []string `json:"sources"`
			N       int      `json:"sources_n"`
		} `json:"peers"`
	}
	get(t, url+"/status", &s)
	if len(s.Peers) != 1 || s.Peers[0].N != 1 || s.Peers[0].Sources[0] != "hand "+a.cfg.Listen {
		t.Fatalf("%+v", s)
	}
	if get(t, url+"/do?what=nothing", nil) != http.StatusNotFound {
		t.Fatal("an unknown action")
	}
}

// The only address given to either peer is the seed's. A withdrawal signed
// after it stops must reach the reader and survive an offline restart.
func TestListingWithdrawalWithoutSeed(t *testing.T) {
	t.Run("connected", func(t *testing.T) { listingWithdrawal(t, false) })
	t.Run("reconnect", func(t *testing.T) { listingWithdrawal(t, true) })
}

func listingWithdrawal(t *testing.T, offline bool) {
	join := func(id int, peers ...string) *running {
		c := config(t, id, peers...)
		c.Final = true
		return start(t, c)
	}
	seed := join(1)
	defer func() {
		if seed != nil {
			seed.kill()
		}
	}()
	publisher := join(2, seed.cfg.Listen)
	defer publisher.kill()
	reader := join(3, seed.cfg.Listen)
	defer func() {
		if reader != nil {
			reader.kill()
		}
	}()

	hasListing := func(n *Node, withdrawal string) bool {
		for _, h := range n.held(true) {
			if h.Issuer == publisher.self.ID && h.Type == "wwap.listing" && h.Slot == labListing {
				return h.Signature == "ok" && h.Withdrawn == (withdrawal != "") &&
					(withdrawal == "" || h.Revision == withdrawal)
			}
		}
		return false
	}
	eventually(t, "peers discover each other and the active listing", 20*time.Second, func() bool {
		return finds(publisher, reader.cfg.Name).Reached && finds(reader, publisher.cfg.Name).Reached && hasListing(reader.Node, "")
	})
	seed.kill()
	seed = nil
	cfg := reader.cfg
	topic := labTopic + publisher.cfg.Name
	search := func(n *Node) []any {
		t.Helper()
		result, err := n.FindTopic(t.Context(), topic)
		if err != nil {
			t.Fatal(err)
		}
		return result["items"].([]any)
	}
	original := publisher.own("wwap.listing")
	if items := search(reader.Node); len(items) != 1 || items[0].(obj)["digest"] != original.Digest() {
		t.Fatalf("expected the original offer, got %v", items)
	}
	replay, err := wwap.Canonical(obj{"record": original.Obj, "evidence": publisher.self.EvidenceSnapshot()})
	if err != nil {
		t.Fatal(err)
	}
	if offline {
		if err := reader.save(); err != nil {
			t.Fatal(err)
		}
		reader.kill()
		reader = nil
	}
	revision, err := publisher.withdraw(labListing)
	if err != nil || revision == "" {
		t.Fatalf("withdraw: revision %q, error %v", revision, err)
	}
	if offline {
		cfg.Peers = nil // Rely on saved contacts alone.
		reader = start(t, cfg)
		eventually(t, "reader restarts", 5*time.Second, func() bool { return reader.running.Load() })
	}
	eventually(t, "reader receives the signed withdrawal", 20*time.Second, func() bool {
		if offline {
			answer, err := reader.FindTopic(t.Context(), topic)
			if err != nil {
				t.Fatal(err)
			}
			if answer["nodes_asked"] == 0 || answer["incomplete"] == true || answer["report"] == "no answer" || len(answer["items"].([]any)) != 0 {
				return false
			}
		}
		return hasListing(reader.Node, revision)
	})
	reader.kill()
	reader = nil
	reopened, _ := opened(t, cfg) // No network loop to repopulate the store.
	if !hasListing(reopened, revision) {
		t.Fatalf("lost signed withdrawal %s after restart", revision)
	}
	results, err := reopened.PutBytes(replay)
	if err != nil || len(results) != 1 || results[0].(obj)["code"] != wwap.NotCurrent {
		t.Fatalf("replayed offer: %v, %v", results, err)
	}
	if items := search(reopened); len(items) != 0 || !hasListing(reopened, revision) {
		t.Fatalf("withdrawal %s did not survive replay: %v", revision, items)
	}
}

func TestTopicListingRevisions(t *testing.T) {
	reader, _ := opened(t, config(t, 1))
	publisher, _ := opened(t, config(t, 2))
	copyOfPublisher, _ := opened(t, config(t, 2)) // Same identity and initial revision.
	now := reader.clock.Now()
	const topic = "/lab/ride"
	sign := func(n *Node, id, where, title string, withdrawn bool) *wwap.Record {
		t.Helper()
		o := n.listing(id, where, title)
		o["withdrawn"] = withdrawn
		r, err := n.self.Slot(o, now)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := sign(publisher, "ride", topic, "one", false)
	twin := sign(copyOfPublisher, "ride", topic, "other", false)
	gone := sign(publisher, "ride", topic, "withdrawn", true)
	back := sign(publisher, "ride", topic, "two", false)
	moved := sign(publisher, "ride", "/lab/elsewhere", "moved", false)
	other := sign(publisher, "taxi", topic, "taxi", false)
	check := func(want *wwap.Record, records ...*wwap.Record) {
		t.Helper()
		list := topicListings{}
		for _, r := range records {
			list.add(r, "peer", now)
		}
		items := reader.topicItems(list, topic)
		if want == nil {
			if len(items) != 0 {
				t.Fatalf("expected no result, got %v", items)
			}
		} else if len(items) != 1 || items[0].(obj)["digest"] != want.Digest() {
			t.Fatalf("expected only %s, got %v", want.Digest(), items)
		}
	}
	check(first, first, first)
	check(nil, first, gone)
	check(nil, gone, first)
	check(nil, first, twin)
	check(back, first, twin, back, gone)
	check(back, back, first)
	check(nil, moved, back)
	check(other, first, other, gone)

	// The goal counts distinct results supplied by peers. Seeing the
	// same listing at every peer cannot satisfy a request for 64.
	list := topicListings{}
	list.add(first, "own store", now)
	count := 0
	for i := range 64 {
		count += list.heard(topic, first, "peer", now)
		if count != 1 {
			t.Fatalf("%d copies of one listing counted as %d", i+1, count)
		}
	}
	for i, step := range []struct {
		record *wwap.Record
		want   int
	}{{other, 2}, {twin, 1}, {gone, 1}, {first, 1}, {back, 2}, {back, 2}, {moved, 1}} {
		count += list.heard(topic, step.record, "peer", now)
		if count != step.want {
			t.Fatalf("step %d: counted %d, want %d", i, count, step.want)
		}
	}
	newer := topicListings{}
	newer.add(back, "own store", now)
	if newer.heard(topic, first, "peer", now) != 0 || newer.heard(topic, back, "peer", now) != 1 {
		t.Fatal("a stale answer counted a listing only held locally")
	}
}

// Deliver the withdrawal after FindTopic takes its local snapshot but before
// it builds the answer. The result must respect the new mark (MSH-006/007).
func TestWithdrawalDuringTopicLookup(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	topic := labTopic + n.cfg.Name
	if result, err := n.FindTopic(t.Context(), topic); err != nil || len(result["items"].([]any)) != 1 {
		t.Fatalf("original listing: %v, %v", result, err)
	}
	list := topicListings{}
	local, _ := n.localAnswer(mesh.KeyOf("topic", topic), []string{"wwap.listing"})
	if len(local) != 1 || list.heard(topic, local[0], "peer", n.clock.Now()) != 1 || n.lostListings(list, topic) != 0 {
		t.Fatal("a matching copy at another node should count")
	}
	changed := false
	foreignTestHook = func(place string, _ []byte) {
		if place == "local/record" && !changed {
			changed = true
			if _, err := n.withdraw(labListing); err != nil {
				t.Fatal(err)
			}
		}
	}
	defer func() { foreignTestHook = nil }()
	result, err := n.FindTopic(t.Context(), topic)
	if !changed || err != nil || len(result["items"].([]any)) != 0 {
		t.Fatalf("after withdrawal during search: %v, %v", result, err)
	}
	if n.lostListings(list, topic) != 1 || n.lostListings(list, topic) != 0 {
		t.Fatal("the concurrent withdrawal should remove one result exactly once")
	}
}

func TestWithdrawnListingStaysWithdrawn(t *testing.T) {
	c := config(t, 1)
	n, _ := opened(t, c)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	var said obj
	if get(t, control(t, n)+"/do?what=withdraw&listing=lab", &said); said["ok"] != true || said["revision"] == "" {
		t.Fatal(said)
	}
	n.save()
	again, _ := opened(t, c)
	for _, x := range []*Node{n, again} {
		if err := x.signRecords(); err != nil {
			t.Fatal(err)
		}
		r := x.current(x.listing("lab", "", ""), x.clock.Now())
		if r == nil || r.Obj["withdrawn"] != true || r.Str("revision") != said["revision"] || r.Arr("topics")[0] != "/lab/n001" {
			t.Fatalf("%v", r)
		}
	}
}

func TestLeave(t *testing.T) {
	t.Parallel()
	a := start(t, config(t, 1))
	defer a.kill()
	b := start(t, config(t, 2, a.cfg.Listen))
	eventually(t, "a contact that has the records", 10*time.Second, func() bool { return contacts(b) == 1 && len(a.held(false)) >= 6 })
	var said obj
	if get(t, control(t, b.Node)+"/do?what=leave", &said); said["ok"] != true {
		t.Fatal(said)
	}
	select {
	case <-b.end:
	case <-time.After(10 * time.Second):
		t.Fatalf("the node still runs\n%s", b.log)
	}
	left := events(b.log, "left")
	if len(left) != 1 || len(left[0]["unfinished"].([]any)) != 0 || left[0]["pack"] != "" || number(left[0], "publishing_ms") > 60000 {
		t.Fatalf("%v\n%s", left, b.log)
	}
	withdrawn := 0
	for _, h := range a.held(false) {
		if h.Issuer == b.self.ID && h.Withdrawn {
			withdrawn++
		}
	}
	if withdrawn != 2 {
		t.Fatalf("the other node has %d withdrawals", withdrawn)
	}
	if c, err := net.DialTimeout("tcp4", b.cfg.Listen, time.Second); err == nil {
		c.Close()
		t.Fatal("somebody still listens")
	}
	// Whoever starts it again gets a node that can be found again.
	b = start(t, b.cfg)
	defer b.kill()
	eventually(t, "the node is back", 15*time.Second, func() bool { return finds(a, "n002").Reached })
}

func TestLeaveAlone(t *testing.T) {
	a := start(t, config(t, 1))
	eventually(t, "own records", 5*time.Second, func() bool { return a.own("wwap.listing") != nil })
	a.leave()
	<-a.end
	left := events(a.log, "left")
	if len(left) != 1 || len(left[0]["unfinished"].([]any)) != 2 {
		t.Fatalf("%v", left)
	}
	pack, err := os.ReadFile(left[0]["pack"].(string))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := opened(t, config(t, 2))
	if err := b.takePack(pack); err != nil {
		t.Fatal(err)
	}
	withdrawn := 0
	for _, h := range b.held(false) {
		if h.Issuer == a.self.ID && h.Withdrawn {
			withdrawn++
		}
	}
	if withdrawn != 2 {
		t.Fatalf("%d withdrawals in the pack", withdrawn)
	}
}

// ---- the other events ----

func TestActionsLookupsAndPlaces(t *testing.T) {
	t.Parallel()
	c := config(t, 1)
	c.Speed = 200
	a := start(t, c)
	defer a.kill()
	c = config(t, 2, a.cfg.Listen)
	c.Speed = 200
	b := start(t, c)
	c = config(t, 3, a.cfg.Listen, b.cfg.Listen)
	c.Speed = 200
	d := start(t, c)
	defer d.kill()
	eventually(t, "two contacts", 10*time.Second, func() bool { return contacts(d) == 2 })
	eventually(t, "some actions", 10*time.Second, func() bool { return len(events(d.log, "action")) > 8 })
	moved := false
	for i, e := range events(d.log, "action") {
		if i == 0 && (number(e, "task") != 0 || e["odd"] != true) || number(e, "live") < 4 && number(e, "wait_ms") < 5000 || number(e, "largest") > number(e, "bytes") {
			t.Fatalf("action %d: %v", i, e)
		}
		moved = moved || number(e, "bytes") > 0 && number(e, "largest") > 0
	}
	if !moved {
		t.Fatalf("no action has moved anything\n%s", d.log)
	}
	withinTheLimit(t, d.log)
	d.search(t.Context(), "nobody", "", false, true)
	ok := false
	for _, e := range events(d.log, "lookup") {
		if e["by"] == "person" && e["found"] == false {
			ok = strings.HasPrefix(e["words"].(string), "not found by ") && number(e, "asked") > 0 && number(e, "left") == 0
		}
	}
	if !ok {
		t.Fatalf("%v", events(d.log, "lookup"))
	}
	b.kill()
	eventually(t, "the silent contact loses its place", 25*time.Second, func() bool { return contacts(d) == 1 })
	got, lost := 0, 0
	for _, e := range events(d.log, "place") {
		switch {
		case e["change"] == "got" && e["why"] == "proven":
			got++
		case e["change"] == "lost" && e["why"] == "failed" && e["id"] == b.self.ID && number(e, "fails") >= 3 && number(e, "first_fail_ms") >= 600000:
			lost++
		}
	}
	if got < 2 || lost != 1 {
		t.Fatalf("%v", events(d.log, "place"))
	}
}

// withinTheLimit looks at every action that a node has written: above the limit it has moved only one record with its
// evidence, and then it waited longer in the same proportion (MSH-036).
func withinTheLimit(t *testing.T, log *sink) {
	t.Helper()
	for _, e := range events(log, "action") {
		limit, least := 65536., 1000.
		if number(e, "live") >= 4 {
			limit = 262144
		}
		if moved := number(e, "bytes"); moved > limit && (moved-number(e, "largest") > limit || number(e, "wait_ms") < least*moved/limit) {
			t.Errorf("an action above the limit: %v", e)
		}
	}
}

func TestNodesAreReplaced(t *testing.T) { // the event of a contact that gives way to an older one
	n, log := opened(t, config(t, 1))
	now := n.clock.Now()
	region := mesh.Region{}
	proven := func(i int, known time.Time) {
		id := wwap.RawDigest([]byte{byte(i)})
		ip := mustIP(fmt.Sprintf("192.0.2.%d", i))
		c := mesh.Contact{ID: id, IP: ip, Region: &region, Known: known, Used: mesh.Address{Binding: "https", Address: httpsAddress(ip.String() + ":1")}}
		n.places("proven", id, now, func() { n.table.Proven(c, now) })
	}
	for i := range 48 {
		proven(i+1, now)
	}
	proven(60, now.Add(-time.Hour))
	list := events(log, "place")
	last := list[len(list)-2:]
	if len(list) != 50 || last[0]["change"] != "lost" || last[0]["why"] != "replaced" || last[0]["for"] != last[1]["id"] || last[1]["change"] != "got" {
		t.Fatalf("%d events: %v", len(list), last)
	}
}

func mustIP(s string) netip.Addr { return netip.MustParseAddr(s) }
