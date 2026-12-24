package node

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/relay"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// ---- the settings ----

// Without the settings nothing of a relay is there, and connections are the same as before.
func TestRelaysOff(t *testing.T) {
	dir := t.TempDir()
	file := FileConfig{Mesh: "test-mesh", Listen: "127.0.0.1:0", MaxRecords: 1, MaxBytes: 1, QuestionsPerSecond: 1}
	ok(t, SaveConfig(dir, file))
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err != nil || bytes.Contains(b, []byte("relay")) {
		t.Fatalf("config.json of a node without relays: %s %v", b, err)
	}
	if c := file.NodeConfig(dir, false, nil); c.Relay || c.UseRelay || !c.Unlisted {
		t.Fatalf("%+v", c)
	}
	file.Relay, file.UseRelay = true, true
	ok(t, SaveConfig(dir, file))
	if read, err := LoadConfig(dir); err != nil || !read.NodeConfig(dir, false, nil).Relay || !read.NodeConfig(dir, false, nil).UseRelay {
		t.Fatalf("the settings are lost: %+v %v", read, err)
	}

	a := mesh.Address{Binding: mesh.RelayBinding, Address: "https://" + relayHost}
	for _, c := range []struct{ relay, use bool }{{false, false}, {true, false}, {false, true}} {
		cfg := config(t, 1)
		cfg.Relay, cfg.UseRelay = c.relay, c.use
		n, _ := opened(t, cfg)
		if n.usable(a) != c.use {
			t.Fatalf("%+v: an address behind a relay is usable: %v", c, !c.use)
		}
		ok(t, n.signRecords())
		if got := slices.Contains(n.own("wwap.node").Arr("roles"), any(relay.Role)); got != c.relay {
			t.Fatalf("%+v: the record offers the role: %v", c, got)
		}
		w := httptest.NewRecorder()
		n.server.http.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, relay.PathReserve, nil))
		if (w.Code != http.StatusNotFound) != c.relay {
			t.Fatalf("%+v: the path of a relay answers %d", c, w.Code)
		}
		if got := n.status(); (got["relay"] != nil) != c.relay || (got["reservations"] != nil) != c.use {
			t.Fatalf("%+v: status %v %v", c, got["relay"], got["reservations"])
		}
	}

	p := newLan()
	n, _ := p.node(t, 2, relayHost, func(*Config) {})
	l := &limited{Listener: p.listen(relayHost), n: &n.count, peaks: n.peaks, places: make(chan struct{}, 1), done: n.ctx.Done(), relay: n.cfg.Relay}
	took := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); took <- c }()
	out, err := n.client.dial(t.Context(), "tcp", relayHost)
	ok(t, err)
	defer out.Close()
	in := <-took
	defer in.Close()
	if _, wrapped := out.(*line).Conn.(*deadlineConn); wrapped {
		t.Fatal("an outgoing connection keeps other deadlines than before")
	}
	if _, wrapped := in.(*placed).Conn.(*deadlineConn); wrapped {
		t.Fatal("an incoming connection keeps other deadlines than before")
	}
}

// A node that uses no relays remembers nothing about those of others.
func TestRelaysOffRemembersNothing(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	n, _ := m.net.node(t, 4, "198.18.0.4:8443", func(*Config) {})
	m.tell(t, n)
	if len(n.ways) != 0 || n.info[m.target.self.ID] != nil {
		t.Fatalf("%v %v", n.ways, n.info)
	}
}

// ---- the way through a relay ----

func TestNodeBehindARelay(t *testing.T) {
	before := runtime.NumGoroutine()
	m := newRelayMesh(t, usesRelays)
	// The pin of the node is known before the first question, so nobody has to sign an answer.
	first, err := m.caller.askNow(as(t.Context(), "test", "person"), m.peer(), question{limit: 1})
	if err != nil || len(first.Found.Arr("signatures")) != 0 {
		t.Fatalf("%v %v", first, err)
	}
	c := m.proves(t)
	if !c.PinMatched || c.Region != nil || c.Used != m.at[0] || c.Group != mesh.Group("https", "", netip.MustParseAddrPort(relayHost).Addr()) {
		t.Fatalf("%+v", c)
	}
	a, err := m.caller.ask(as(t.Context(), "test", "person"), c.Peer(), question{limit: 1})
	if err != nil || a.used != m.at[0] {
		t.Fatalf("%v %v", a, err)
	}
	m.target.mu.Lock()
	if !m.target.reached.IsZero() {
		t.Error("a question through a relay counts as one from its host")
	}
	m.target.mu.Unlock()

	begin := time.Now()
	m.caller.Close()
	m.target.Close()
	m.relay.Close()
	if took := time.Since(begin); took > 5*time.Second {
		t.Fatalf("Close took %v", took)
	}
	if m.relay.relay.service.Stats().Reservations != 0 || len(m.target.reservations()) != 0 {
		t.Fatal("a reservation is left after Close")
	}
	eventually(t, "the goroutines end with Close", 5*time.Second, func() bool { return runtime.NumGoroutine() <= before+2 })
}

// Somebody who takes a connection to the relay and then says nothing does not hold up Close.
func TestCloseWithASilentRelayClient(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	raw, err := m.caller.client.connect(t.Context(), relayHost)
	ok(t, err)
	defer raw.Close()
	conn, err := secure(t.Context(), raw, []string{m.relay.self.Pin})
	ok(t, err)
	upgrade(t, conn, relay.PathReserve)
	gone := make(chan struct{})
	go func() { defer close(gone); _, _ = io.Copy(io.Discard, conn) }()
	m.caller.Close()
	m.target.Close()
	begin := time.Now()
	m.relay.Close()
	if took := time.Since(begin); took >= 4*time.Second {
		t.Fatalf("Close took %v", took)
	}
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection is open after Close")
	}
}

// upgrade asks for a path of a relay and reads the head of the answer.
func upgrade(t *testing.T, conn net.Conn, path string) *bufio.Reader {
	t.Helper()
	_, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: node\r\nConnection: Upgrade\r\nUpgrade: "+relay.UpgradeToken+"\r\n\r\n")
	ok(t, err)
	in := bufio.NewReader(conn)
	r, err := http.ReadResponse(in, nil)
	if err != nil || r.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%v %v", r, err)
	}
	return in
}

// Relays do not chain (MSH-056): a node behind a relay refuses to be one there, and is nobody's relay.
func TestRelaysDoNotChain(t *testing.T) {
	m := newRelayMesh(t, func(c *Config) { c.UseRelay, c.Relay = true, true })
	for _, path := range []string{relay.PathConnect, relay.PathReserve} {
		outer, prefix, err := m.caller.client.dialRelay(t.Context(), "https://"+relayHost, []string{m.relay.self.Pin})
		ok(t, err)
		circuit, err := relay.ConnectAt(t.Context(), outer, m.caller.cfg.Mesh, m.target.self.ID, prefix)
		ok(t, err)
		inner, err := secure(t.Context(), circuit, []string{m.target.self.Pin})
		ok(t, err)
		if code, err := upgrade(t, inner, path).ReadString('\n'); err != nil || strings.TrimSpace(code) != relay.CodeNotWanted {
			t.Fatalf("%s: %q %v", path, code, err)
		}
		_ = inner.Close()
	}
	m.proves(t)
	if got := m.caller.relayCandidates(); len(got) != 0 {
		t.Fatalf("a node behind a relay is a candidate for a relay: %v", got)
	}
}

// ---- keys ----

// The caller sends nothing before the relay and the node have shown the right keys, and a changed byte ends the question.
func TestKeysOnTheWay(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	const other = "192.0.2.50:8443"
	var talked, read atomic.Bool

	m.net.stand(t, other, m.caller, circuitOpen, func(net.Conn, string) { talked.Store(true) })
	if err := m.ask(t.Context(), "https://"+other, m.relay.self.Pin); !errors.Is(err, errPin) || talked.Load() {
		t.Fatalf("a relay with another key: %v, it got a request: %v", err, talked.Load())
	}

	m.net.stand(t, other, m.relay, circuitOpen, func(conn net.Conn, _ string) {
		inner := tls.Server(conn, certOf(m.relay))
		if k, _ := inner.Read(make([]byte, 1)); k > 0 {
			read.Store(true)
		}
		talked.Store(true)
	})
	if err := m.ask(t.Context(), "https://"+other, m.relay.self.Pin); !errors.Is(err, errPin) {
		t.Fatalf("a relay that answers itself: %v", err)
	}
	eventually(t, "the relay is done", 5*time.Second, talked.Load)
	if read.Load() {
		t.Fatal("the relay has read a question")
	}

	m.net.stand(t, other, m.relay, circuitOpen, func(conn net.Conn, _ string) { m.target.serveCircuit(&spoiled{Conn: conn}) })
	if err := m.ask(t.Context(), "https://"+other, m.relay.self.Pin); err == nil {
		t.Fatal("an answer with a changed byte is good")
	}

	m.net.stand(t, other, m.relay, circuitOpen, func(conn net.Conn, _ string) { m.target.serveCircuit(conn) })
	ok(t, m.ask(t.Context(), "https://"+other, m.relay.self.Pin)) // and without the change it is
}

// spoiled changes one byte of the first write.
type spoiled struct {
	net.Conn
	once sync.Once
}

func (s *spoiled) Write(b []byte) (int, error) {
	b = slices.Clone(b)
	s.once.Do(func() { b[len(b)-1] ^= 1 })
	return s.Conn.Write(b)
}

// Also the proof of a node waits for its node record: without both keys there is no connection and no attempt.
func TestNoConnectionWithoutTheKeys(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	n, _ := m.net.node(t, 4, "198.18.0.4:8443", usesRelays)
	next := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		p, found := n.table.NextCandidate(n.clock.Now())
		return found && p.ID == m.target.self.ID
	}
	n.mu.Lock()
	n.table.Introduce(m.peer(), "card one", n.clock.Now())
	n.mu.Unlock()
	if next() {
		t.Fatal("a node behind an unknown relay has its turn")
	}
	if err := n.prove(t.Context(), m.peer(), "card one"); !errors.Is(err, errNoAddress) || n.count.Dials.Load() != 0 {
		t.Fatalf("%v after %d connections", err, n.count.Dials.Load())
	}
	m.tell(t, n)
	if !next() {
		t.Fatal("its record is known, and it has no turn")
	}
	ok(t, n.prove(t.Context(), m.peer(), "card one")) // at once: the one before was no attempt

	bare := m.target.own("wwap.node")
	o := maps.Clone(bare.Obj)
	o["at"] = []any{obj{"binding": mesh.RelayBinding, "address": "https://" + relayHost, "pins": []any{}}}
	if got := waysIn(&wwap.Record{Type: "wwap.node", Obj: o}); len(got.At) != 0 {
		t.Fatalf("a relay without a key of the node behind it: %v", got)
	}
	// An entry in the extension whose address is not in at has no effect and is no error.
	extra := maps.Clone(bare.Obj)
	extra["extensions"] = obj{wwap.ExtRelayPins: []any{
		obj{"address": "https://" + relayHost, "pins": []any{m.relay.self.Pin}},
		obj{"address": "https://192.0.2.99:8443", "pins": []any{m.relay.self.Pin}},
	}}
	if got := waysIn(&wwap.Record{Type: "wwap.node", Obj: extra}); len(got.At) != 1 || got.At["https://192.0.2.99:8443"].Relay != nil {
		t.Fatalf("unused extension entry took effect: %v", got)
	}
}

// A pack brings the node record together with the name, so the node is reached at once.
func TestPackOfANodeBehindARelay(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	pack, err := m.target.Pack()
	ok(t, err)
	n, _ := m.net.node(t, 4, "198.18.0.4:8443", usesRelays)
	ok(t, n.Take(pack))
	eventually(t, "the node of the pack is a contact", 10*time.Second, func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.table.Get(m.target.self.ID) != nil
	})
}

// ---- limits ----

// One of the 8 places is held until the node behind the relay has shown its key, and the dial ends with its question
// and with Close.
func TestTheDialEndsWithItsQuestion(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	const other = "192.0.2.50:8443"
	waiting := m.net.silentRelay(t, other, m.relay)
	places := func() int { return len(m.caller.client.places) }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.ask(ctx, "https://"+other, m.relay.self.Pin) }()
	eventually(t, "the circuit is open", 5*time.Second, func() bool { return waiting.Load() == 1 })
	if places() != 1 {
		t.Fatalf("%d places are held", places())
	}
	cancel()
	if err := <-done; err == nil || places() != 0 {
		t.Fatalf("%v with %d places", err, places())
	}
	eventually(t, "the connection ends with the question", 3*time.Second, func() bool { return waiting.Load() == 0 })

	m.caller.startTask(func() { done <- m.ask(m.caller.ctx, "https://"+other, m.relay.self.Pin) })
	eventually(t, "the circuit is open", 5*time.Second, func() bool { return waiting.Load() == 1 })
	begin := time.Now()
	m.caller.Close()
	if took := time.Since(begin); took > 5*time.Second || <-done == nil {
		t.Fatalf("Close took %v", took)
	}
	eventually(t, "the connection ends with Close", 5*time.Second, func() bool { return waiting.Load() == 0 })
}

// The connection of a target to its relay holds a place until the relay has answered.
func TestPlaceForAReservation(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	all := m.target.relayCandidates()
	if len(all) != 1 || all[0].Address != "https://"+relayHost {
		t.Fatalf("%v", all)
	}
	conn, proved, err := all[0].Dial(t.Context())
	ok(t, err)
	defer conn.Close()
	if got := len(m.target.client.places); got != 1 {
		t.Fatalf("%d places", got)
	}
	if proved(); len(m.target.client.places) != 0 {
		t.Fatal("the place is not free again")
	}
}

// A question stops at the limit of its action, and the next action goes on (MSH-036).
func TestLimitInTheMiddleOfARelayedAnswer(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	to := &route{m.at[0], m.target.self.ID, way{[]string{m.relay.self.Pin}, []string{m.target.self.Pin}}}
	ask := func(l *load, room int64) (*reply, error) {
		return m.caller.client.do(withPurpose(t.Context(), purpose{relay: to, load: l, room: room}), http.MethodPost, m.at[0].Address, "/wwap/v1/mesh/find", nil, []byte("{}"), 0)
	}
	small := newLoad(1)
	if _, err := ask(small, 1); !errors.Is(err, errLimit) || small.bytes.Load() <= 1 {
		t.Fatalf("%v after %d bytes", err, small.bytes.Load())
	}
	if r, err := ask(newLoad(65536), 0); err != nil || r.status != http.StatusBadRequest {
		t.Fatalf("%v %v", r, err)
	}
}

// Others decide how often an own relay calls, so these connections add nothing to the list of attempts.
func TestCircuitsAreNoAttempts(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	count := func() int {
		m.target.mu.Lock()
		defer m.target.mu.Unlock()
		if h := m.target.hosts[hostOf(relayHost)]; h != nil {
			return len(h.At)
		}
		return 0
	}
	before := count()
	for range 5 {
		ok(t, m.ask(t.Context(), "https://"+relayHost, m.relay.self.Pin))
	}
	if got := count(); got != before || before != 1 { // the proof of the relay
		t.Fatalf("%d attempts, and %d before", got, before)
	}
}

// New connections to a relay pass the limit of the node for one address (MSH-023).
func TestRelayHasALimitForEachAddress(t *testing.T) {
	cfg := config(t, 1)
	cfg.Relay = true
	n, _ := opened(t, cfg)
	try := func(token string) int {
		r := httptest.NewRequest(http.MethodGet, relay.PathReserve, nil)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", token)
		w := httptest.NewRecorder()
		n.server.http.Handler.ServeHTTP(w, r)
		return w.Code
	}
	if got := try("other"); got != http.StatusBadRequest {
		t.Fatalf("a request for something else: %d", got)
	}
	for range relayRate * burstSeconds { // the recorder cannot give its connection away, so none is answered
		try(relay.UpgradeToken)
	}
	if got := n.count.Busy.Load(); got != 0 {
		t.Fatalf("%d connections within the limit are refused", got)
	}
	try(relay.UpgradeToken)
	if got := n.count.Busy.Load(); got != 1 {
		t.Fatal("one connection above the limit is not refused")
	}
}

// Many known nodes have relays. A contact gets its place, and nobody that is unknown takes one.
func TestWaysHaveALimit(t *testing.T) {
	cfg := config(t, 1)
	cfg.UseRelay, cfg.Final, cfg.Intake = true, true, ""
	n, _ := opened(t, cfg)
	n.mu.Lock()
	defer n.mu.Unlock()
	now, a := n.clock.Now(), mesh.Address{Binding: mesh.RelayBinding, Address: "https://" + relayHost}
	record := func(id, revision string, relays ...any) *wwap.Record {
		at, pins := []any{}, []any{}
		for _, x := range relays {
			at = append(at, obj{"binding": a.Binding, "address": x, "pins": []any{"of the node"}})
			pins = append(pins, obj{"address": x, "pins": []any{"of the relay"}})
		}
		return &wwap.Record{Type: "wwap.node", Obj: obj{"type": "wwap.node", "issuer": id, "mesh": cfg.Mesh, "revision": revision, "at": at, "extensions": obj{wwap.ExtRelayPins: pins}}}
	}
	n.rememberWays(record("nobody", "1", a.Address))
	if len(n.ways) != 0 {
		t.Fatal("an unknown node has an entry")
	}
	for i := range waysMost {
		id := fmt.Sprint("candidate ", i)
		if !n.table.Introduce(mesh.Peer{ID: id, At: []mesh.Address{a}}, fmt.Sprint("card ", i/200), now) {
			t.Fatal(id)
		}
		n.rememberWays(record(id, "1", a.Address))
	}
	if len(n.ways) != waysMost {
		t.Fatalf("%d entries", len(n.ways))
	}
	if !n.table.Proven(mesh.Contact{ID: "contact", At: []mesh.Address{a}, Used: a, IP: netip.MustParseAddr("192.0.2.1"), PinMatched: true}, now) {
		t.Fatal("no contact")
	}
	n.rememberWays(record("contact", "2", a.Address))
	if n.ways["contact"].route(a, "contact") == nil || len(n.ways) > waysMost {
		t.Fatalf("a contact has no entry among %d", len(n.ways))
	}
	n.rememberWays(record("contact", "1"))
	if n.ways["contact"].route(a, "contact") == nil {
		t.Fatal("an older record took the entry away")
	}
	if n.rememberWays(record("contact", "3")); n.ways["contact"].route(a, "contact") != nil {
		t.Fatal("the newest record names no relay, and the entry is still there")
	}
}

// ---- what counts as a failure ----

// A limit of the relay is no failure of the node behind it. That the relay does not reach the node is one.
func TestAnswersOfTheRelayForAContact(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	p := m.proves(t).Peer()
	ctx := as(t.Context(), "test", "timer")
	m.net.stand(t, relayHost, m.relay, relay.CodeBusy+"\n", func(net.Conn, string) {})
	_, err := m.caller.askNow(ctx, p, question{limit: 1})
	if _, busy := isBusy(err); !busy || len(contactOf(t, m.caller, m.target).Fails) != 0 {
		t.Fatalf("BUSY: %v, %v", err, contactOf(t, m.caller, m.target).Fails)
	}
	m.net.stand(t, relayHost, m.relay, relay.CodeNotReachable+"\n", func(net.Conn, string) {})
	if _, err := m.caller.askNow(ctx, p, question{limit: 1}); err == nil || len(contactOf(t, m.caller, m.target).Fails) != 1 {
		t.Fatalf("NOT_REACHABLE: %v, %v", err, contactOf(t, m.caller, m.target).Fails)
	}
}

// A contact whose record names other relays now has failed, although nothing was sent. So it leaves, and its record
// brings it back.
func TestContactWhoseRelayIsGone(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	p, dials := m.proves(t).Peer(), m.caller.count.Dials.Load()
	o := maps.Clone(m.target.own("wwap.node").Obj)
	pin, elsewhere := m.relay.self.Pin, "https://192.0.2.77:8443"
	o["at"] = []any{obj{"binding": mesh.RelayBinding, "address": elsewhere, "pins": []any{m.target.self.Pin}}}
	o["extensions"] = obj{wwap.ExtRelayPins: []any{obj{"address": elsewhere, "pins": []any{pin}}}}
	r, err := m.target.signSlot(o, true)
	ok(t, err)
	m.caller.mu.Lock()
	m.caller.nameIssuer(r, nil, "198.18.0.0/16", m.caller.clock.Now())
	m.caller.mu.Unlock()
	if _, err := m.caller.askNow(as(t.Context(), "test", "timer"), p, question{limit: 1}); !errors.Is(err, errPin) {
		t.Fatal(err)
	}
	if got := contactOf(t, m.caller, m.target); len(got.Fails) != 1 || m.caller.count.Dials.Load() != dials {
		t.Fatalf("%d failures, %d connections", len(got.Fails), m.caller.count.Dials.Load()-dials)
	}
}

// A contact that gets an address of its own is asked there, and the relay is free again.
func TestDirectAddressComesFirst(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	p := m.proves(t).Peer()
	m.net.serve(t, m.target)
	addresses(m.target, "https://"+m.target.cfg.Listen)
	ok(t, m.target.signRecords())
	if at := m.tell(t, m.caller); len(at) != 2 {
		t.Fatalf("%v", at)
	}
	a, err := m.caller.askNow(as(t.Context(), "test", "timer"), p, question{limit: 1})
	if err != nil || a.used.Binding != "https" || contactOf(t, m.caller, m.target).Used.Binding != "https" {
		t.Fatalf("%v %v", a, err)
	}
}

// ---- offers through a relay ----

// strangers gives a put with the node records of nodes that nobody knows.
func strangers(t *testing.T, count int) []byte {
	t.Helper()
	records, evidence := []any{}, emptyEvidence()
	for i := range count {
		cfg := config(t, 100+i)
		cfg.Speed = 1 // the clock of the target, or the records come from the future
		n, _ := opened(t, cfg)
		ok(t, n.signRecords())
		records = append(records, n.own("wwap.node").Obj)
		for k, list := range n.self.EvidenceSnapshot() {
			evidence[k] = append(evidence[k].([]any), list.([]any)...)
		}
	}
	b, err := wwap.Canonical(obj{"records": records, "objects": []any{}, "evidence": evidence, "receipt": false})
	ok(t, err)
	return b
}

func (m *relayMesh) offers(t *testing.T, count int) (results []any) {
	t.Helper()
	r, err := m.send(t.Context(), "https://"+relayHost, m.relay.self.Pin, "/wwap/v1/mesh/put", strangers(t, count))
	ok(t, err)
	var body obj
	if err := json.Unmarshal(r.body, &body); err != nil || r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	results, _ = body["results"].([]any)
	if len(results) != count {
		t.Fatalf("%s", r.body)
	}
	return results
}

// Everything that comes through one relay stands in the address group of the relay: a stranger there has two places
// for candidates (MSH-028) and one share of the signature checks (MSH-023), and is not the relay.
func TestOffersThroughARelay(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	count := func() int { m.target.mu.Lock(); defer m.target.mu.Unlock(); return m.target.table.Candidates() }
	before := count()
	for _, x := range m.offers(t, 5) {
		if x.(obj)["status"] != "kept" {
			t.Fatalf("%v", x)
		}
	}
	if got := count() - before; got != 2 {
		t.Fatalf("one sender behind a relay has %d places for candidates", got)
	}
}

func TestChecksForOffersThroughARelay(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	m.target.mu.Lock()
	m.target.hold.Limits.Checks = 2 // for one address group
	m.target.mu.Unlock()
	if results := m.offers(t, 6); !slices.ContainsFunc(results, func(x any) bool { return x.(obj)["code"] == wwap.Busy }) {
		t.Fatalf("%v", results)
	}
}

// A copy at a node behind a relay adds no address group (MSH-035).
func TestCopyBehindARelayHasNoGroup(t *testing.T) {
	at := &reply{ip: netip.MustParseAddr("192.0.2.1")}
	if groupOf(mesh.Address{Binding: mesh.RelayBinding, Address: "https://" + relayHost}, at) != "" || groupOf(handAddress(relayHost), at) != "192.0.0.0/16" {
		t.Fatal("wrong group")
	}
}

// Two address groups and two nodes behind relays are not yet three groups (MSH-027).
func TestStateWithRelays(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	n.mu.Lock()
	defer n.mu.Unlock()
	n.table.Now = true
	now := n.clock.Now()
	for i, c := range []struct{ binding, ip string }{{"https", "198.51.100.1"}, {"https", "203.0.113.1"}, {mesh.RelayBinding, "192.0.2.1"}, {mesh.RelayBinding, "198.18.0.1"}} {
		a := mesh.Address{Binding: c.binding, Address: "https://" + c.ip}
		if !n.table.Proven(mesh.Contact{ID: fmt.Sprint(i), At: []mesh.Address{a}, Used: a, IP: netip.MustParseAddr(c.ip), PinMatched: true, Sources: []string{fmt.Sprint(i % 2)}}, now) {
			t.Fatal(c)
		}
	}
	if state, why := n.state(now); state != mesh.StateLinked || !slices.Contains(why, mesh.FewNetworks) {
		t.Fatalf("%s %v", state, why)
	}
}

// ---- the own node record ----

func TestRecordOfANodeBehindRelays(t *testing.T) {
	p := newLan()
	r := p.relayAt(t, 1, relayHost, 1)
	n, _ := p.home(t, 2, "198.51.100.2:8443", usesRelays, r)
	ok(t, n.signRecords())
	if o := n.own("wwap.node").Obj; o["listed"] != false || len(o["at"].([]any)) != 0 || o["extensions"] != nil {
		t.Fatalf("before the first reservation: %v", o)
	}
	ok(t, n.startRelay())
	eventually(t, "a record with a relay", 15*time.Second, func() bool { return len(relaysOf(n)) == 1 })
	b, err := wwap.Canonical(n.own("wwap.node").Obj)
	ok(t, err)
	rec, err := wwap.ParseRecord(b, "wwap.node")
	ok(t, err)
	at := []any{obj{"binding": mesh.RelayBinding, "address": "https://" + relayHost, "pins": []any{n.self.Pin}}}
	pins := obj{wwap.ExtRelayPins: []any{obj{"address": "https://" + relayHost, "pins": []any{r.self.Pin}}}}
	if !wwap.Equal(rec.Obj["at"], at) || !wwap.Equal(rec.Obj["extensions"], pins) || len(rec.Arr("critical_extensions")) != 0 || rec.Obj["listed"] != true {
		t.Fatalf("%s", b)
	}

	var own []string
	for i := range mostAt - 1 {
		own = append(own, fmt.Sprintf("https://198.51.100.%d", i+10))
	}
	addresses(n, own...)
	ok(t, n.signRecords())
	if got := n.own("wwap.node"); len(got.Arr("at")) != mostAt || len(relaysOf(n)) != 1 {
		t.Fatalf("%v", got.Obj["at"])
	}
	addresses(n, append(own, "https://198.51.100.99")...)
	ok(t, n.signRecords())
	if got := n.own("wwap.node"); len(got.Arr("at")) != mostAt || got.Obj["extensions"] != nil {
		t.Fatalf("%v", got.Obj)
	}

	addresses(n)
	ok(t, n.signRecords())
	o := maps.Clone(n.own("wwap.node").Obj)
	if o["extensions"] == nil {
		t.Fatal("no relay in the record")
	}
	withdrawNode(o)
	gone, err := n.signSlot(o, true)
	ok(t, err)
	if gone.Obj["extensions"] != nil || gone.Obj["critical_extensions"] != nil {
		t.Fatalf("a withdrawal with relays: %v", gone.Obj)
	}
}

// The first relay is named at once. What changes later waits 60 s and becomes one revision, and a lost relay leaves the
// record. Others then come through the one that is left.
func TestChangesOfTheRelaysJoin(t *testing.T) {
	const second = "198.18.0.1:8443"
	fast := func(c *Config) { c.UseRelay, c.Speed = true, 10 }
	m := &relayMesh{net: newLan()}
	one, two := m.net.relayAt(t, 1, relayHost, 10), m.net.relayAt(t, 4, second, 10)
	m.target, m.log = m.net.home(t, 2, "198.51.100.2:8443", fast, one, two)
	m.caller, _ = m.net.node(t, 3, "203.0.113.3:8443", fast)
	ok(t, m.target.startRelay())
	eventually(t, "a record with both relays", 25*time.Second, func() bool { return len(relaysOf(m.target)) == 2 })
	if got := signedNodes(m.log); got > 2 {
		t.Fatalf("%d revisions for two reservations", got)
	}
	eventually(t, "no change waits", 15*time.Second, func() bool {
		m.target.mu.Lock()
		defer m.target.mu.Unlock()
		return !m.target.relay.waiting
	})
	two.Close()
	eventually(t, "the loss is noticed", 15*time.Second, func() bool { return len(m.target.reservations()) == 1 })
	signed := signedNodes(m.log)
	for range 5 {
		m.target.relayChanged()
	}
	m.target.mu.Lock()
	waiting := m.target.relay.waiting
	m.target.mu.Unlock()
	if got := relaysOf(m.target); !waiting || len(got) != 2 {
		t.Fatalf("the change did not wait: waiting=%v relays=%v", waiting, got)
	}
	eventually(t, "a record with one relay", 25*time.Second, func() bool { return slices.Equal(relaysOf(m.target), []string{"https://" + relayHost}) })
	if got := signedNodes(m.log) - signed; got != 1 {
		t.Fatalf("%d revisions for one change", got)
	}
	m.at = m.tell(t, m.caller)
	m.proves(t)
	said := map[any]int{}
	for _, o := range events(m.log, "relay") {
		said[o["action"]]++
	}
	if said["reserved"] != 2 || said["ended"] != 1 {
		t.Fatalf("%v", said)
	}
}

// After a start a node without an address of its own waits up to 60 s for a relay before it signs.
func TestStartWaitsForARelay(t *testing.T) {
	p := newLan()
	n, _ := p.home(t, 2, "198.51.100.2:8443", func(c *Config) { c.UseRelay, c.Speed = true, 20 })
	n.running.Store(true)
	ok(t, n.signRecords())
	if n.own("wwap.node") != nil || n.signDue() {
		t.Fatal("the node did not wait")
	}
	eventually(t, "the wait is over", 10*time.Second, n.signDue)
	ok(t, n.signRecords())
	if o := n.own("wwap.node"); o == nil || o.Obj["listed"] != false {
		t.Fatalf("without a relay: %v", o)
	}
}

// ---- signatures ----

// twoKeys gives an identity with two keys that both have to sign, and one of them.
func twoKeys(t *testing.T) (*wwap.Record, *signer) {
	t.Helper()
	one, err := newSigner("ml-dsa-65", []byte("the first of two keys"), "one")
	ok(t, err)
	two, err := newSigner("ml-dsa-65", []byte("the second of two keys"), "two")
	ok(t, err)
	if one.keyID > two.keyID {
		one, two = two, one
	}
	o := obj{"type": "wwap.identity", "version": int64(1), "sequence": "0", "identity": nil, "previous": nil, "keys": []any{one.key(), two.key()}, "threshold": int64(2),
		"next": nil, "nonce": hex.EncodeToString(derive([]byte("two keys"), "nonce", 16)), "issued_at": wwap.FormatInstant(Epoch)}
	p, err := wwap.SignedBytes("wwap.identity/1", o)
	ok(t, err)
	list := []any{}
	for _, s := range []*signer{one, two} {
		sig, err := s.sign(p)
		ok(t, err)
		list = append(list, obj{"suite": s.suite, "key_id": s.keyID, "value": base64.RawURLEncoding.EncodeToString(sig)})
	}
	o["signatures"] = list
	r, err := wwap.CheckRecord(o, "wwap.identity")
	ok(t, err)
	return r, one
}

func TestSignaturesOfReservations(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	other, _ := opened(t, config(t, 2))
	until := relay.GrantExpiry(n.clock.Now())
	payload := relay.SignedPayload(n.cfg.Mesh, n.self.ID, other.self.ID, until)
	good, err := other.relaySign(payload)
	ok(t, err)
	evidence, err := wwap.Canonical(other.self.EvidenceSnapshot())
	ok(t, err)
	if n.relayVerify(other.self.ID, payload, good, nil) == nil {
		t.Fatal("a signature of an unknown node is good")
	}
	ok(t, n.relayVerify(other.self.ID, payload, good, evidence)) // the node sends what the relay does not know
	if n.relayVerify(other.self.ID, payload, append([]byte{good[0] ^ 1}, good[1:]...), evidence) == nil {
		t.Fatal("a changed signature is good")
	}
	if n.relayVerify(n.self.ID, payload, good, evidence) == nil {
		t.Fatal("the signature of somebody else is good")
	}

	both, one := twoKeys(t)
	alone, err := one.sign(payload)
	ok(t, err)
	evidence, err = wwap.Canonical(obj{"identity_records": []any{both.Obj}, "delegations": []any{}, "revocations": []any{}})
	ok(t, err)
	if err := n.relayVerify(both.Digest(), payload, alone, evidence); wwap.CodeOf(err) != wwap.SignatureInvalid {
		t.Fatalf("one signature for an identity that needs two: %v", err)
	}

	for range cap(n.server.check) {
		n.server.check <- struct{}{}
	}
	time.AfterFunc(200*time.Millisecond, n.stop)
	if err := n.relayVerify(other.self.ID, payload, good, evidence); !errors.Is(err, context.Canceled) {
		t.Fatalf("without one of the two places: %v", err)
	}
}

// The lines of a node with the keys that init makes fit into the limits of a relay.
func TestLinesWithTheKeysOfARealNode(t *testing.T) {
	n := testRealNode(t)
	until := relay.GrantExpiry(n.clock.Now())
	sig, err := n.relaySign(relay.SignedPayload(n.cfg.Mesh, n.self.ID, n.self.ID, until))
	ok(t, err)
	line, err := json.Marshal(obj{"op": "reserve", "mesh": n.cfg.Mesh, "relay": n.self.ID, "target": n.self.ID, "expires_at": wwap.FormatInstant(until), "signature": base64.RawURLEncoding.EncodeToString(sig)})
	ok(t, err)
	evidence, err := wwap.Canonical(n.self.EvidenceSnapshot())
	ok(t, err)
	if len(line) >= relay.MaxLine || len(evidence) >= relay.MaxEvidence {
		t.Fatalf("a line of %d and evidence of %d bytes", len(line), len(evidence))
	}
}

func TestWithdrawnRelayIsNoCandidate(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	if len(m.target.relayCandidates()) != 1 {
		t.Fatal("the relay is no candidate")
	}
	o := maps.Clone(m.relay.own("wwap.node").Obj)
	withdrawNode(o)
	r, err := m.relay.signSlot(o, true)
	ok(t, err)
	m.target.mu.Lock()
	got := m.target.hold.Offer(mesh.Put{Records: []obj{r.Obj}, Evidence: m.relay.self.EvidenceSnapshot()}, "192.0.0.0/16", m.target.clock.Now())
	m.target.mu.Unlock()
	if len(got) != 1 || got[0].Status != "kept" {
		t.Fatalf("%+v", got)
	}
	if len(m.target.relayCandidates()) != 0 {
		t.Fatal("a withdrawn relay is a candidate")
	}
}

// ---- addresses, times and the operator ----

// The path of the address belongs to the relay, and the node behind it does not see it.
func TestRelayWithAPath(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	const other = "192.0.2.50:8443"
	var path atomic.Value
	m.net.stand(t, other, m.relay, circuitOpen, func(conn net.Conn, asked string) {
		path.Store(asked)
		m.target.serveCircuit(conn)
	})
	ok(t, m.ask(t.Context(), "https://"+other+"/some/path", m.relay.self.Pin))
	if got := path.Load(); got != "/some/path"+relay.PathConnect {
		t.Fatalf("the relay was asked for %v", got)
	}
}

// timesConn notes the deadlines that reach the network.
type timesConn struct {
	net.Conn
	read, write time.Time
}

func (c *timesConn) SetDeadline(t time.Time) error      { c.read, c.write = t, t; return nil }
func (c *timesConn) SetReadDeadline(t time.Time) error  { c.read = t; return nil }
func (c *timesConn) SetWriteDeadline(t time.Time) error { c.write = t; return nil }
func (c *timesConn) Read([]byte) (int, error)           { return 0, io.EOF }
func (c *timesConn) Write(b []byte) (int, error)        { return len(b), nil }

// A deadline that the relay has set holds while bytes flow, or a circuit would end after 60 s without a byte in one direction.
func TestDeadlinesOfARelay(t *testing.T) {
	far := time.Now().Add(time.Hour)
	for _, kept := range []bool{true, false} {
		low := &timesConn{}
		var conn net.Conn = low
		if kept {
			conn = &deadlineConn{Conn: low}
		}
		c := counted{conn, &Counters{}}
		_ = c.SetDeadline(far)
		_, _ = c.Read(nil)
		_, _ = c.Write(nil)
		if low.read.Equal(far) != kept || low.write.Equal(far) != kept {
			t.Fatalf("kept %v: %v %v", kept, low.read, low.write)
		}
		_ = c.SetDeadline(time.Time{})
		_, _ = c.Read(nil)
		_, _ = c.Write(nil)
		if low.read.IsZero() || low.write.IsZero() {
			t.Fatalf("kept %v: a silent connection has no end", kept)
		}
	}
}

// When the network is back, a node looks for relays at once and not at its next turn.
func TestNetworkReturnsForRelays(t *testing.T) {
	cfg := config(t, 1)
	cfg.UseRelay, cfg.Speed = true, 1
	n, _ := opened(t, cfg)
	var looks atomic.Int32
	ok(t, n.relay.target.SwitchOn(relay.TargetConfig{Mesh: n.cfg.Mesh, ID: n.self.ID, Clock: n.clock, Start: n.startTask,
		Candidates: func() []relay.Candidate { looks.Add(1); return nil }}))
	t.Cleanup(n.relay.target.SwitchOff)
	eventually(t, "the first look", 5*time.Second, func() bool { return looks.Load() == 1 })
	n.networkReturned()
	eventually(t, "a look after the network is back", 5*time.Second, func() bool { return looks.Load() == 2 })
}

func TestOperatorSeesRelays(t *testing.T) {
	m := newRelayMesh(t, usesRelays)
	list, _ := m.target.status()["reservations"].([]obj)
	if len(list) != 1 || list[0]["address"] != "https://"+relayHost || list[0]["until"] == "" {
		t.Fatalf("%v", list)
	}
	if got := m.relay.status()["relay"].(obj); got["reservations"] != 1 || got["circuits"] != 0 {
		t.Fatalf("%v", got)
	}
	m.proves(t)
	if peers := m.caller.status()["peers"].([]obj); len(peers) != 1 || peers[0]["transport"] != mesh.RelayBinding {
		t.Fatalf("%v", peers)
	}
	card, err := m.target.Card()
	if err != nil || !bytes.Contains(card, []byte(m.target.self.ID)) || !bytes.Contains(card, []byte(mesh.RelayBinding)) {
		t.Fatalf("%s %v", card, err)
	}

	log := &sink{}
	n, _ := opened(t, config(t, 5))
	n.cfg.Real, n.cfg.Out = true, log
	for _, action := range []string{"reserved", "ended", "refused", "circuit", "reserve"} {
		n.relayLog(relay.Event{Action: action, Code: relay.CodeBusy, Relay: "https://" + relayHost})
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[2], relay.CodeBusy) || strings.Count(log.String(), relayHost) != 3 {
		t.Fatalf("%q", lines)
	}
}

// A node that init made, with use_relay in its config.json, starts, finds a relay and is reached there.
func TestRealNodeBehindARelay(t *testing.T) {
	p := newLan()
	r := p.relayAt(t, 1, relayHost, 1)
	dir, err := os.MkdirTemp("", "n") // the path of the control socket has to be short
	ok(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	_, err = InitDir(dir, "slh-dsa-shake-128s", time.Now().UTC(), FileConfig{Mesh: r.cfg.Mesh, Listen: "127.0.0.1:0", MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate, UseRelay: true}, nil)
	ok(t, err)
	log := &sink{}
	n, err := OpenReal(dir, true, log)
	ok(t, err)
	t.Cleanup(n.Close)
	n.client.connect = p.connect(n.client)
	card, err := r.Card()
	ok(t, err)
	ok(t, n.Join(card))
	ended := make(chan error, 1)
	go func() { ended <- n.Run() }()
	eventually(t, "the relay is a candidate", 30*time.Second, func() bool { return len(n.relayCandidates()) == 1 })
	n.relay.target.NetworkReturned() // it looks for relays every 30 s
	eventually(t, "a record with the relay", 60*time.Second, func() bool { return len(relaysOf(n)) == 1 })
	all := log.String()
	if first := strings.Index(all, `"action":"reserved"`); first < 0 || strings.Contains(all[:first], `"ev":"signed"`) || n.own("wwap.node").Obj["listed"] != true {
		t.Fatalf("a record was signed before the relay was known: %s", all)
	}
	m := &relayMesh{net: p, relay: r, target: n, log: log}
	m.caller, _ = p.node(t, 3, "203.0.113.3:8443", func(c *Config) { c.UseRelay, c.Speed = true, 1 })
	m.at = m.tell(t, m.caller)
	m.proves(t)
	n.Close()
	ok(t, <-ended)
}

// A node with relays whose record cannot be signed still closes within 10 s.
func TestCloseWhenRelayRecordCannotBeSigned(t *testing.T) {
	p := newLan()
	r := p.relayAt(t, 1, relayHost, 1)
	n, _ := p.home(t, 2, "198.51.100.2:8443", func(c *Config) { c.UseRelay, c.Relay = true, true }, r)
	n.mu.Lock()
	n.guard.Blocked = "CLOCK_BACK"
	n.mu.Unlock()
	ok(t, n.startRelay())
	if n.signRecords() == nil {
		t.Fatal("signRecords succeeded while blocked")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.Close()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return within 10 s")
	}
}

// Closing a node while Run is still starting returns nil, not a relay start error.
func TestRunClosedWhileStarting(t *testing.T) {
	for _, before := range []bool{true, false} {
		cfg := config(t, 1)
		cfg.UseRelay, cfg.Relay, cfg.Speed = true, true, 1
		n, _ := opened(t, cfg)
		if before {
			n.Close()
			if err := n.Run(); err != nil {
				t.Fatalf("closed before Run: %v", err)
			}
			continue
		}
		ended := make(chan error, 1)
		go func() { ended <- n.Run() }()
		n.Close()
		select {
		case err := <-ended:
			if err != nil {
				t.Fatalf("closed during Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Run did not return within 10 s")
		}
	}
}
