package node

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/relay"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	relayJoin = 60 * time.Second // changes of the reservations within this time become one revision
	relayRate = 2                // new relay connections from one address in a second
	mostAt    = 8                // addresses in a node record (MSH-008)
)

// relayNode is the node as a relay for others, and as a node behind relays.
type relayNode struct {
	service  relay.Relay
	target   relay.Target
	circuits chan net.Conn // from the relays to the server of this node

	// Guarded by mu of the node.
	waiting bool // a change of the reservations waits for its revision
	named   bool // the own record names a relay
	had     bool // it has named one
}

func (n *Node) isClosing() bool {
	n.closeMu.Lock()
	defer n.closeMu.Unlock()
	return n.closing
}

func (n *Node) startRelay() error {
	if n.isClosing() {
		return nil
	}
	if n.cfg.Relay {
		if err := n.relay.service.SwitchOn(relay.Config{Mesh: n.cfg.Mesh, ID: n.self.ID, Clock: n.clock, Sign: n.relaySign, Verify: n.relayVerify, Log: n.relayLog}); err != nil {
			return fmt.Errorf("the relay cannot start: %w", err)
		}
		if n.isClosing() {
			n.relay.service.SwitchOff()
			return nil
		}
		if n.cfg.Real && len(n.cfg.Addresses) == 0 {
			n.log("warning", obj{"msg": "relay is switched on, but this node has no address of its own. Nobody can use it as a relay."})
		}
	}
	if !n.cfg.UseRelay {
		return nil
	}
	n.mu.Lock()
	n.relay.had = slices.ContainsFunc(n.records, func(o *own) bool { return !o.foreign && o.rec.Map("extensions")[wwap.ExtRelayPins] != nil })
	n.mu.Unlock()
	cl := &circuits{next: n.relay.circuits, stop: make(chan struct{}), done: n.ctx.Done()}
	n.server.mu.Lock()
	n.server.at["relay"] = cl
	n.server.mu.Unlock()
	if !n.startTask(func() { _ = n.server.http.ServeTLS(cl, "", "") }) {
		_ = cl.Close()
		return nil
	}
	if err := n.relay.target.SwitchOn(relay.TargetConfig{Mesh: n.cfg.Mesh, ID: n.self.ID, Clock: n.clock, Start: n.startTask, Sign: n.relaySign, Verify: n.relayVerify,
		Evidence:   func() []byte { b, _ := wwap.Canonical(n.self.EvidenceSnapshot()); return b },
		Candidates: n.relayCandidates, OnCircuit: n.serveCircuit, OnChange: n.relayChanged, Log: n.relayLog}); err != nil {
		if n.isClosing() {
			return nil
		}
		return fmt.Errorf("relays cannot be used: %w", err)
	}
	if n.isClosing() {
		n.relay.target.SwitchOff()
	}
	return nil
}

func (n *Node) stopRelay() {
	if n.cfg.UseRelay {
		n.relay.target.SwitchOff()
	}
	if n.cfg.Relay {
		n.relay.service.SwitchOff()
	}
}

func (n *Node) relayLog(ev relay.Event) {
	n.log("relay", obj{"action": ev.Action, "code": ev.Code, "relay": ev.Relay, "bytes": ev.Bytes, "ms": ev.Millis})
}

// ---- signatures ----

// relayCheck takes one of the two places for the work with signatures (MSH-023).
func (n *Node) relayCheck() (free func(), err error) {
	select {
	case n.server.check <- struct{}{}:
		return func() { <-n.server.check }, nil
	case <-time.After(silence):
		return nil, &relay.Error{Code: relay.CodeBusy}
	case <-n.ctx.Done():
		return nil, n.ctx.Err()
	}
}

func (n *Node) relaySign(payload []byte) ([]byte, error) {
	n.mu.Lock()
	err := n.maySign()
	n.mu.Unlock()
	if err != nil {
		return nil, err
	}
	free, err := n.relayCheck()
	if err != nil {
		return nil, err
	}
	defer free()
	n.self.mu.Lock()
	work := n.self.work
	n.self.mu.Unlock()
	return work.sign(payload)
}

// relayVerify checks a signature with the evidence that this node holds and that the other side sent.
func (n *Node) relayVerify(id string, payload, signature, sent []byte) error {
	free, err := n.relayCheck()
	if err != nil {
		return err
	}
	defer free()
	n.mu.Lock()
	held, now := n.hold.EvidenceFor(id), n.clock.Now()
	n.mu.Unlock()
	evidence, err := wwap.ParseEvidence(held)
	if err != nil {
		return err
	}
	store := wwap.NewStore(Policy())
	if err := store.Merge(evidence, now); err != nil {
		return err
	}
	if sent != nil {
		if evidence, err = wwap.ParseEvidenceBytes(sent); err != nil {
			return err
		}
		if err := store.Merge(evidence, now); err != nil {
			return err
		}
	}
	return store.VerifyRaw(id, "mesh", payload, signature, now)
}

// ---- behind relays ----

// relayCandidates gives the direct contacts whose node record offers the role of a relay.
func (n *Node) relayCandidates() (out []relay.Candidate) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.table.Contacts() {
		i := n.info[c.ID]
		if c.Used.Binding != "https" || !c.IP.IsValid() || i == nil || len(i.Pins[c.Used.Address]) == 0 || !n.offersRelay(c.ID) {
			continue
		}
		id, a, pins := c.ID, c.Used, slices.Clone(i.Pins[c.Used.Address])
		out = append(out, relay.Candidate{ID: id, Address: a.Address, IP: c.IP, Pins: pins,
			Dial: func(ctx context.Context) (net.Conn, func(), error) { return n.dialRelay(ctx, a, id, pins) }})
	}
	return out
}

func (n *Node) offersRelay(id string) bool {
	mark := n.hold.MarkOf("wwap.node "+id, n.clock.Now())
	if mark == nil {
		return false
	}
	return slices.ContainsFunc(mark.Names, func(name string) bool {
		b, ok := n.hold.Get(name)
		if !ok {
			return false
		}
		r, err := wwap.ParseRecord(b, "wwap.node")
		return err == nil && r.Obj["withdrawn"] != true && slices.Contains(r.Arr("roles"), any(relay.Role))
	})
}

// dialRelay opens a connection to a contact that is a relay. It holds a place for attempts until proved is called.
func (n *Node) dialRelay(ctx context.Context, a mesh.Address, id string, pins []string) (_ net.Conn, proved func(), err error) {
	ctx, att, ok := n.mayTry(as(ctx, relayWhy, "timer"), a, id, true)
	if !ok {
		return nil, nil, relay.ErrNotTried
	}
	ctx, proved = n.client.withAttempt(ctx)
	conn, _, err := n.client.dialRelay(ctx, a.Address, pins)
	if err != nil {
		proved()
		n.tried(att)
		return nil, nil, err
	}
	n.answered(att, id)
	return conn, proved, nil
}

// reservations gives the relays that keep a place for this node now.
func (n *Node) reservations() []relay.Reservation {
	if !n.cfg.UseRelay {
		return nil
	}
	return n.relay.target.Reservations()
}

// relayChanged signs a new revision after a reservation began or ended. One that brings the first relay does not wait.
func (n *Node) relayChanged() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.relay.waiting {
		return
	}
	wait := relayJoin
	if !n.relay.named {
		wait = 0
	}
	n.relay.waiting = n.startTask(func() {
		n.sleep(wait)
		n.mu.Lock()
		n.relay.waiting = false
		n.mu.Unlock()
		if err := n.signRecords(); err != nil {
			n.fail("SIGN", err)
		}
		n.publishSoon()
	})
}

// relayWait is how long a node without an address of its own still waits for its first reservation after a start, before
// it signs. Otherwise the first revision would name no address. The caller holds mu.
func (n *Node) relayWait() time.Duration {
	if !n.cfg.UseRelay || !n.cfg.Real || !n.running.Load() || len(n.cfg.Addresses) > 0 || len(n.reservations()) > 0 {
		return 0
	}
	return relayJoin - n.clock.Forward()
}

// addRelays puts into the own node record what relays change in it. A node that has no address of its own is listed from
// its first reservation on (MSH-008). The caller holds mu.
func (n *Node) addRelays(o obj) {
	if n.cfg.Relay {
		o["roles"] = []any{relay.Role}
	}
	at, pins := o["at"].([]any), []any{}
	for _, r := range n.reservations() {
		if len(at) == mostAt {
			break
		}
		list := []any{}
		for _, p := range r.Pins {
			list = append(list, p)
		}
		at = append(at, obj{"binding": relay.Binding, "address": r.Address, "pins": []any{n.self.Pin}})
		pins = append(pins, obj{"address": r.Address, "pins": list})
	}
	o["at"] = at
	if n.relay.named = len(pins) > 0; n.relay.named {
		n.relay.had = true
		o["extensions"], o["critical_extensions"] = obj{wwap.ExtRelayPins: pins}, []any{}
	}
	if n.relay.had {
		o["listed"] = true
	}
}

// circuits is the listener through which the circuits from the relays reach the server of this node.
type circuits struct {
	next <-chan net.Conn
	stop chan struct{}
	once sync.Once
	done <-chan struct{}
}

func (l *circuits) Accept() (net.Conn, error) {
	select {
	case c := <-l.next:
		return c, nil
	case <-l.stop:
		return nil, net.ErrClosed
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *circuits) Close() error { l.once.Do(func() { close(l.stop) }); return nil }
func (*circuits) Addr() net.Addr { return overRelay{} }

// overRelay is the local address of a circuit. The handlers know by it that a request came through a relay.
type overRelay struct{}

func (overRelay) Network() string { return "relay" }
func (overRelay) String() string  { return "relay" }

func cameOverRelay(r *http.Request) bool {
	_, over := r.Context().Value(http.LocalAddrContextKey).(overRelay)
	return over
}

type circuit struct {
	net.Conn
	once sync.Once
	over chan struct{} // closed when the server is done with it
}

func (*circuit) LocalAddr() net.Addr { return overRelay{} }

func (c *circuit) Close() error {
	defer c.once.Do(func() { close(c.over) })
	return c.Conn.Close()
}

// serveCircuit gives a circuit to the server and returns when it is over.
func (n *Node) serveCircuit(conn net.Conn) {
	c := &circuit{Conn: conn, over: make(chan struct{})}
	select {
	case n.relay.circuits <- c:
		select {
		case <-c.over:
		case <-n.ctx.Done():
			_ = c.Close()
		}
	case <-n.ctx.Done():
		_ = conn.Close()
	}
}

// ---- as a relay ----

// serveRelay takes a connection out of the HTTP server and gives it to the relay.
func (n *Node) serveRelay(w http.ResponseWriter, r *http.Request) {
	if !relay.IsUpgrade(r) {
		refuse(w, wwap.Refuse(wwap.Malformed, "a relay needs an upgrade in HTTP/1.1"))
		return
	}
	address, group := remote(r)
	if err := n.server.take("relay", address, group, relayRate); err != nil {
		refuse(w, err)
		return
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		refuse(w, err)
		return
	}
	_ = n.relay.service.ServeConn(&hijacked{conn, rw.Reader}, r.Method, r.URL.Path, r.RemoteAddr, cameOverRelay(r))
}

// hijacked gives first what the HTTP server has read already.
type hijacked struct {
	net.Conn
	read io.Reader
}

func (h *hijacked) Read(b []byte) (int, error) { return h.read.Read(b) }
func (h *hijacked) NetConn() net.Conn          { return h.Conn }
