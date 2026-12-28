package node

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/relay"
)

// lan is a network on this computer in which nodes stand in different address groups. Only its own addresses are used,
// so nothing leaves the test.
type lan struct {
	mu sync.Mutex
	at map[string]*lanListener
}

type lanAddr string

func (lanAddr) Network() string  { return "tcp" }
func (a lanAddr) String() string { return string(a) }

type lanConn struct {
	net.Conn
	here, there lanAddr
}

func (c *lanConn) LocalAddr() net.Addr  { return c.here }
func (c *lanConn) RemoteAddr() net.Addr { return c.there }

type lanListener struct {
	conns chan net.Conn
	stop  chan struct{}
	once  sync.Once
	addr  lanAddr
}

func (l *lanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.stop:
		return nil, net.ErrClosed
	}
}
func (l *lanListener) Close() error   { l.once.Do(func() { close(l.stop) }); return nil }
func (l *lanListener) Addr() net.Addr { return l.addr }

func newLan() *lan { return &lan{at: map[string]*lanListener{}} }

// listen takes an address over from whoever had it.
func (p *lan) listen(address string) *lanListener {
	l := &lanListener{conns: make(chan net.Conn), stop: make(chan struct{}), addr: lanAddr(address)}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.at[address] = l
	return l
}

// pair gives the two ends of a connection on this computer.
func pair() (near, far net.Conn, err error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer l.Close()
	if near, err = net.Dial("tcp4", l.Addr().String()); err != nil {
		return nil, nil, err
	}
	if far, err = l.Accept(); err != nil {
		_ = near.Close()
	}
	return near, far, err
}

func (p *lan) connect(from *Client) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, address string) (net.Conn, error) {
		p.mu.Lock()
		l := p.at[address]
		p.mu.Unlock()
		if l == nil {
			return nil, errors.New("nobody listens there")
		}
		own, there := lanAddr(net.JoinHostPort(from.address().String(), "12345")), lanAddr(address)
		near, far, err := pair()
		if err != nil {
			return nil, err
		}
		select {
		case l.conns <- &lanConn{far, there, own}:
			return &lanConn{near, own, there}, nil
		case <-l.stop:
		case <-ctx.Done():
		}
		_, _ = near.Close(), far.Close()
		return nil, errors.New("nobody answers there")
	}
}

// serve opens the listen address of a node in this network.
func (p *lan) serve(t *testing.T, n *Node) {
	t.Helper()
	l := &limited{Listener: p.listen(n.cfg.Listen), n: &n.count, peaks: n.peaks, places: make(chan struct{}, 256), stop: make(chan struct{}), done: n.ctx.Done(), relay: n.cfg.Relay}
	n.server.mu.Lock()
	n.server.at[n.cfg.Listen] = l
	n.server.mu.Unlock()
	if !n.startTask(func() { _ = n.server.http.ServeTLS(l, "", "") }) {
		t.Fatal("the node is closed")
	}
}

func (p *lan) node(t *testing.T, i int, listen string, change func(*Config)) (*Node, *sink) {
	t.Helper()
	cfg, log := config(t, i), &sink{}
	cfg.Listen, cfg.Final, cfg.Intake, cfg.Speed, cfg.Out = listen, true, "", 1, log
	change(&cfg)
	n, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	n.client.connect = p.connect(n.client)
	close(n.ready)
	return n, log
}

// relayMesh is a relay, a target that nobody can reach directly, and a caller.
type relayMesh struct {
	net                   *lan
	relay, target, caller *Node
	log                   *sink // of the target
	at                    []mesh.Address
}

const relayHost = "192.0.2.1:8443"

func usesRelays(c *Config) { c.UseRelay = true }

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (p *lan) relayAt(t *testing.T, i int, listen string, speed float64) *Node {
	t.Helper()
	n, _ := p.node(t, i, listen, func(c *Config) { c.Relay, c.Speed = true, speed })
	p.serve(t, n)
	ok(t, n.startRelay())
	ok(t, n.signRecords())
	return n
}

// home gives a node without an address of its own, as config.json makes it. It knows the given nodes. It publishes
// nothing by itself, so that a test sees only its own connections.
func (p *lan) home(t *testing.T, i int, listen string, change func(*Config), knows ...*Node) (*Node, *sink) {
	t.Helper()
	n, log := p.node(t, i, listen, change)
	n.cfg.Real, n.cfg.Events, n.cfg.Unlisted = true, true, true
	n.slotAt["wwap.node "+n.self.ID] = n.clock.Now().Add(24 * time.Hour)
	for _, o := range knows {
		ok(t, n.prove(t.Context(), direct(o), "test"))
	}
	return n, log
}

func direct(n *Node) mesh.Peer {
	return mesh.Peer{ID: n.self.ID, At: []mesh.Address{handAddress(n.cfg.Listen)}}
}

func newRelayMesh(t *testing.T, change func(*Config)) *relayMesh {
	t.Helper()
	m := &relayMesh{net: newLan()}
	m.relay = m.net.relayAt(t, 1, relayHost, 1)
	m.target, m.log = m.net.home(t, 2, "198.51.100.2:8443", change, m.relay)
	m.caller, _ = m.net.node(t, 3, "203.0.113.3:8443", usesRelays)
	ok(t, m.caller.signRecords())
	ok(t, m.target.startRelay())
	eventually(t, "the target has a record with its relay", 15*time.Second, func() bool { return len(relaysOf(m.target)) == 1 })
	m.at = m.tell(t, m.caller)
	return m
}

// relaysOf gives the relays in the own node record.
func relaysOf(n *Node) (out []string) {
	if r := n.own("wwap.node"); r != nil {
		at, _ := locators(r)
		for _, a := range at {
			if a.Binding == mesh.RelayBinding {
				out = append(out, a.Address)
			}
		}
	}
	return out
}

// tell gives the node record of the target to a node, as a put from somewhere does, and returns the addresses in it.
func (m *relayMesh) tell(t *testing.T, n *Node) []mesh.Address {
	t.Helper()
	r := m.target.own("wwap.node")
	n.mu.Lock()
	n.nameIssuer(r, nil, "198.18.0.0/16", n.clock.Now())
	n.mu.Unlock()
	at, _ := locators(r)
	return at
}

func (m *relayMesh) peer() mesh.Peer { return mesh.Peer{ID: m.target.self.ID, At: m.at} }

// proves makes the target a contact of the caller through the relay.
func (m *relayMesh) proves(t *testing.T) *mesh.Contact {
	t.Helper()
	ok(t, m.caller.prove(t.Context(), m.peer(), "test"))
	return contactOf(t, m.caller, m.target)
}

func contactOf(t *testing.T, n, of *Node) *mesh.Contact {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.table.Get(of.self.ID)
	if c == nil {
		t.Fatal("no contact")
	}
	copied := *c
	return &copied
}

// send puts one request to the target into the way through a relay with the given pin.
func (m *relayMesh) send(ctx context.Context, address, pin, path string, body []byte) (*reply, error) {
	to := &route{mesh.Address{Binding: mesh.RelayBinding, Address: address}, m.target.self.ID, way{[]string{pin}, []string{m.target.self.Pin}}}
	return m.caller.client.do(withPurpose(ctx, purpose{relay: to, load: newLoad(1 << 20)}), http.MethodPost, address, path, nil, body, 0)
}

// ask sends a question that the target answers with an error, which shows that it came there.
func (m *relayMesh) ask(ctx context.Context, address, pin string) error {
	r, err := m.send(ctx, address, pin, "/wwap/v1/mesh/find", []byte("{}"))
	if err == nil && r.status != http.StatusBadRequest {
		return errors.New("another answer than that of the target")
	}
	return err
}

const circuitOpen = `{"op":"open","circuit":"0123456789abcdef0123456789abcdef"}` + "\n"

func certOf(n *Node) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{n.self.Cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true}
}

// stand puts something with the key of a node at an address of a relay. It gives one answer to every connect line, and
// then the connection and the path of the request to talk.
func (p *lan) stand(t *testing.T, address string, key *Node, answer string, talk func(conn net.Conn, path string)) {
	t.Helper()
	l := p.listen(address)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				outer := tls.Server(raw, certOf(key))
				if outer.Handshake() != nil {
					return
				}
				in := bufio.NewReader(outer)
				r, err := http.ReadRequest(in)
				if err != nil {
					return
				}
				_, _ = io.WriteString(outer, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+relay.UpgradeToken+"\r\n\r\n")
				if _, err := in.ReadString('\n'); err != nil {
					return
				}
				_, _ = io.WriteString(outer, answer)
				talk(&hijacked{outer, in}, r.URL.Path)
			}()
		}
	}()
}

// silentRelay opens circuits and says nothing in them. It counts the connections that wait there.
func (p *lan) silentRelay(t *testing.T, address string, key *Node) *atomic.Int32 {
	open := &atomic.Int32{}
	p.stand(t, address, key, circuitOpen, func(conn net.Conn, _ string) {
		open.Add(1)
		defer open.Add(-1)
		_, _ = io.Copy(io.Discard, conn)
	})
	return open
}

func hostOf(address string) string {
	return mesh.HostSpan(netip.MustParseAddrPort(address).Addr())
}

// signedNodes counts the node records that were signed.
func signedNodes(log *sink) int {
	return len(slices.DeleteFunc(events(log, "signed"), func(o obj) bool { return o["type"] != "wwap.node" }))
}

// addresses gives a node addresses of its own, as config.json does.
func addresses(n *Node, list ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cfg.Addresses = list
}
