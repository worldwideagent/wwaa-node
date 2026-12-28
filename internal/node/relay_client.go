package node

import (
	"cmp"
	"context"
	"crypto/tls"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/relay"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// ---- the ways to nodes behind relays ----

// way is one relay of a node: the pins of the relay, and those of the node behind it.
type way struct {
	Relay  []string `json:"relay"`
	Target []string `json:"target"`
}

// ways is what the newest verified record of a node says about its relays. Without the pins no relay is used.
type ways struct {
	Revision uint64         `json:"revision"`
	At       map[string]way `json:"at"`               // by the address of the relay
	Direct   []mesh.Address `json:"direct,omitempty"` // addresses without a relay in the same record
}

// waysMost is the number of nodes whose ways are remembered.
const waysMost = 1024

// route is the way to one node, which travels with the purpose of a connection.
type route struct {
	at mesh.Address
	id string
	way
}

func waysIn(r *wwap.Record) ways {
	out := ways{Revision: revisionOf(r), At: map[string]way{}}
	at, target := locators(r)
	relays := map[string][]string{}
	list, _ := r.Map("extensions")[wwap.ExtRelayPins].([]any)
	for _, x := range list { // the form was checked with the record
		m := x.(obj)
		for _, p := range m["pins"].([]any) {
			relays[m["address"].(string)] = append(relays[m["address"].(string)], p.(string))
		}
	}
	for _, a := range at {
		switch {
		case a.Binding != mesh.RelayBinding:
			out.Direct = append(out.Direct, a)
		case len(relays[a.Address]) > 0 && len(target[a.Address]) > 0:
			out.At[a.Address] = way{relays[a.Address], target[a.Address]}
		}
	}
	return out
}

func (w ways) route(a mesh.Address, id string) *route {
	x := w.At[a.Address]
	if a.Binding != mesh.RelayBinding || len(x.Relay) == 0 || len(x.Target) == 0 {
		return nil
	}
	return &route{a, id, x}
}

// through puts the way to a node into the context, for mayTry.
func (w ways) through(ctx context.Context, a mesh.Address, id string) context.Context {
	p := purposeOf(ctx)
	p.relay = w.route(a, id)
	return withPurpose(ctx, p)
}

// rememberWays keeps the ways of a verified node record for a contact, a former contact or a candidate. The caller holds mu.
func (n *Node) rememberWays(r *wwap.Record) {
	id := r.Str("issuer")
	if !n.cfg.UseRelay || r.Type != "wwap.node" || r.Str("mesh") != n.cfg.Mesh || !n.table.Knows(id) || revisionOf(r) < n.ways[id].Revision {
		return
	}
	found := waysIn(r)
	if len(found.At) == 0 {
		delete(n.ways, id)
		return
	}
	if _, held := n.ways[id]; !held && len(n.ways) >= waysMost {
		n.pruneWays()
		for x := range n.ways { // everybody is known, so somebody who is no contact goes
			if len(n.ways) < waysMost {
				break
			}
			if n.table.Get(x) == nil {
				delete(n.ways, x)
			}
		}
	}
	n.ways[id] = found
}

func (n *Node) pruneWays() {
	maps.DeleteFunc(n.ways, func(id string, _ ways) bool { return !n.table.Knows(id) })
}

func (n *Node) routeTo(a mesh.Address, id string) *route {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ways[id].route(a, id)
}

// noWay tells that a node has only addresses behind relays, and that the pins for none of them are known. The caller holds mu.
func (n *Node) noWay(p mesh.Peer) bool {
	return n.cfg.UseRelay && len(p.At) > 0 && !slices.ContainsFunc(p.At, func(a mesh.Address) bool {
		return a.Binding != mesh.RelayBinding || n.ways[p.ID].route(a, p.ID) != nil
	})
}

// directOf gives the direct addresses in the record of a contact that is reached through a relay.
func (n *Node) directOf(id string) []mesh.Address {
	n.mu.Lock()
	defer n.mu.Unlock()
	if c := n.table.Get(id); c == nil || c.Used.Binding != mesh.RelayBinding {
		return nil
	}
	return n.ways[id].Direct
}

// ---- connections ----

// relayWhy is the purpose of the connections to the own relays.
const relayWhy = "relay"

// deadlineConn keeps the deadlines that the HTTP server or the relay has set. counted sets its own only where none is set.
type deadlineConn struct {
	net.Conn
	mu          sync.Mutex
	read, write bool
}

func (d *deadlineConn) SetDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.read, d.write = !t.IsZero(), !t.IsZero()
	return d.Conn.SetDeadline(t)
}

func (d *deadlineConn) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.read = !t.IsZero()
	return d.Conn.SetReadDeadline(t)
}

func (d *deadlineConn) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.write = !t.IsZero()
	return d.Conn.SetWriteDeadline(t)
}

// readBy and writeBy are the deadlines of counted.
func readBy(c net.Conn, t time.Time) {
	if d, ok := c.(*deadlineConn); ok {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.read {
			return
		}
		c = d.Conn
	}
	_ = c.SetReadDeadline(t)
}

func writeBy(c net.Conn, t time.Time) {
	if d, ok := c.(*deadlineConn); ok {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.write {
			return
		}
		c = d.Conn
	}
	_ = c.SetWriteDeadline(t)
}

// pinned asks for one of the pins. Without pins every key is good.
func pinned(pins []string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, // names and issuers say nothing here (MSH-009)
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(pins) == 0 {
				return nil
			}
			if len(s.PeerCertificates) == 0 {
				return errPin
			}
			if p, err := pinOf(s.PeerCertificates[0].PublicKey); err != nil || !slices.Contains(pins, p) {
				return errPin
			}
			return nil
		}}
}

// secure begins TLS on a connection and checks the pins. It closes the connection after an error.
func secure(ctx context.Context, raw net.Conn, pins []string) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, silence)
	defer cancel()
	config := pinned(pins)
	config.NextProtos = []string{"http/1.1"}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// dialRelay opens a connection to a relay and checks its pins. prefix is the path of its address.
func (c *Client) dialRelay(ctx context.Context, address string, pins []string) (conn *tls.Conn, prefix string, err error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, "", err
	}
	raw, err := c.dial(ctx, "tcp", net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "443")))
	if err != nil {
		return nil, "", err
	}
	conn, err = secure(ctx, raw, pins)
	return conn, u.EscapedPath(), err
}

// throughRelay opens a connection to a node behind a relay: TLS to the relay, the circuit, and in it TLS to the node, so
// that the relay reads nothing. step is called after each of the three. All end with ctx.
func (c *Client) throughRelay(ctx context.Context, to *route, step func()) (*tls.Conn, error) {
	outer, prefix, err := c.dialRelay(ctx, to.at.Address, to.Relay)
	if err != nil {
		return nil, err
	}
	step()
	circuit, err := relay.ConnectAt(ctx, outer, c.mesh, to.id, prefix)
	if relay.CodeOf(err) == relay.CodeBusy { // a limit of the relay, no failure of the node
		return nil, &refusal{said: &wwap.Error{Code: wwap.Busy, Msg: "answered by the relay"}}
	}
	if err != nil {
		return nil, err
	}
	step()
	inner, err := secure(ctx, circuit, to.Target)
	step()
	return inner, err
}

// only gives a client for one question on a connection that is open already.
func only(conn net.Conn) *http.Client {
	return &http.Client{CheckRedirect: noRedirect, Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
