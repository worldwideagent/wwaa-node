package node

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The text says nothing about how long the answer of a name server counts, so these are choices of this node.
const (
	nameGood    = 5 * time.Minute  // a known name is looked up again after this
	nameBad     = 30 * time.Second // and one without an answer after this
	namesAtOnce = 16
	namesKept   = 4096
)

// names looks up the names in locators, with the name server of the machine or with that of -dns. A name is only a way to
// an address: the pin and the signature show whether the right node is there. A lookup runs beside the connection attempts and
// delays none (MSH-028): it takes none of their 8 places, and nobody waits for it who could try another address.
type names struct {
	n      *Node
	look   func(ctx context.Context, name string) (netip.Addr, error)
	mu     sync.Mutex
	known  map[string]*nameEntry
	active int
}

type nameEntry struct {
	ip   netip.Addr    // the last answer, also when it is old. The pin shows whether the right node is there
	next time.Duration // no lookup before this, on the clock that only runs forward
	open chan struct{} // closed at the end of the lookup that runs now, nil when none runs
}

func newNames(n *Node, server string) *names {
	s := &names{n: n, known: map[string]*nameEntry{}}
	if server == "" {
		s.look = func(ctx context.Context, name string) (netip.Addr, error) {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name+".")
			if err != nil {
				return netip.Addr{}, err
			}
			return firstUsable(ips), nil
		}
		return s
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		// From the own address, like every connection of the node.
		own := n.client.address().AsSlice()
		var d net.Dialer
		if d.LocalAddr = net.Addr(&net.TCPAddr{IP: own}); strings.HasPrefix(network, "udp") {
			d.LocalAddr = &net.UDPAddr{IP: own}
		}
		return d.DialContext(ctx, network, server)
	}}
	s.look = func(ctx context.Context, name string) (netip.Addr, error) {
		ips, err := r.LookupNetIP(ctx, "ip4", name+".") // the full stop keeps out the search list of the machine
		if err != nil {
			return netip.Addr{}, err
		}
		return ips[0].Unmap(), nil // the resolver gives at least one address or an error
	}
	return s
}

// firstUsable prefers IPv4, because more machines can reach it.
func firstUsable(ips []netip.Addr) netip.Addr {
	for _, ip := range ips {
		if ip = ip.Unmap(); ip.Is4() {
			return ip
		}
	}
	return ips[0]
}

// rememberNames takes the addresses of the known nodes, so that a node that starts while no name server answers still
// finds those that it knows only by a name (MSH-029: the last proven address).
func (n *Node) rememberNames() {
	if n.names == nil {
		return
	}
	for _, c := range append(n.table.Contacts(), n.table.Former()...) {
		if host := mesh.HostOf(c.Used.Binding, c.Used.Address); host != "" && !isLiteral(host) && c.IP.IsValid() {
			n.names.known[strings.ToLower(strings.TrimSuffix(host, "."))] = &nameEntry{ip: c.IP}
		}
	}
}

// find gives the address behind a name as far as it is known, and starts a lookup when it is time for one. open is
// closed when that lookup has ended, and nil when none runs.
func (s *names) find(name string) (ip netip.Addr, open <-chan struct{}) {
	if onion.Name(name) {
		return netip.Addr{}, nil
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.known[name]
	if x == nil {
		if len(s.known) >= namesKept {
			maps.DeleteFunc(s.known, func(_ string, x *nameEntry) bool { return x.open == nil })
		}
		x = &nameEntry{}
		s.known[name] = x
	}
	if x.open == nil && s.active < namesAtOnce && s.n.clock.Forward() >= x.next {
		x.open = make(chan struct{})
		s.active++
		if !s.n.startTask(func() { s.run(name, x) }) {
			close(x.open)
			x.open = nil
			s.active--
		}
	}
	return x.ip, x.open
}

func (s *names) run(name string, x *nameEntry) {
	ctx, cancel := context.WithTimeout(s.n.ctx, silence)
	defer cancel()
	begin := time.Now()
	ip, err := s.look(ctx, name)
	s.n.log("name", obj{"name": name, "ip": ip, "found": err == nil, "ms": time.Since(begin).Milliseconds()})
	s.mu.Lock()
	defer s.mu.Unlock()
	if x.next = s.n.clock.Forward() + nameBad; err == nil {
		x.ip, x.next = ip, s.n.clock.Forward()+nameGood
	}
	close(x.open)
	x.open = nil
	s.active--
}

func isLiteral(host string) bool { _, err := netip.ParseAddr(host); return err == nil }

// usable tells which addresses this node can use. Without -dns it resolves no names.
func (n *Node) usable(a mesh.Address) bool {
	if a.Binding == "tor" {
		return n.torUsable(a)
	}
	host := mesh.HostOf(a.Binding, a.Address)
	if onion.Name(host) {
		return false
	}
	return mesh.Usable(a) && (n.names != nil || isLiteral(host))
}

// locate gives the IP address behind a locator, or an invalid one when it cannot be used or is not known now. For a
// name open is a lookup that runs, see find.
func (n *Node) locate(a mesh.Address) (ip netip.Addr, open <-chan struct{}) {
	if !n.usable(a) || a.Binding == "tor" {
		return netip.Addr{}, nil
	}
	host := mesh.HostOf(a.Binding, a.Address)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		ip, open = n.names.find(host)
	}
	if !mesh.MayConnect(ip, n.cfg.Mesh) { // MSH-028, last row: checked after the lookup
		return netip.Addr{}, open
	}
	return ip, open
}

// naming gives the lookup to wait for when no address of the list can be used before a name is known. It is nil
// when one can be used now, and when no lookup runs.
func (n *Node) naming(id string, at []mesh.Address) (first <-chan struct{}) {
	for _, a := range at {
		if n.currentTor(id, a) {
			return nil
		}
		ip, open := n.locate(a)
		if ip.IsValid() {
			return nil
		}
		if first == nil {
			first = open
		}
	}
	return first
}

// listed finds the locator of a node record to which a connection went (MSH-026). When a person typed or a card has a
// name that the record does not have, this is the locator with the address behind the name.
func listed(at []mesh.Address, a mesh.Address, ip netip.Addr) (mesh.Address, error) {
	host := mesh.HostOf(a.Binding, a.Address)
	behind := mesh.Address{Binding: a.Binding, Address: strings.Replace(a.Address, host, ip.String(), 1)}
	switch {
	case containsAddress(at, a):
		return a, nil
	case !isLiteral(host) && containsAddress(at, behind):
		return behind, nil
	}
	return a, wwap.Refuse(wwap.BindingMismatch, "the node does not name the address that was used")
}
