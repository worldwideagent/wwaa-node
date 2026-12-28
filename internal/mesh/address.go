package mesh

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Address is a locator without its pins, as in a card and in `near`.
type Address struct {
	Binding string `json:"binding"`
	Address string `json:"address"`
}

// RelayBinding is the binding of a node that is reached through a relay. The address is that of the relay.
const RelayBinding = "urn:wwap:relay:1"

// schemes of the bindings of MSH-057 whose address names a host.
var schemes = map[string]string{
	"https": "https://", "https-quic": "https://", RelayBinding: "https://",
	"frame-websocket": "wss://", "frame-stream": "tls://",
}

// HostOf gives the host in an address: the name, or the literal without
// brackets. It is "" for a binding whose address names no host, and for an address
// that has not the form of MSH-057, so that no reader sees another host in it than
// the one to which a client connects.
func HostOf(binding, address string) string {
	scheme := schemes[binding]
	rest, ok := strings.CutPrefix(address, scheme)
	if scheme == "" || !ok || strings.ContainsAny(address, "?#@\\") {
		return ""
	}
	rest, _, _ = strings.Cut(rest, "/")
	host, port := rest, ""
	if literal, ok := strings.CutPrefix(rest, "["); ok {
		host, port, ok = strings.Cut(literal, "]")
		if ip, err := netip.ParseAddr(host); !ok || err != nil || !ip.Is6() || ip.Zone() != "" {
			return ""
		}
	} else if i := strings.IndexByte(rest, ':'); i >= 0 {
		host, port = rest[:i], rest[i:]
	}
	if port != "" {
		if n, err := strconv.ParseUint(port[1:], 10, 16); port[0] != ':' || err != nil || n == 0 {
			return ""
		}
	}
	return host
}

// Group is the address group of section 2. used is the address to which a
// connection went, and the zero value for a node that was only named.
func Group(binding, address string, used netip.Addr) string {
	host := HostOf(binding, address)
	if used.IsValid() && binding != "mailbox" && binding != "bpv7" {
		return groupOf(used)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return groupOf(ip)
	}
	return binding // all other addresses of one binding are one group
}

// groupOf is the group of an IP address: 16 bits of IPv4 or 28 bits of IPv6.
func groupOf(ip netip.Addr) string {
	ip = plain(ip)
	if g, ok := labGroup(ip); ok {
		return g
	}
	bits := 28
	if ip.Is4() {
		bits = 16
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}

var translated = netip.MustParsePrefix("64:ff9b::/96")

// plain is the IPv4 address inside the two IPv6 forms of section 2, or ip.
func plain(ip netip.Addr) netip.Addr {
	ip = ip.WithZone("").Unmap()
	if translated.Contains(ip) {
		b := ip.As16()
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return ip
}

// neverUsed are the hosts of the last row of MSH-028.
var neverUsed = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"), // private
	netip.MustParsePrefix("100.64.0.0/10"),                                 // shared
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"), // loopback
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"), // link-local
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("ff00::/8"), // multicast
}

// MayConnect tells whether a node of this mesh may open a connection to a host
// that it knows from a remote record (MSH-028, last row). It is asked after a
// name was resolved. An entry by hand and the local link do not ask it.
func MayConnect(ip netip.Addr, mesh string) bool {
	if !ip.IsValid() {
		return false
	}
	ip = plain(ip)
	return mesh != "public" || !slices.ContainsFunc(neverUsed, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// HostKey is the text under which attempts to a host are counted (MSH-028): the
// address alone, whatever the name, port and path were.
func HostKey(ip netip.Addr) string { return plain(ip).String() }

// HostSpan is that text under the present MSH-028: an IPv6 host is its first 64
// bits. An IPv4 address, also inside an IPv6 form, stays one address.
func HostSpan(ip netip.Addr) string {
	ip = plain(ip)
	if !ip.IsValid() {
		return ""
	}
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}

// AttemptKey is the address under which attempts at a node are counted (MSH-028). Behind a relay the node belongs to it,
// or one node that is off would close the relay for all others there.
func AttemptKey(a Address, id string) string {
	if a.Binding == RelayBinding {
		return a.Address + " " + id
	}
	return a.Address
}

// insideNets are the private and shared ranges of the last row of MSH-028.
var insideNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// neverNets are the hosts that are never used, apart from the private and shared ones.
var neverNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("ff00::/8"),
}

func inPrefix(ip netip.Addr, nets []netip.Prefix) bool {
	return slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// MayConnectFrom is MayConnect with the two exceptions of the last row: the record
// came from this address, or over a connection this node opened to the same range.
func MayConnectFrom(ip, source netip.Addr, opened bool, mesh string) bool {
	if !ip.IsValid() {
		return false
	}
	if mesh != "public" {
		return true
	}
	ip = plain(ip)
	if inPrefix(ip, neverNets) {
		return false
	}
	if !inPrefix(ip, insideNets) {
		return true
	}
	if !source.IsValid() {
		return false
	}
	source = plain(source)
	if ip == source {
		return true
	}
	return opened && slices.Equal(whichNets(ip), whichNets(source))
}

func whichNets(ip netip.Addr) []int {
	var out []int
	for i, p := range insideNets {
		if p.Contains(ip) {
			out = append(out, i)
		}
	}
	return out
}

// Usable tells whether a client that speaks only `https` can use an address.
func Usable(a Address) bool { return a.Binding == "https" && HostOf(a.Binding, a.Address) != "" }

// firstUsable is the first address of a node that the client can use.
func firstUsable(at []Address, usable func(Address) bool) (Address, bool) {
	i := slices.IndexFunc(at, usable)
	if i < 0 {
		return Address{}, false
	}
	return at[i], true
}
