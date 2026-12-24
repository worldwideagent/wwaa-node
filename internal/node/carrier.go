package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/carrier"
	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	CarrierUDPAtOnce     = 8
	carrierStartsMax     = 256
	carrierOriginsMax    = carrier.MaxRemembered / 4
	carrierKeyOriginsMax = 8
)

var DefaultCarrierRouters = [...]string{
	"dht.libtorrent.org:25401", "router.bittorrent.com:6881",
	"router.utorrent.com:6881", "dht.transmissionbt.com:6881",
}

type carrierOrigin struct {
	ID     string    `json:"id"`
	Source string    `json:"source,omitempty"`
	Until  time.Time `json:"until"`
}

type carrierState struct {
	LastContact    time.Time                  `json:"last_contact,omitzero"`
	Attempts       []time.Time                `json:"attempts,omitempty"`
	Items          []carrier.Item             `json:"items,omitempty"`
	Starts         []carrier.Node             `json:"starts,omitempty"`
	Origins        map[string][]carrierOrigin `json:"origins,omitempty"`
	LastDHT        time.Time                  `json:"last_dht,omitzero"`
	LastHTTPS      time.Time                  `json:"last_https,omitzero"`
	PublishedDHT   []string                   `json:"published_dht,omitempty"`
	PublishedHTTPS []string                   `json:"published_https,omitempty"`
}

type nodeCarrier struct {
	n           *Node
	private     ed25519.PrivateKey
	publicKey   string
	reader      *carrier.Reader
	dht         *carrier.Client
	https       *carrier.HTTPClient
	httpService *carrier.HTTPService
	recovery    *carrier.Recovery

	lookupFunc  func(context.Context, []byte) (carrier.Item, error)
	publishFunc func(context.Context) error
	allowLocal  bool

	// The node's mu guards these fields.
	origins                      map[string][]carrierOrigin
	starts                       map[string]carrier.Node
	recoveryKeys                 map[string][]byte
	lastDHT, lastHTTPS           time.Time
	nextDHT, nextHTTPS           time.Time
	waitDHT, waitHTTPS           time.Duration
	publishedDHT, publishedHTTPS []string
	tryingAddrs                  []string
	warnedPublish, warnedLookup  time.Time
}

func newNodeCarrier(n *Node, stored *carrierState) *nodeCarrier {
	private := ed25519.NewKeyFromSeed(derive(n.self.drawing(), "carrier ed25519", ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	c := &nodeCarrier{
		n: n, private: private, publicKey: base64.RawURLEncoding.EncodeToString(public), reader: carrier.NewReader(nil),
		origins: map[string][]carrierOrigin{}, starts: map[string]carrier.Node{}, recoveryKeys: map[string][]byte{},
	}
	for _, address := range DefaultCarrierRouters {
		c.starts[address] = carrier.Node{Address: address}
	}
	if stored != nil {
		c.lastDHT, c.lastHTTPS = stored.LastDHT, stored.LastHTTPS
		c.publishedDHT, c.publishedHTTPS = slices.Clone(stored.PublishedDHT), slices.Clone(stored.PublishedHTTPS)
		for key, list := range stored.Origins {
			if len(c.origins) >= carrierOriginsMax {
				break
			}
			kept := slices.DeleteFunc(slices.Clone(list), func(o carrierOrigin) bool { return o.ID == "" })
			if len(kept) > 0 {
				c.origins[key] = kept[:min(len(kept), carrierKeyOriginsMax)]
			}
		}
		for _, item := range stored.Items {
			if err := c.reader.Add(item); err != nil && !errors.Is(err, carrier.ErrConflict) {
				n.fail("CARRIER", err)
			}
		}
		for _, node := range stored.Starts {
			if len(c.starts) < carrierStartsMax && c.usableStart(node.Address) {
				c.starts[node.Address] = node
			}
		}
	}
	c.dht = &carrier.Client{
		Transport: &carrierUDP{n: n, places: make(chan struct{}, CarrierUDPAtOnce)},
		NodeID:    carrier.RandomNodeID(ownPublicIP(n)), Now: n.clock.Now, Items: c.reader, StartTask: n.startTask,
	}
	c.dht.Enable()
	c.refreshStartsLocked()
	if n.cfg.CarrierRelay != "" {
		c.https = &carrier.HTTPClient{Doer: carrierRelayDoer{n: n, base: n.cfg.CarrierRelay}, Items: c.reader}
		c.https.Enable()
	}
	c.httpService = carrier.NewHTTPService()
	c.httpService.Now = n.clock.Now
	c.httpService.Enable()
	c.recovery = &carrier.Recovery{
		Clock: carrierNodeClock{n: n}, Lookup: c.lookup, OnResult: c.received,
		Live:    func() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.hasHealthyLiveLocked(n.clock.Now()) },
		Shuffle: func(count int, swap func(int, int)) { n.mu.Lock(); defer n.mu.Unlock(); n.rnd.Shuffle(count, swap) },
	}
	if stored != nil {
		c.recovery.Restore(stored.LastContact, stored.Attempts)
	}
	c.recovery.Enable()
	c.syncLocked()
	return c
}

func (n *Node) hasHealthyLiveLocked(now time.Time) bool {
	return slices.ContainsFunc(n.table.Live(now), func(c *mesh.Contact) bool { return len(c.Fails) == 0 })
}

func carrierKeyOf(r *wwap.Record) string {
	list, _ := r.Map("extensions")[wwap.ExtOutsideCarriers].([]any)
	for _, entry := range list {
		if m, ok := entry.(obj); ok && m["carrier"] == "bep44" {
			key, _ := m["key"].(string)
			return key
		}
	}
	return ""
}

func (c *nodeCarrier) carrierStateLocked() *carrierState {
	lastContact, attempts := c.recovery.State()
	origins := make(map[string][]carrierOrigin, len(c.origins))
	for key, list := range c.origins {
		origins[key] = slices.Clone(list)
	}
	state := &carrierState{
		LastContact: lastContact, Attempts: attempts, Items: c.reader.Snapshot(), Origins: origins,
		LastDHT: c.lastDHT, LastHTTPS: c.lastHTTPS,
		PublishedDHT: slices.Clone(c.publishedDHT), PublishedHTTPS: slices.Clone(c.publishedHTTPS),
	}
	for _, address := range slices.Sorted(maps.Keys(c.starts)) {
		state.Starts = append(state.Starts, c.starts[address])
	}
	return state
}

func (n *Node) carrierStateLocked() *carrierState {
	if n.carrier == nil {
		return nil
	}
	return n.carrier.carrierStateLocked()
}

func (c *nodeCarrier) refreshStartsLocked() {
	starts := make([]carrier.Node, 0, 32)
	for _, address := range DefaultCarrierRouters {
		if node, ok := c.starts[address]; ok {
			node.ID = carrier.ID{}
			c.starts[address] = node
			starts = append(starts, node)
		}
	}
	addresses := slices.Sorted(maps.Keys(c.starts))
	c.n.rnd.Shuffle(len(addresses), func(i, j int) { addresses[i], addresses[j] = addresses[j], addresses[i] })
	for _, address := range addresses {
		if len(starts) == 32 {
			break
		}
		if !slices.Contains(DefaultCarrierRouters[:], address) {
			starts = append(starts, c.starts[address])
		}
	}
	c.dht.SetStarts(starts)
}

func ownPublicIP(n *Node) netip.Addr {
	if own := n.client.address(); carrier.PublicDHTIP(own) {
		return own
	}
	for _, a := range n.cfg.Addresses {
		if ip, err := netip.ParseAddr(mesh.HostOf("https", a)); err == nil && carrier.PublicDHTIP(ip) {
			return ip
		}
	}
	return netip.Addr{}
}

func (c *nodeCarrier) usableStart(address string) bool {
	if !validDHTAddress(address) {
		return false
	}
	host, _, _ := net.SplitHostPort(address)
	ip, err := netip.ParseAddr(host)
	return err != nil || carrier.PublicDHTIP(ip) || (c.allowLocal && ip.Unmap().IsLoopback())
}

func (c *nodeCarrier) syncLocked() {
	now := c.n.clock.Now()
	active, known := map[string][]byte{}, map[string]bool{}
	for _, contact := range append(c.n.table.Contacts(), c.n.table.Former()...) {
		if decoded, err := wwap.B64Decode(contact.Carrier); err == nil && len(decoded) == ed25519.PublicKeySize {
			active[contact.Carrier], known[contact.Carrier] = decoded, true
		}
	}
	for key, list := range c.origins {
		kept := slices.DeleteFunc(list, func(o carrierOrigin) bool { return o.ID == "" || !now.Before(o.Until) })
		if len(kept) == 0 {
			delete(c.origins, key)
			continue
		}
		c.origins[key] = kept
		if len(active) < carrier.MaxRemembered {
			if decoded, err := wwap.B64Decode(key); err == nil && len(decoded) == ed25519.PublicKeySize {
				active[key] = decoded
			}
		}
	}
	for key, raw := range c.recoveryKeys {
		if active[key] == nil {
			_ = c.recovery.Forget(raw)
		}
	}
	c.recoveryKeys = map[string][]byte{}
	for key, decoded := range active {
		remember := c.recovery.Remember
		if known[key] {
			remember = c.recovery.RememberKnown
		}
		if remember(decoded) == nil {
			c.recoveryKeys[key] = decoded
		}
	}
	c.reader.Retain(append([][]byte{c.private.Public().(ed25519.PublicKey)}, slices.Collect(maps.Values(active))...))
}

func (c *nodeCarrier) remember(r *wwap.Record, sources []string, now time.Time) {
	key := carrierKeyOf(r)
	all := append(c.n.table.Contacts(), c.n.table.Former()...)
	if idx := slices.IndexFunc(all, func(x *mesh.Contact) bool { return x.ID == r.Str("issuer") }); idx >= 0 {
		known := all[idx]
		if i := c.n.info[known.ID]; known.Carrier != key && (i == nil || revisionOf(r) >= i.Revision) {
			known.Carrier = key
			c.n.changed.Store(true)
			c.syncLocked()
		}
		return
	}
	if key == "" || !now.Before(r.Time("expires_at")) {
		return
	}
	origin := carrierOrigin{ID: r.Str("issuer"), Until: r.Time("expires_at")}
	if len(sources) > 0 {
		origin.Source = sources[0]
	}
	list := c.origins[key]
	if idx := slices.IndexFunc(list, func(o carrierOrigin) bool { return o.ID == origin.ID }); idx >= 0 {
		if list[idx].Source != "" && origin.Source == "" {
			origin.Source = list[idx].Source
		}
		list[idx] = origin
	} else {
		if len(list) == 0 && len(c.origins) >= carrierOriginsMax {
			if origin.Source == "" {
				return
			}
			for oldKey, oldList := range c.origins {
				if !slices.ContainsFunc(oldList, func(o carrierOrigin) bool { return o.Source != "" }) {
					delete(c.origins, oldKey)
					break
				}
			}
			if len(c.origins) >= carrierOriginsMax {
				return
			}
		}
		if len(list) >= carrierKeyOriginsMax {
			list[c.n.rnd.IntN(len(list))] = origin
		} else {
			list = append(list, origin)
		}
	}
	c.origins[key] = list
	c.n.changed.Store(true)
	c.syncLocked()
}

func (c *nodeCarrier) proved(id string) {
	for key, list := range c.origins {
		if kept := slices.DeleteFunc(list, func(o carrierOrigin) bool { return o.ID == id }); len(kept) == 0 {
			delete(c.origins, key)
		} else {
			c.origins[key] = kept
		}
	}
	c.syncLocked()
}

func (c *nodeCarrier) originsOf(key string) []carrierOrigin {
	var out []carrierOrigin
	seen := map[string]bool{}
	for _, contact := range append(c.n.table.Contacts(), c.n.table.Former()...) {
		if contact.Carrier == key && !seen[contact.ID] {
			out, seen[contact.ID] = append(out, carrierOrigin{ID: contact.ID}), true
		}
	}
	for _, origin := range c.origins[key] {
		if !seen[origin.ID] {
			out, seen[origin.ID] = append(out, origin), true
		}
	}
	return out
}

func (c *nodeCarrier) lookup(ctx context.Context, key []byte) (carrier.Item, error) {
	if err := c.n.waitAttemptGate(ctx); err != nil {
		return carrier.Item{}, err
	}
	if c.lookupFunc != nil {
		return c.lookupFunc(ctx, key)
	}
	result, err := c.dht.Lookup(ctx, key)
	if len(result.Closest) > 0 {
		c.updateStarts(result.Closest, result.Failed)
	}
	answered := result.Answered > 0
	if c.https != nil {
		_, httpErr := c.https.Get(ctx, c.n.cfg.CarrierRelay, key)
		if httpErr == nil || errors.Is(httpErr, carrier.ErrNotFound) || errors.Is(httpErr, carrier.ErrConflict) || errors.Is(httpErr, carrier.ErrSequence) {
			answered = true
		}
		err = errors.Join(err, httpErr)
	}
	if !answered {
		if ctx.Err() != nil {
			return carrier.Item{}, err
		}
		return carrier.Item{}, errors.Join(carrier.ErrOffline, err)
	}
	if item, ok := c.reader.Get(key); ok {
		return item, nil
	}
	return carrier.Item{}, err
}

func (c *nodeCarrier) rememberStarts(nodes []carrier.Node) { c.updateStarts(nodes, nil) }

func (c *nodeCarrier) updateStarts(add, drop []carrier.Node) {
	c.n.mu.Lock()
	defer c.n.mu.Unlock()
	for _, node := range add {
		if len(c.starts) >= carrierStartsMax {
			break
		}
		if c.usableStart(node.Address) {
			c.starts[node.Address] = node
		}
	}
	for _, node := range drop {
		if !slices.Contains(DefaultCarrierRouters[:], node.Address) {
			delete(c.starts, node.Address)
		}
	}
	c.refreshStartsLocked()
	c.n.changed.Store(true)
}

func (c *nodeCarrier) mayWarn(last *time.Time) bool {
	c.n.mu.Lock()
	defer c.n.mu.Unlock()
	now := c.n.clock.Now()
	if !last.IsZero() && !now.Before(*last) && now.Sub(*last) < time.Hour {
		return false
	}
	*last = now
	return true
}

func (c *nodeCarrier) received(key []byte, item carrier.Item, lookupErr error) {
	defer func() { _ = c.n.save() }()
	if lookupErr != nil {
		if errors.Is(lookupErr, carrier.ErrConflict) {
			c.n.fail("CARRIER_CONFLICT", lookupErr)
		}
		more := obj{"found": false}
		if c.mayWarn(&c.warnedLookup) {
			more["tell"] = true
		}
		c.n.log("carrier_lookup", more)
		return
	}
	card, err := wwap.ParseRecord(item.Value, "wwap.card")
	if err != nil || card.Str("mesh") != c.n.cfg.Mesh {
		return
	}
	encoded := base64.RawURLEncoding.EncodeToString(key)
	introduced := func() int {
		c.n.mu.Lock()
		defer c.n.mu.Unlock()
		now, known := c.n.clock.Now(), map[string]bool{}
		for _, contact := range append(c.n.table.Contacts(), c.n.table.Former()...) {
			known[contact.ID] = true
		}
		type recovered struct {
			peer   mesh.Peer
			source string
			known  bool
		}
		var matches []recovered
		for _, peer := range peersOf(card.Arr("peers")) {
			for _, origin := range c.originsOf(encoded) {
				if peer.ID == origin.ID && len(peer.At) > 0 {
					matches = append(matches, recovered{peer, origin.Source, known[origin.ID]})
				}
			}
		}
		count := 0
		for _, wantKnown := range []bool{true, false} {
			for _, next := range matches {
				if next.known == wantKnown && c.n.table.IntroduceCarrier(next.peer, next.source, now) {
					count++
				}
			}
		}
		return count
	}()
	c.n.log("carrier_lookup", obj{"found": true, "introduced": introduced})
}

func (n *Node) startCarrier() {
	if n.carrier == nil {
		return
	}
	n.startTask(func() {
		select {
		case <-n.ready:
		case <-n.working.Done():
			return
		}
		n.carrier.recovery.Contact()
		n.startTask(func() {
			if err := n.carrier.recovery.Run(n.working); err != nil && !errors.Is(err, context.Canceled) {
				n.fail("CARRIER", err)
			}
		})
		n.startTask(n.carrier.publishLoop)
	})
}

func (c *nodeCarrier) publishLoop() {
	for {
		if c.publishFunc != nil {
			if err := c.publishFunc(c.n.working); err != nil {
				c.n.fail("CARRIER", err)
			}
		} else {
			c.publishOwn()
		}
		if (carrierNodeClock{c.n}).Sleep(c.n.working, time.Minute) != nil {
			return
		}
	}
}

func (c *nodeCarrier) ownItem() (carrier.Item, []string, bool, error) {
	c.n.mu.Lock()
	if c.n.leaving.Load() || c.n.cfg.Unlisted || c.n.maySign() != nil {
		c.n.mu.Unlock()
		return carrier.Item{}, nil, false, nil
	}
	now := c.n.clock.Now()
	card := c.n.card(now)
	var selfPeer map[string]any
	for _, raw := range card["peers"].([]any) {
		if peer := raw.(map[string]any); peer["id"] == c.n.self.ID {
			selfPeer = peer
			break
		}
	}
	c.n.mu.Unlock()
	if selfPeer == nil {
		return carrier.Item{}, nil, false, nil
	}
	at, seq := slices.Clone(selfPeer["at"].([]any)), now.Unix()
	if last, ok := c.reader.Sequence(c.private.Public().(ed25519.PublicKey)); ok && last >= seq {
		seq = last + 1
	}
	for len(at) > 0 {
		selfPeer["at"], card["peers"] = at, []any{selfPeer}
		record, err := wwap.CheckRecord(card, "wwap.card")
		if err != nil {
			return carrier.Item{}, nil, false, err
		}
		raw, err := wwap.Canonical(record.Obj)
		if err != nil {
			return carrier.Item{}, nil, false, err
		}
		if item, err := carrier.NewItem(c.private, seq, raw); errors.Is(err, carrier.ErrSize) {
			at = at[:len(at)-1]
		} else if err != nil {
			return carrier.Item{}, nil, false, err
		} else {
			addrs := make([]string, len(at))
			for i, a := range at {
				addrs[i] = a.(map[string]any)["address"].(string)
			}
			return item, addrs, true, nil
		}
	}
	return carrier.Item{}, nil, false, nil
}

func carrierPublishDue(last, next time.Time, published, current []string, now time.Time) bool {
	if !next.IsZero() && now.Before(next) && next.Sub(now) <= carrier.PutInterval {
		return false
	}
	return last.IsZero() || now.Before(last) || now.Sub(last) >= carrier.PutInterval || (len(published) > 0 && !slices.Equal(published, current))
}

func nextCarrierBackoff(prev time.Duration) time.Duration {
	if prev <= 0 {
		return time.Minute
	}
	return min(2*prev, carrier.PutInterval)
}

func (c *nodeCarrier) recordPublish(name string, addrs []string, err error, last, next *time.Time, wait *time.Duration, published *[]string) bool {
	c.n.mu.Lock()
	now := c.n.clock.Now()
	if err == nil {
		*last, *next, *wait, *published = now, time.Time{}, 0, slices.Clone(addrs)
		c.n.mu.Unlock()
		return true
	}
	*wait = nextCarrierBackoff(*wait)
	*next = now.Add(*wait)
	c.n.mu.Unlock()
	more := obj{"transport": name, "ok": false, "msg": err.Error()}
	if c.mayWarn(&c.warnedPublish) {
		more["tell"] = true
	}
	c.n.log("carrier_publish", more)
	return false
}

func (c *nodeCarrier) publishOwn() {
	if err := c.n.waitAttemptGate(c.n.working); err != nil {
		return
	}
	item, addrs, ok, err := c.ownItem()
	if err != nil || !ok {
		if err != nil {
			c.n.fail("CARRIER", err)
		}
		return
	}
	c.n.mu.Lock()
	now := c.n.clock.Now()
	addrChanged := len(c.tryingAddrs) > 0 && !slices.Equal(c.tryingAddrs, addrs)
	if addrChanged {
		c.nextDHT, c.waitDHT, c.nextHTTPS, c.waitHTTPS = time.Time{}, 0, time.Time{}, 0
	}
	c.tryingAddrs = slices.Clone(addrs)
	dhtChanged := len(c.publishedDHT) > 0 && !slices.Equal(c.publishedDHT, addrs)
	dhtDue := carrierPublishDue(c.lastDHT, c.nextDHT, c.publishedDHT, addrs, now)
	httpsDue := c.https != nil && carrierPublishDue(c.lastHTTPS, c.nextHTTPS, c.publishedHTTPS, addrs, now)
	c.n.mu.Unlock()
	if !dhtDue && !httpsDue {
		return
	}
	if addrChanged || dhtChanged {
		c.dht.ClearRate(item.Key)
	}
	published := false
	if dhtDue {
		result, err := c.dht.Publish(c.n.working, item)
		if len(result.Closest) > 0 {
			c.updateStarts(result.Closest, result.Failed)
		}
		published = c.recordPublish("dht", addrs, err, &c.lastDHT, &c.nextDHT, &c.waitDHT, &c.publishedDHT) || published
	}
	if httpsDue {
		err := c.https.Put(c.n.working, c.n.cfg.CarrierRelay, item)
		if err == nil {
			_ = c.reader.Add(item)
		}
		published = c.recordPublish("https", addrs, err, &c.lastHTTPS, &c.nextHTTPS, &c.waitHTTPS, &c.publishedHTTPS) || published
	}
	if published {
		c.n.changed.Store(true)
		_ = c.n.save()
	}
}

type carrierNodeClock struct{ n *Node }

func (c carrierNodeClock) Now() time.Time { return c.n.clock.Now() }
func (c carrierNodeClock) Sleep(ctx context.Context, d time.Duration) error {
	return (carrier.RealClock{}).Sleep(ctx, c.n.clock.Real(d))
}

type carrierRelayDoer struct {
	n    *Node
	base string
}

func (d carrierRelayDoer) Do(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil {
		return nil, carrier.ErrMalformed
	}
	locator := mesh.Address{Binding: "https", Address: "https://" + r.URL.Host}
	ip, open := d.n.locate(locator)
	if !ip.IsValid() && open != nil {
		select {
		case <-open:
			ip, _ = d.n.locate(locator)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	if !ip.IsValid() {
		return nil, errNoAddress
	}
	ctx, release := d.n.client.withAttempt(r.Context())
	defer release()
	p := purposeOf(ctx)
	p.ip = ip
	return d.n.client.verifiedHTTP(d.base).Do(r.Clone(withPurpose(ctx, p)))
}

type carrierUDP struct {
	n          *Node
	places     chan struct{}
	allowLocal bool
}

func (u *carrierUDP) Query(ctx context.Context, address string, request []byte) ([]byte, error) {
	if len(request) > 65536 || !validDHTAddress(address) {
		return nil, carrier.ErrMalformed
	}
	select {
	case u.places <- struct{}{}:
		defer func() { <-u.places }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	d := net.Dialer{Control: func(_, remote string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(remote)
		if err != nil {
			return err
		}
		if !carrier.PublicDHTIP(ap.Addr()) && !(u.allowLocal && ap.Addr().Unmap().IsLoopback()) {
			return carrier.ErrMalformed
		}
		return nil
	}}
	if own := u.n.client.address(); own.IsValid() {
		d.LocalAddr = &net.UDPAddr{IP: own.AsSlice()}
	}
	conn, err := d.DialContext(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	done := make(chan struct{})
	defer close(done)
	if !u.n.startTask(func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}) {
		return nil, errClosing
	}
	deadline := time.Now().Add(carrier.QuestionTimeout)
	if earlier, ok := ctx.Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	wantTx, hasTx := carrier.TransactionOf(request)
	u.n.count.MsgsOut.Add(1)
	u.n.count.BytesOut.Add(int64(len(request)))
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	response := make([]byte, 65537)
	for range 64 {
		count, err := conn.Read(response)
		u.n.count.MsgsIn.Add(1)
		u.n.count.BytesIn.Add(int64(count))
		if err != nil {
			return nil, err
		}
		if count > 65536 {
			if hasTx {
				continue
			}
			return nil, carrier.ErrSize
		}
		if hasTx {
			if gotTx, ok := carrier.TransactionOf(response[:count]); !ok || !bytes.Equal(gotTx, wantTx) {
				continue
			}
		}
		return bytes.Clone(response[:count]), nil
	}
	return nil, carrier.ErrMalformed
}

func validDHTAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if len(address) > 512 || host == "" || err != nil {
		return false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	return err == nil && number > 0
}
