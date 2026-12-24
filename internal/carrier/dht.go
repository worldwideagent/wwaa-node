package carrier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

const (
	LookupWidth     = 3
	ClosestCount    = 8
	MaxNodesAsked   = 64
	MaxPerIP        = 4
	QuestionTimeout = 2 * time.Second
	LookupTimeout   = 30 * time.Second
	PutInterval     = time.Hour
)

var lookupTimeout = LookupTimeout

type Node struct {
	ID      ID
	Address string
}

type Transport interface {
	Query(ctx context.Context, address string, request []byte) ([]byte, error)
}

type TransportFunc func(context.Context, string, []byte) ([]byte, error)

func (f TransportFunc) Query(ctx context.Context, address string, request []byte) ([]byte, error) {
	return f(ctx, address, request)
}

type LookupResult struct {
	Item            *Item
	Closest, Failed []Node
	Asked, Answered int
}

type PublishResult struct {
	Stored, LookupQuestions, PutQuestions int
	Closest, Failed                       []Node
}

type Client struct {
	Transport  Transport
	NodeID     ID
	Starts     []Node
	Verify     VerifyFunc
	Now        func() time.Time
	Items      *Reader
	StartTask  func(func()) bool
	AllowLocal bool

	publish chan struct{}
	mu      sync.Mutex
	on      bool
	lastPut map[ID]time.Time
}

func (c *Client) Enable() {
	c.mu.Lock()
	c.on = true
	if c.Items == nil {
		c.Items = NewReader(c.Verify)
	}
	c.mu.Unlock()
}

func (c *Client) enabled() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.on }
func (c *Client) SetStarts(starts []Node) {
	c.mu.Lock()
	c.Starts = slices.Clone(starts)
	c.mu.Unlock()
}
func (c *Client) startNodes() []Node { c.mu.Lock(); defer c.mu.Unlock(); return slices.Clone(c.Starts) }

func (c *Client) ClearRate(key []byte) {
	if len(key) == ed25519.PublicKeySize {
		c.mu.Lock()
		delete(c.lastPut, Target(key))
		c.mu.Unlock()
	}
}

func (c *Client) transaction() []byte {
	out := make([]byte, 4)
	_, _ = rand.Read(out)
	return out
}

// TransactionOf extracts the bencoded DHT transaction id ("t") from packet.
func TransactionOf(packet []byte) ([]byte, bool) {
	top, err := parseBencode(packet)
	if err != nil || top.kind != bdict {
		return nil, false
	}
	tx, ok := dictString(top.dict, "t")
	return bytes.Clone(tx), ok
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) startTask(wg *sync.WaitGroup, f func()) bool {
	wg.Add(1)
	wrapped := func() { defer wg.Done(); f() }
	if c.StartTask == nil {
		go wrapped()
		return true
	}
	if c.StartTask(wrapped) {
		return true
	}
	wg.Done()
	return false
}

type candidate struct {
	node            Node
	asked, answered bool
}

type answer struct {
	node  Node
	token []byte
}

type getAnswer struct {
	id      ID
	nodes   []Node
	token   []byte
	item    *Item
	itemErr error
}

func (c *Client) Lookup(ctx context.Context, key []byte) (LookupResult, error) {
	result, _, err := c.lookup(ctx, key)
	return result, err
}

func (c *Client) lookup(parentCtx context.Context, key []byte) (LookupResult, []*answer, error) {
	var result LookupResult
	if !c.enabled() || c.Transport == nil || c.Items == nil {
		return result, nil, ErrOff
	}
	if len(key) != ed25519.PublicKeySize {
		return result, nil, ErrKey
	}
	starts := c.startNodes()
	if len(starts) == 0 {
		return result, nil, ErrNoStart
	}
	target := Target(key)
	ctx, cancel := context.WithTimeout(parentCtx, lookupTimeout)
	defer cancel()
	candidates := make(map[string]*candidate)
	for _, node := range starts {
		if len(candidates) == MaxNodesAsked {
			break
		}
		node.Address = canonicalAddress(node.Address)
		if _, ok := candidates[node.Address]; !ok {
			candidates[node.Address] = &candidate{node: node}
		}
	}
	answers, askedPerIP, conflict := make(map[string]*answer), make(map[string]int), false
	for result.Asked < MaxNodesAsked {
		ordered := slices.Collect(maps.Values(candidates))
		sort.Slice(ordered, func(i, j int) bool { return lessNode(ordered[i].node, ordered[j].node, target) })
		if lookupDone(ordered, result.Asked, askedPerIP) {
			break
		}
		batch, batchIP := make([]*candidate, 0, 4), make(map[string]int)
		tryAdd := func(next *candidate, limit int) bool {
			if next.asked || slices.Contains(batch, next) {
				return false
			}
			ip := nodeIP(next.node.Address)
			if ip != "" && askedPerIP[ip]+batchIP[ip] >= MaxPerIP {
				return false
			}
			batch = append(batch, next)
			if ip != "" {
				batchIP[ip]++
			}
			return len(batch) == limit || result.Asked+len(batch) == MaxNodesAsked
		}
		if result.Asked == 0 {
			for _, next := range ordered {
				if next.node.ID == (ID{}) && tryAdd(next, 4) {
					break
				}
			}
		}
		for _, next := range ordered {
			if len(batch) >= LookupWidth || result.Asked+len(batch) == MaxNodesAsked {
				break
			}
			if tryAdd(next, LookupWidth) {
				break
			}
		}
		if len(batch) == 0 {
			break
		}
		type batchAnswer struct {
			next     *candidate
			response getAnswer
			err      error
		}
		completed := make(chan batchAnswer, len(batch))
		var wg sync.WaitGroup
		startFailed := false
		for _, next := range batch {
			if !c.startTask(&wg, func() {
				response, err := c.get(ctx, next.node, target)
				completed <- batchAnswer{next, response, err}
			}) {
				startFailed = true
				break
			}
			next.asked = true
			if ip := nodeIP(next.node.Address); ip != "" {
				askedPerIP[ip]++
			}
			result.Asked++
		}
		wg.Wait()
		close(completed)
		for done := range completed {
			if done.err != nil {
				result.Failed = append(result.Failed, done.next.node)
				continue
			}
			done.next.node.ID, done.next.answered = done.response.id, true
			result.Answered++
			answers[done.next.node.Address] = &answer{done.next.node, done.response.token}
			if done.response.item != nil {
				if err := c.Items.Add(*done.response.item); err != nil {
					done.response.itemErr = err
				}
			}
			if errors.Is(done.response.itemErr, ErrConflict) {
				conflict = true
			}
			for _, node := range done.response.nodes {
				if c.allowedAnswer(node.Address) {
					node.Address = canonicalAddress(node.Address)
					if _, ok := candidates[node.Address]; !ok {
						candidates[node.Address] = &candidate{node: node}
					}
				}
			}
		}
		if startFailed {
			return result, nil, ErrOff
		}
		if parentCtx.Err() != nil {
			return result, nil, parentCtx.Err()
		}
		if ctx.Err() != nil {
			break
		}
	}
	orderedAnswers := slices.Collect(maps.Values(answers))
	sort.Slice(orderedAnswers, func(i, j int) bool { return lessNode(orderedAnswers[i].node, orderedAnswers[j].node, target) })
	orderedAnswers = orderedAnswers[:min(len(orderedAnswers), ClosestCount)]
	for _, a := range orderedAnswers {
		result.Closest = append(result.Closest, a.node)
	}
	if result.Answered > 0 {
		if item, ok := c.Items.Get(key); ok {
			result.Item = &item
			return result, orderedAnswers, nil
		}
	}
	if conflict {
		return result, orderedAnswers, ErrConflict
	}
	return result, orderedAnswers, ErrNotFound
}

func parseHostPort(address string) (netip.Addr, uint16, bool) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return ap.Addr().WithZone("").Unmap(), ap.Port(), true
}

func canonicalAddress(address string) string {
	if ip, port, ok := parseHostPort(address); ok {
		return netip.AddrPortFrom(ip, port).String()
	}
	return address
}

func nodeIP(address string) string {
	if ip, _, ok := parseHostPort(address); ok {
		return ip.String()
	}
	return ""
}

// PublicDHTIP reports whether ip is a public unicast address allowed for DHT traffic.
func PublicDHTIP(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	return ip.IsValid() && mesh.MayConnect(ip, "public") && ip.IsGlobalUnicast()
}

func (c *Client) allowedAnswer(address string) bool {
	ip, _, ok := parseHostPort(address)
	return ok && (PublicDHTIP(ip) || c.AllowLocal && ip.IsLoopback())
}

func lookupDone(ordered []*candidate, asked int, askedPerIP map[string]int) bool {
	if asked == 0 || len(ordered) == 0 {
		return false
	}
	answered, allAsked, seen, closestDone := 0, true, 0, true
	for _, next := range ordered {
		ip := nodeIP(next.node.Address)
		skipped := next.asked && !next.answered || !next.asked && ip != "" && askedPerIP[ip] >= MaxPerIP
		if next.answered {
			answered++
		}
		if !next.asked && !skipped {
			allAsked = false
		}
		if !skipped && seen < ClosestCount {
			if !next.answered {
				closestDone = false
			}
			seen++
		}
	}
	return allAsked || answered >= ClosestCount && closestDone
}

func lessNode(a, b Node, target ID) bool {
	if aOK, bOK := ConformsBEP42(a.ID, a.Address), ConformsBEP42(b.ID, b.Address); aOK != bOK {
		return aOK
	}
	for i := range target {
		if x, y := a.ID[i]^target[i], b.ID[i]^target[i]; x != y {
			return x < y
		}
	}
	if a.ID != b.ID {
		return bytes.Compare(a.ID[:], b.ID[:]) < 0
	}
	return a.Address < b.Address
}

func (c *Client) rpc(ctx context.Context, address, method string, args map[string]bvalue) (map[string]bvalue, ID, error) {
	tx := c.transaction()
	request := encode(bvalue{kind: bdict, dict: map[string]bvalue{
		"a": {kind: bdict, dict: args}, "q": bstr([]byte(method)), "ro": bnum(1), "t": bstr(tx), "y": bstr([]byte("q")),
	}})
	qctx, cancel := context.WithTimeout(ctx, QuestionTimeout)
	defer cancel()
	body, err := c.Transport.Query(qctx, address, request)
	if err != nil {
		return nil, ID{}, err
	}
	top, err := parseBencode(body)
	if err != nil || top.kind != bdict {
		return nil, ID{}, ErrMalformed
	}
	gotTx, txOK := dictString(top.dict, "t")
	y, _ := dictString(top.dict, "y")
	r, ok := top.dict["r"]
	rawID, idOK := dictString(r.dict, "id")
	if !txOK || !bytes.Equal(gotTx, tx) || string(y) != "r" || !ok || r.kind != bdict || !idOK || len(rawID) != 20 {
		return nil, ID{}, ErrMalformed
	}
	var id ID
	copy(id[:], rawID)
	return r.dict, id, nil
}

func (c *Client) get(ctx context.Context, node Node, target ID) (getAnswer, error) {
	var out getAnswer
	rdict, id, err := c.rpc(ctx, node.Address, "get", map[string]bvalue{"id": bstr(c.NodeID[:]), "target": bstr(target[:])})
	if err != nil {
		return out, err
	}
	out.id = id
	if token, ok := dictString(rdict, "token"); ok && len(token) <= 256 {
		out.token = bytes.Clone(token)
	}
	if _, k := rdict["k"]; k || rdict["seq"].kind != 0 || rdict["sig"].kind != 0 || rdict["v"].kind != 0 {
		if item, err := itemFromDict(rdict); err != nil {
			out.itemErr = err
		} else if err := VerifyItem(item, target, c.Verify); err != nil {
			out.itemErr = err
		} else {
			out.item = &item
		}
	}
	for _, spec := range []struct {
		key   string
		width int
	}{{"nodes", 26}, {"nodes6", 38}} {
		if raw, ok := dictString(rdict, spec.key); ok {
			nodes, err := compactNodes(raw, spec.width)
			if err != nil {
				if out.item != nil {
					return out, nil
				}
				return out, err
			}
			out.nodes = append(out.nodes, nodes...)
		}
	}
	return out, nil
}

func compactNodes(raw []byte, width int) ([]Node, error) {
	if len(raw)%width != 0 {
		return nil, ErrMalformed
	}
	if len(raw)/width > ClosestCount {
		return nil, ErrLimit
	}
	out := make([]Node, 0, len(raw)/width)
	for ; len(raw) != 0; raw = raw[width:] {
		var node Node
		copy(node.ID[:], raw)
		port := binary.BigEndian.Uint16(raw[width-2 : width])
		if port == 0 {
			return nil, ErrMalformed
		}
		node.Address = net.JoinHostPort(net.IP(raw[20:width-2]).String(), strconv.Itoa(int(port)))
		out = append(out, node)
	}
	return out, nil
}

func (c *Client) Publish(ctx context.Context, item Item) (PublishResult, error) {
	var result PublishResult
	if !c.enabled() {
		return result, ErrOff
	}
	c.mu.Lock()
	if c.publish == nil {
		c.publish = make(chan struct{}, 1)
	}
	publish := c.publish
	c.mu.Unlock()
	select {
	case publish <- struct{}{}:
		defer func() { <-publish }()
	case <-ctx.Done():
		return result, ctx.Err()
	}
	if c.Transport == nil || c.Items == nil {
		return result, ErrOff
	}
	if len(c.startNodes()) == 0 {
		return result, ErrNoStart
	}
	target, now := Target(item.Key), c.now()
	c.mu.Lock()
	if last, ok := c.lastPut[target]; ok {
		if now.Before(last) {
			delete(c.lastPut, target)
		} else if now.Sub(last) < PutInterval {
			c.mu.Unlock()
			return result, ErrRate
		}
	}
	c.mu.Unlock()
	if err := c.Items.Add(item); err != nil {
		return result, err
	}
	lookup, answers, err := c.lookup(ctx, item.Key)
	result.LookupQuestions, result.Closest, result.Failed = lookup.Asked, lookup.Closest, lookup.Failed
	if err != nil && !errors.Is(err, ErrNotFound) {
		return result, err
	}
	answers = slices.DeleteFunc(answers, func(a *answer) bool { return len(a.token) == 0 })
	answers = answers[:min(len(answers), ClosestCount)]
	if len(answers) == 0 {
		return result, ErrNotFound
	}
	putCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	var mu sync.Mutex
	for start := 0; start < len(answers); start += LookupWidth {
		var wg sync.WaitGroup
		startFailed := false
		for _, a := range answers[start:min(start+LookupWidth, len(answers))] {
			if !c.startTask(&wg, func() {
				err := c.put(putCtx, a.node, a.token, item)
				mu.Lock()
				result.PutQuestions++
				if err == nil {
					result.Stored++
				}
				mu.Unlock()
			}) {
				startFailed = true
				break
			}
		}
		wg.Wait()
		if startFailed {
			return result, ErrOff
		}
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if putCtx.Err() != nil {
			break
		}
	}
	if result.Stored == 0 {
		if putCtx.Err() != nil {
			return result, putCtx.Err()
		}
		return result, ErrNotFound
	}
	c.mu.Lock()
	if c.lastPut == nil {
		c.lastPut = make(map[ID]time.Time)
	}
	c.lastPut[target] = c.now()
	c.mu.Unlock()
	return result, nil
}

func (c *Client) put(ctx context.Context, node Node, token []byte, item Item) error {
	_, _, err := c.rpc(ctx, node.Address, "put", map[string]bvalue{
		"id": bstr(c.NodeID[:]), "k": bstr(item.Key), "seq": bnum(item.Seq),
		"sig": bstr(item.Sig), "token": bstr(token), "v": bstr(item.Value),
	})
	return err
}

func (c *Client) PublishCard(ctx context.Context, private ed25519.PrivateKey, card []byte) (PublishResult, error) {
	seq := c.now().Unix()
	if c.Items != nil && len(private) == ed25519.PrivateKeySize {
		if last, ok := c.Items.Sequence(private[32:]); ok && last >= seq {
			seq = last + 1
		}
	}
	item, err := NewItem(private, seq, card)
	if err != nil {
		return PublishResult{}, err
	}
	return c.Publish(ctx, item)
}

func bep42Sum(ip net.IP, r byte) uint32 {
	raw, mask := ip.To4(), []byte{0x03, 0x0f, 0x3f, 0xff}
	if raw == nil {
		raw, mask = ip.To16()[:8], []byte{0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff}
	}
	raw = bytes.Clone(raw)
	for i := range raw {
		raw[i] &= mask[i]
	}
	raw[0] |= (r & 7) << 5
	return crc32.Checksum(raw, crc32.MakeTable(crc32.Castagnoli))
}

// RandomNodeID draws a random 20-byte DHT node ID, conforming to BEP 42 when ip is a known public address.
func RandomNodeID(ip netip.Addr) ID {
	var id ID
	_, _ = rand.Read(id[:])
	if ip.IsValid() {
		if ip = ip.WithZone("").Unmap(); PublicDHTIP(ip) {
			sum := bep42Sum(ip.AsSlice(), id[19])
			id[0], id[1], id[2] = byte(sum>>24), byte(sum>>16), byte(sum>>8)&0xf8|id[2]&0x07
		}
	}
	return id
}

func ConformsBEP42(id ID, address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	sum := bep42Sum(ip, id[19])
	return id[0] == byte(sum>>24) && id[1] == byte(sum>>16) && id[2]&0xf8 == byte(sum>>8)&0xf8
}
