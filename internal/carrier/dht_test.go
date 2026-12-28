package carrier

import (
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testDHTNode struct {
	node     Node
	gone     bool
	behavior string
	routes   []Node
	items    map[ID]Item
	old      *Item
	other    *Item
}

type testDHT struct {
	mu        sync.Mutex
	nodes     map[string]*testDHTNode
	questions atomic.Int64
	puts      atomic.Int64
}

func newTestDHT(count int) *testDHT {
	network := &testDHT{nodes: make(map[string]*testDHTNode)}
	all := make([]Node, count)
	for i := 0; i < count; i++ {
		id := sha1.Sum([]byte(fmt.Sprintf("dht-node-%d", i)))
		all[i] = Node{ID: id, Address: net.JoinHostPort(fmt.Sprintf("192.0.2.%d", i+1), strconv.Itoa(10000+i))}
		network.nodes[all[i].Address] = &testDHTNode{node: all[i], items: make(map[ID]Item)}
	}
	for _, current := range network.nodes {
		for _, node := range all {
			if node != current.node {
				current.routes = append(current.routes, node)
			}
		}
	}
	return network
}

func (n *testDHT) Query(ctx context.Context, address string, request []byte) ([]byte, error) {
	n.questions.Add(1)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	top, err := parseBencode(request)
	if err != nil || top.kind != bdict {
		return nil, ErrMalformed
	}
	ro, ok := dictInt(top.dict, "ro")
	if !ok || ro != 1 {
		return nil, errors.New("missing read-only marker")
	}
	tx, _ := dictString(top.dict, "t")
	query, _ := dictString(top.dict, "q")
	n.mu.Lock()
	defer n.mu.Unlock()
	node := n.nodes[address]
	if node == nil || node.gone || node.behavior == "nothing" {
		return nil, errors.New("no answer")
	}
	if node.behavior == "garbage" {
		return []byte("not bencode"), nil
	}
	response := map[string]bvalue{"id": bstr(node.node.ID[:])}
	if string(query) == "get" {
		response["token"] = bstr([]byte("token:" + address))
		routes := append([]Node(nil), node.routes...)
		if node.behavior == "many" {
			for len(routes) < 9 {
				id := sha1.Sum([]byte(fmt.Sprintf("extra-%d", len(routes))))
				routes = append(routes, Node{ID: id, Address: net.JoinHostPort("203.0.113.1", strconv.Itoa(20000+len(routes)))})
			}
		}
		args := top.dict["a"].dict
		targetRaw, _ := dictString(args, "target")
		var target ID
		copy(target[:], targetRaw)
		sortTestNodes(routes, target)
		if node.behavior != "many" && len(routes) > 8 {
			routes = routes[:8]
		}
		response["nodes"] = bstr(testCompactNodes(routes))
		item, held := node.items[target]
		switch node.behavior {
		case "old":
			if node.old != nil {
				item, held = *node.old, true
			}
		case "badsig":
			item.Sig = bytesClone(item.Sig)
			if len(item.Sig) != 0 {
				item.Sig[0]++
			}
		case "other":
			if node.other != nil {
				item, held = *node.other, true
			}
		}
		if held {
			response["k"] = bstr(item.Key)
			response["seq"] = bnum(item.Seq)
			response["sig"] = bstr(item.Sig)
			response["v"] = bstr(item.Value)
		}
	} else if string(query) == "put" {
		n.puts.Add(1)
		args := top.dict["a"].dict
		token, _ := dictString(args, "token")
		if string(token) != "token:"+address {
			return nil, errors.New("bad token")
		}
		item, err := itemFromDict(args)
		if err != nil {
			return nil, err
		}
		node.items[Target(item.Key)] = cloneItem(item)
	} else {
		return nil, errors.New("unknown query")
	}
	return encode(bvalue{kind: bdict, dict: map[string]bvalue{
		"r": {kind: bdict, dict: response}, "t": bstr(tx), "y": bstr([]byte("r")),
	}}), nil
}

func bytesClone(in []byte) []byte { return append([]byte(nil), in...) }

func sortTestNodes(nodes []Node, target ID) {
	for i := 1; i < len(nodes); i++ {
		for j := i; j > 0 && lessNode(nodes[j], nodes[j-1], target); j-- {
			nodes[j], nodes[j-1] = nodes[j-1], nodes[j]
		}
	}
}

func testCompactNodes(nodes []Node) []byte {
	out := make([]byte, 0, 26*len(nodes))
	for _, node := range nodes {
		out = append(out, node.ID[:]...)
		host, port, err := net.SplitHostPort(node.Address)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host).To4()
		if ip == nil {
			continue
		}
		out = append(out, ip...)
		var p [2]byte
		portNumber, _ := strconv.Atoi(port)
		binary.BigEndian.PutUint16(p[:], uint16(portNumber))
		out = append(out, p[:]...)
	}
	return out
}

func testClient(network *testDHT, starts []Node) *Client {
	client := &Client{Transport: network, NodeID: sha1.Sum([]byte("reader")), Starts: starts}
	client.Enable()
	return client
}

func firstNodes(network *testDHT, start, count int) []Node {
	out := make([]Node, 0, count)
	for i := start; i < start+count; i++ {
		address := net.JoinHostPort(fmt.Sprintf("192.0.2.%d", i+1), strconv.Itoa(10000+i))
		out = append(out, network.nodes[address].node)
	}
	return out
}

func TestDHTNormalLookupAndHalfGone(t *testing.T) {
	for _, halfGone := range []bool{false, true} {
		t.Run(fmt.Sprintf("half-gone-%v", halfGone), func(t *testing.T) {
			network := newTestDHT(200)
			if halfGone {
				for i := 0; i < 100; i++ {
					network.nodes[firstNodes(network, i, 1)[0].Address].gone = true
				}
			}
			item, _ := NewItem(testKey(t, 10), 1, []byte("current card"))
			publisher := testClient(network, firstNodes(network, 100, 8))
			published, err := publisher.Publish(context.Background(), item)
			if err != nil || published.Stored != 8 {
				t.Fatalf("publish: %+v, %v", published, err)
			}
			reader := testClient(network, firstNodes(network, 108, 8))
			result, err := reader.Lookup(context.Background(), item.Key)
			if err != nil || result.Item == nil || string(result.Item.Value) != "current card" {
				t.Fatalf("lookup: %+v, %v", result, err)
			}
			if result.Asked == 0 || result.Asked > 64 || len(result.Closest) > 8 {
				t.Fatalf("bounds: %+v", result)
			}
			if _, err := publisher.Publish(context.Background(), item); !errors.Is(err, ErrRate) {
				t.Fatalf("second put within hour: %v", err)
			}
		})
	}
}

func TestDHTRejectsBadAnswers(t *testing.T) {
	for _, behavior := range []string{"old", "badsig", "other", "garbage", "many", "nothing"} {
		t.Run(behavior, func(t *testing.T) {
			network := newTestDHT(2)
			latest, _ := NewItem(testKey(t, 11), 2, []byte("latest"))
			old, _ := NewItem(testKey(t, 11), 1, []byte("old"))
			other, _ := NewItem(testKey(t, 12), 3, []byte("other"))
			nodes := firstNodes(network, 0, 2)
			network.nodes[nodes[0].Address].items[Target(latest.Key)] = latest
			bad := network.nodes[nodes[1].Address]
			bad.behavior = behavior
			bad.items[Target(latest.Key)] = latest
			bad.old = &old
			bad.other = &other
			result, err := testClient(network, nodes).Lookup(context.Background(), latest.Key)
			if err != nil || result.Item == nil || result.Item.Seq != 2 || string(result.Item.Value) != "latest" {
				t.Fatalf("accepted bad answer or lost honest answer: %+v, %v", result, err)
			}
		})
	}
}

func TestDHTReportsEqualSequenceConflict(t *testing.T) {
	network := newTestDHT(2)
	private := testKey(t, 13)
	one, _ := NewItem(private, 9, []byte("one"))
	two, _ := NewItem(private, 9, []byte("two"))
	nodes := firstNodes(network, 0, 2)
	network.nodes[nodes[0].Address].items[Target(private[32:])] = one
	network.nodes[nodes[1].Address].items[Target(private[32:])] = two
	result, err := testClient(network, nodes).Lookup(context.Background(), private[32:])
	if !errors.Is(err, ErrConflict) || result.Item != nil {
		t.Fatalf("conflict: %+v, %v", result, err)
	}
}

func TestDHTQuestionLimits(t *testing.T) {
	starts := make([]Node, 65)
	for i := range starts {
		starts[i] = Node{ID: sha1.Sum([]byte(fmt.Sprintf("dead-%d", i))), Address: fmt.Sprintf("dead-%d", i)}
	}
	client := &Client{Transport: TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
		return nil, errors.New("dead")
	}), Starts: starts}
	client.Enable()
	result, err := client.Lookup(context.Background(), testKey(t, 14)[32:])
	if !errors.Is(err, ErrNotFound) || result.Asked != 64 {
		t.Fatalf("asked %d, %v", result.Asked, err)
	}
	if _, err := (&Client{}).Lookup(context.Background(), testKey(t, 14)[32:]); !errors.Is(err, ErrOff) {
		t.Fatalf("zero client: %v", err)
	}
}

func TestDHTThreeQuestionsAtOnceAndDeadline(t *testing.T) {
	entered := make(chan struct{}, 3)
	release := make(chan struct{})
	transport := TransportFunc(func(ctx context.Context, _ string, _ []byte) ([]byte, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 2*time.Second {
			return nil, errors.New("missing question deadline")
		}
		entered <- struct{}{}
		<-release
		return nil, errors.New("dead")
	})
	starts := make([]Node, 3)
	for i := range starts {
		starts[i] = Node{ID: sha1.Sum([]byte{byte(i)}), Address: strconv.Itoa(i)}
	}
	client := &Client{Transport: transport, Starts: starts}
	client.Enable()
	done := make(chan error, 1)
	go func() {
		_, err := client.Lookup(context.Background(), testKey(t, 15)[32:])
		done <- err
	}()
	for i := 0; i < 3; i++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("did not issue three questions")
		}
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestBEP42Vectors(t *testing.T) {
	vectors := []struct {
		ip   string
		rand byte
		id   string
	}{
		{"124.31.75.21", 1, "5fbfbff10c5d6a4ec8a88e4c6ab4c28b95eee401"},
		{"21.75.31.124", 86, "5a3ce9c14e7a08645677bbd1cfe7d8f956d53256"},
		{"65.23.51.170", 22, "a5d43220bc8f112a3d426c84764f8c2a1150e616"},
		{"84.124.73.14", 65, "1b0321dd1bb1fe518101ceef99462b947a01ff41"},
		{"43.213.53.83", 90, "e56f6cbf5b7c4be0237986d5243b87aa6d51305a"},
	}
	for _, vector := range vectors {
		raw, _ := hex.DecodeString(vector.id)
		var id ID
		copy(id[:], raw)
		address := net.JoinHostPort(vector.ip, "6881")
		if !ConformsBEP42(id, address) || id[19] != vector.rand {
			t.Errorf("valid ID rejected for %s", vector.ip)
		}
		id[0] ^= 1
		if ConformsBEP42(id, address) {
			t.Errorf("invalid ID accepted for %s", vector.ip)
		}
	}
}

func TestCompactNodeLimit(t *testing.T) {
	network := newTestDHT(10)
	nodes := firstNodes(network, 0, 9)
	if _, err := compactNodes(testCompactNodes(nodes[:8]), 26); err != nil {
		t.Fatalf("eight nodes: %v", err)
	}
	if _, err := compactNodes(testCompactNodes(nodes), 26); !errors.Is(err, ErrLimit) {
		t.Fatalf("nine nodes: %v", err)
	}
	if _, err := compactNodes(make([]byte, 25), 26); !errors.Is(err, ErrMalformed) {
		t.Fatalf("partial node: %v", err)
	}
}

func TestRecoveryAfterAllAddressesChange(t *testing.T) {
	network := newTestDHT(200)
	keys := make([]ed25519.PrivateKey, 30)
	for i := range keys {
		keys[i] = testKey(t, byte(40+i))
	}
	expected := make(map[string]string, 20)
	for i := 0; i < 20; i++ {
		item, _ := NewItem(keys[i], 1, []byte(fmt.Sprintf("new-address-%d", i)))
		expected[string(item.Key)] = string(item.Value)
		client := testClient(network, firstNodes(network, i, 8))
		if _, err := client.Publish(context.Background(), item); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	found, totalQuestions, mostQuestions := 0, 0, 0
	for seeker := 0; seeker < 30; seeker++ {
		client := testClient(network, firstNodes(network, 30+seeker, 8))
		questions := 0
		clock := &fakeClock{now: time.Unix(0, 0)}
		recovery := &Recovery{Clock: clock, Lookup: func(ctx context.Context, key []byte) (Item, error) {
			result, err := client.Lookup(ctx, key)
			questions += result.Asked
			if err != nil || result.Item == nil {
				return Item{}, ErrNotFound
			}
			if want := expected[string(key)]; string(result.Item.Value) != want {
				t.Fatalf("seeker %d got %q, want %q", seeker, result.Item.Value, want)
			}
			return *result.Item, nil
		}}
		for keyIndex, key := range keys {
			if keyIndex != seeker {
				if err := recovery.Remember(key[32:]); err != nil {
					t.Fatal(err)
				}
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		foundOne := false
		recovery.OnResult = func(_ []byte, _ Item, err error) {
			if err == nil {
				foundOne = true
				cancel()
			}
		}
		recovery.Enable()
		err := recovery.Run(ctx)
		cancel()
		if !errors.Is(err, context.Canceled) || !foundOne {
			t.Fatalf("seeker %d found=%v: %v", seeker, foundOne, err)
		}
		found++
		totalQuestions += questions
		if questions > mostQuestions {
			mostQuestions = questions
		}
	}
	if found != 30 {
		t.Fatalf("only %d of 30 found an honest node", found)
	}
	t.Logf("30/30 found an honest node; %d recovery questions total, at most %d per seeker", totalQuestions, mostQuestions)
}

func TestDHTBootstrapAddressWithoutNodeID(t *testing.T) {
	network := newTestDHT(1)
	start := firstNodes(network, 0, 1)[0]
	item, _ := NewItem(testKey(t, 80), 1, []byte("card"))
	network.nodes[start.Address].items[Target(item.Key)] = item
	client := testClient(network, []Node{{Address: start.Address}})
	result, err := client.Lookup(context.Background(), item.Key)
	if err != nil || result.Item == nil || len(result.Closest) != 1 || result.Closest[0].ID != start.ID {
		t.Fatalf("bootstrap: %+v, %v", result, err)
	}
}

func TestDHTNoDefaultStartAndPublishClock(t *testing.T) {
	client := &Client{Transport: newTestDHT(1)}
	client.Enable()
	if _, err := client.Lookup(context.Background(), testKey(t, 81)[32:]); !errors.Is(err, ErrNoStart) {
		t.Fatalf("default start appeared: %v", err)
	}
	network := newTestDHT(8)
	now := time.Unix(123456, 0)
	publisher := testClient(network, firstNodes(network, 0, 8))
	publisher.Now = func() time.Time { return now }
	if _, err := publisher.PublishCard(context.Background(), testKey(t, 81), []byte("card")); err != nil {
		t.Fatal(err)
	}
	target := Target(testKey(t, 81)[32:])
	for _, node := range network.nodes {
		if item, ok := node.items[target]; ok && item.Seq != 123456 {
			t.Fatalf("sequence %d", item.Seq)
		}
	}
	now = now.Add(59 * time.Minute)
	if _, err := publisher.PublishCard(context.Background(), testKey(t, 81), []byte("card")); !errors.Is(err, ErrRate) {
		t.Fatalf("second put before hour: %v", err)
	}
	now = now.Add(time.Minute)
	if _, err := publisher.PublishCard(context.Background(), testKey(t, 81), []byte("card")); err != nil {
		t.Fatalf("put at one hour: %v", err)
	}
}
