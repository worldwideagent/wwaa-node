package carrier

import (
	"context"
	"crypto/sha1"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func TestReview3LookupSkipsFailedClosest(t *testing.T) {
	private := testKey(t, 210)
	item, _ := NewItem(private, 1, []byte("card"))
	target := Target(item.Key)

	deadID := target
	deadID[19] ^= 1
	starts := []Node{{ID: deadID, Address: "192.0.2.1:6881"}}
	live := map[string]Node{}
	for i := 0; i < 8; i++ {
		id := target
		id[19] ^= byte(i + 2)
		n := Node{ID: id, Address: fmt.Sprintf("192.0.2.%d:6881", i+2)}
		starts = append(starts, n)
		live[n.Address] = n
	}
	for i := 0; i < 30; i++ {
		id := target
		id[0] ^= byte(0x80 + i)
		starts = append(starts, Node{ID: id, Address: fmt.Sprintf("198.51.100.%d:6881", i+1)})
	}
	var asked atomic.Int32
	tr := TransportFunc(func(_ context.Context, addr string, req []byte) ([]byte, error) {
		asked.Add(1)
		n, ok := live[addr]
		if !ok {
			return nil, errors.New("dead")
		}
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: map[string]bvalue{
				"id": bstr(n.ID[:]), "k": bstr(item.Key), "seq": bnum(item.Seq), "sig": bstr(item.Sig), "v": bstr(item.Value),
			}},
			"t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})
	c := &Client{Transport: tr, Starts: starts}
	c.Enable()
	res, err := c.Lookup(context.Background(), item.Key)
	if err != nil || res.Item == nil {
		t.Fatalf("lookup failed: %+v, err=%v", res, err)
	}
	if got := asked.Load(); got != 9 {
		t.Fatalf("asked %d nodes with 1 dead closest + 8 live, want 9", got)
	}
}

func TestReview3LookupTimeoutReturnsPartialAndPublishPuts(t *testing.T) {
	old := lookupTimeout
	lookupTimeout = 60 * time.Millisecond
	defer func() { lookupTimeout = old }()

	private := testKey(t, 211)
	item, _ := NewItem(private, 1, []byte("partial-card"))
	target := Target(item.Key)
	holder := Node{ID: sha1.Sum([]byte("holder")), Address: "192.0.2.10:6881"}
	silent := make([]Node, 6)
	for i := range silent {
		id := target
		id[19] ^= byte(i + 1)
		silent[i] = Node{ID: id, Address: fmt.Sprintf("198.51.100.%d:6881", i+1)}
	}
	tr := TransportFunc(func(ctx context.Context, addr string, req []byte) ([]byte, error) {
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		q, _ := dictString(top.dict, "q")
		if addr != holder.Address {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if string(q) == "put" {
			return encode(bvalue{kind: bdict, dict: map[string]bvalue{
				"r": {kind: bdict, dict: map[string]bvalue{"id": bstr(holder.ID[:])}},
				"t": bstr(tx), "y": bstr([]byte("r")),
			}}), nil
		}
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: map[string]bvalue{
				"id": bstr(holder.ID[:]), "token": bstr([]byte("tok")), "nodes": bstr(testCompactNodes(silent)),
				"k": bstr(item.Key), "seq": bnum(item.Seq), "sig": bstr(item.Sig), "v": bstr(item.Value),
			}},
			"t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})
	c := &Client{Transport: tr, Starts: []Node{holder}}
	c.Enable()
	res, err := c.Lookup(context.Background(), item.Key)
	if err != nil || res.Item == nil || string(res.Item.Value) != "partial-card" || len(res.Closest) != 1 {
		t.Fatalf("lookup timeout dropped received item: res=%+v err=%v", res, err)
	}

	pub := &Client{Transport: tr, Starts: []Node{holder}}
	pub.Enable()
	item2, _ := NewItem(private, 2, []byte("published-card"))
	pres, err := pub.Publish(context.Background(), item2)
	if err != nil || pres.Stored != 1 {
		t.Fatalf("publish after timed-out lookup failed: res=%+v err=%v", pres, err)
	}
}

func TestReview3LookupNoStaleItemWithoutAnswer(t *testing.T) {
	private := testKey(t, 212)
	item, _ := NewItem(private, 1, []byte("stale"))
	reader := NewReader(nil)
	if err := reader.Add(item); err != nil {
		t.Fatal(err)
	}
	c := &Client{
		Transport: TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
			return nil, errors.New("offline")
		}),
		Starts: []Node{{Address: "192.0.2.50:6881"}},
		Items:  reader,
	}
	c.Enable()
	res, err := c.Lookup(context.Background(), item.Key)
	if !errors.Is(err, ErrNotFound) || res.Item != nil {
		t.Fatalf("stale item returned without any answer: res=%+v err=%v", res, err)
	}
}

func TestReview3OneQuestionPerAddrAndFourPerIP(t *testing.T) {
	private := testKey(t, 213)
	target := Target(private[32:])
	start := Node{ID: sha1.Sum([]byte("start-dup")), Address: "192.0.2.1:6881"}

	// Build 8 IPv4 entries and 8 IPv4-mapped IPv6 entries all pointing to 203.0.113.9:6881 with distinct IDs.
	var v4, v6 []byte
	for i := 0; i < 8; i++ {
		id4 := target
		id4[19] ^= byte(i + 1)
		v4 = append(v4, id4[:]...)
		v4 = append(v4, 203, 0, 113, 9, 0x1a, 0xe1) // port 6881
		id6 := target
		id6[19] ^= byte(i + 17)
		v6 = append(v6, id6[:]...)
		v6 = append(v6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 9, 0x1a, 0xe1)
	}
	var dupAsked atomic.Int32
	tr := TransportFunc(func(_ context.Context, addr string, req []byte) ([]byte, error) {
		if addr == "203.0.113.9:6881" {
			dupAsked.Add(1)
			return nil, errors.New("dead")
		}
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: map[string]bvalue{
				"id": bstr(start.ID[:]), "nodes": bstr(v4), "nodes6": bstr(v6),
			}},
			"t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})
	c := &Client{Transport: tr, Starts: []Node{start}}
	c.Enable()
	_, _ = c.Lookup(context.Background(), private[32:])
	if got := dupAsked.Load(); got != 1 {
		t.Fatalf("203.0.113.9:6881 asked %d times across 16 IDs, want 1", got)
	}

	// Now refer to 8 different ports on the same IP 203.0.113.10: at most MaxPerIP (4) may be asked.
	var ports []Node
	for i := 0; i < 8; i++ {
		id := target
		id[19] ^= byte(i + 1)
		ports = append(ports, Node{ID: id, Address: fmt.Sprintf("203.0.113.10:%d", 7001+i)})
	}
	var sameIPAsked atomic.Int32
	tr2 := TransportFunc(func(_ context.Context, addr string, req []byte) ([]byte, error) {
		if addr != start.Address {
			sameIPAsked.Add(1)
			return nil, errors.New("dead")
		}
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: map[string]bvalue{
				"id": bstr(start.ID[:]), "nodes": bstr(testCompactNodes(ports)),
			}},
			"t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})
	c2 := &Client{Transport: tr2, Starts: []Node{start}}
	c2.Enable()
	_, _ = c2.Lookup(context.Background(), private[32:])
	if got := sameIPAsked.Load(); got != MaxPerIP {
		t.Fatalf("same IP asked %d times across 8 ports, want %d", got, MaxPerIP)
	}
}

func TestReview3WrongClaimedIDDoesNotHideHolder(t *testing.T) {
	private := testKey(t, 214)
	item, _ := NewItem(private, 1, []byte("found-it"))
	target := Target(item.Key)
	start := Node{ID: sha1.Sum([]byte("start-liar")), Address: "192.0.2.1:6881"}
	realID := sha1.Sum([]byte("honest-holder-real-id"))
	wrongID := target
	wrongID[19] ^= 1
	holderAddr := "198.51.100.44:6881"

	tr := TransportFunc(func(_ context.Context, addr string, req []byte) ([]byte, error) {
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		if addr == start.Address {
			return encode(bvalue{kind: bdict, dict: map[string]bvalue{
				"r": {kind: bdict, dict: map[string]bvalue{
					"id":    bstr(start.ID[:]),
					"nodes": bstr(testCompactNodes([]Node{{ID: wrongID, Address: holderAddr}})),
				}},
				"t": bstr(tx), "y": bstr([]byte("r")),
			}}), nil
		}
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: map[string]bvalue{
				"id": bstr(realID[:]), "k": bstr(item.Key), "seq": bnum(item.Seq), "sig": bstr(item.Sig), "v": bstr(item.Value),
			}},
			"t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})
	c := &Client{Transport: tr, Starts: []Node{start}}
	c.Enable()
	res, err := c.Lookup(context.Background(), item.Key)
	if err != nil || res.Item == nil || string(res.Item.Value) != "found-it" {
		t.Fatalf("wrong claimed ID hid honest holder: res=%+v err=%v", res, err)
	}
	foundReal := false
	for _, n := range res.Closest {
		if n.Address == holderAddr && n.ID == realID {
			foundReal = true
		}
	}
	if !foundReal {
		t.Fatalf("closest did not adopt responder's real ID: %+v", res.Closest)
	}
}

func TestReview3AnswerAddressesMustBePublicUnicast(t *testing.T) {
	private := testKey(t, 215)
	target := Target(private[32:])
	start := Node{ID: sha1.Sum([]byte("start-addr")), Address: "192.0.2.1:6881"}
	badAddrs := []string{
		"255.255.255.255:6881",
		"224.0.0.1:6881",
		"127.0.0.1:6881",
		"169.254.169.254:53",
		"192.168.1.1:6881",
		"10.0.0.1:6881",
		"100.64.0.1:6881",
	}
	goodAddr := "198.51.100.9:6881"
	var referral []Node
	for i, a := range append(badAddrs, goodAddr) {
		id := target
		id[19] ^= byte(i + 1)
		referral = append(referral, Node{ID: id, Address: a})
	}
	asked := map[string]bool{}
	var mu sync.Mutex
	tr := TransportFunc(func(_ context.Context, addr string, req []byte) ([]byte, error) {
		mu.Lock()
		asked[addr] = true
		mu.Unlock()
		if addr != start.Address {
			return nil, errors.New("dead")
		}
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: map[string]bvalue{
				"id": bstr(start.ID[:]), "nodes": bstr(testCompactNodes(referral)),
			}},
			"t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})
	c := &Client{Transport: tr, Starts: []Node{start}}
	c.Enable()
	_, _ = c.Lookup(context.Background(), private[32:])
	for _, bad := range badAddrs {
		if asked[bad] {
			t.Errorf("DHT lookup queried non-public address %s from answer", bad)
		}
	}
	if !asked[goodAddr] {
		t.Fatalf("DHT lookup did not query valid public unicast address %s", goodAddr)
	}
}

func TestReview3RelayMemoryBudget(t *testing.T) {
	// Worst-case memory per stored key (conflict keeps two max-size 995-byte values + key + sig + map/struct overhead).
	const (
		maxValBytes    = MaxEncodedValue - 4 // 995 bytes ("995:" prefix is 4 bytes)
		itemPayload    = 32 + 64 + maxValBytes
		mapBucketExtra = 128
		maxOpenConns   = 2048
		budgetBytes    = 32 << 20
	)
	perConflictEntry := int64(unsafe.Sizeof(readerEntry{})) + 2*itemPayload + mapBucketExtra
	perExpiryEntry := int64(unsafe.Sizeof(ID{})+unsafe.Sizeof(time.Time{})) + mapBucketExtra
	perRateGroup := int64(HTTPRequestsMinute)*int64(unsafe.Sizeof(time.Time{})) + mapBucketExtra
	openReqBytes := int64(maxOpenConns) * int64(MaxItemBytes+1)

	total := int64(MaxHTTPItems)*(perConflictEntry+perExpiryEntry) + int64(maxHTTPGroups)*perRateGroup + openReqBytes
	if total > budgetBytes {
		t.Fatalf("worst-case relay memory %d bytes exceeds 32 MiB (%d)", total, budgetBytes)
	}
}

func TestReview3RandomNodeIDBEP42(t *testing.T) {
	v4 := netip.MustParseAddr("124.31.75.21")
	v6 := netip.MustParseAddr("2001:db8::1")
	id1 := RandomNodeID(v4)
	id2 := RandomNodeID(v4)
	if id1 == id2 {
		t.Fatal("RandomNodeID returned identical IDs")
	}
	if !ConformsBEP42(id1, "124.31.75.21:6881") || !ConformsBEP42(id2, "124.31.75.21:6881") {
		t.Fatalf("RandomNodeID for IPv4 did not conform to BEP 42")
	}
	id6 := RandomNodeID(v6)
	if !ConformsBEP42(id6, "[2001:db8::1]:6881") {
		t.Fatalf("RandomNodeID for IPv6 did not conform to BEP 42")
	}
}

func TestReview3LookupsSpreadOverHour(t *testing.T) {
	// 1. With a single remembered key, Run must spread lookups over the hour instead of spending all 16 at once.
	clock := &fakeClock{now: time.Unix(0, 0)}
	ctx, cancel := context.WithCancel(context.Background())
	var calls int
	r1 := &Recovery{
		Clock: clock,
		Lookup: func(context.Context, []byte) (Item, error) {
			calls++
			if clock.Now().Sub(time.Unix(0, 0)) >= 10*time.Minute {
				cancel()
			}
			return Item{}, ErrNotFound
		},
	}
	_ = r1.Remember(rememberedKey(1))
	r1.Enable()
	// Run until 10 minutes pass.
	r1.OnResult = func([]byte, Item, error) {
		if clock.Now().Sub(time.Unix(0, 0)) >= 10*time.Minute {
			cancel()
		}
	}
	_ = r1.Run(ctx)
	if calls > 4 {
		t.Fatalf("single key ran %d lookups in 10 minutes, not spread over the hour", calls)
	}

	// 2. With 20 keys, Recover runs initial burst of 4, then at most 1 every 5 minutes up to 16/hour.
	clock2 := &fakeClock{now: time.Unix(0, 0)}
	total := 0
	r2 := &Recovery{
		Clock: clock2,
		Lookup: func(context.Context, []byte) (Item, error) {
			total++
			return Item{}, ErrNotFound
		},
	}
	for i := 0; i < 20; i++ {
		_ = r2.Remember(rememberedKey(100 + i))
	}
	r2.Enable()
	clock2.Advance(ContactSilence)
	res, err := r2.Recover(context.Background())
	if err != nil || res.Attempted != recoveryBurst {
		t.Fatalf("first burst = %d, want %d (err=%v)", res.Attempted, recoveryBurst, err)
	}
	clock2.Advance(time.Minute)
	res, err = r2.Recover(context.Background())
	if err != nil || res.Attempted != 0 {
		t.Fatalf("lookup allowed 1 minute after burst: %+v, err=%v", res, err)
	}
	clock2.Advance(4 * time.Minute)
	res, err = r2.Recover(context.Background())
	if err != nil || res.Attempted != 1 {
		t.Fatalf("after 5 minutes: attempted=%d, want 1 (err=%v)", res.Attempted, err)
	}
}

func TestReview3OutageSpendsNoLookupQuota(t *testing.T) {
	clock := &fakeClock{now: time.Unix(0, 0)}
	online := false
	var calls int
	r := &Recovery{
		Clock: clock,
		Lookup: func(context.Context, []byte) (Item, error) {
			calls++
			if !online {
				return Item{}, ErrOffline
			}
			return Item{}, ErrNotFound
		},
	}
	for i := 0; i < 20; i++ {
		_ = r.Remember(rememberedKey(200 + i))
	}
	r.Enable()
	clock.Advance(ContactSilence)
	res, err := r.Recover(context.Background())
	if err != nil || res.Attempted != 0 || calls != 1 {
		t.Fatalf("outage pass: res=%+v calls=%d err=%v", res, calls, err)
	}
	_, attempts := r.State()
	if len(attempts) != 0 {
		t.Fatalf("outage consumed %d attempts", len(attempts))
	}
	// When the network returns a minute later, the full burst is still available.
	online = true
	clock.Advance(time.Minute)
	res, err = r.Recover(context.Background())
	if err != nil || res.Attempted != recoveryBurst {
		t.Fatalf("after outage recovery: attempted=%d, want %d (err=%v)", res.Attempted, recoveryBurst, err)
	}
}

func TestReview3RoutersAskedInFirstBatch(t *testing.T) {
	private := testKey(t, 216)
	routers := []Node{
		{Address: "dht.libtorrent.org:25401"},
		{Address: "router.bittorrent.com:6881"},
		{Address: "router.utorrent.com:6881"},
		{Address: "dht.transmissionbt.com:6881"},
	}
	starts := append([]Node(nil), routers...)
	for i := 0; i < 20; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i+1))
		starts = append(starts, Node{ID: RandomNodeID(ip), Address: fmt.Sprintf("198.51.100.%d:6881", i+1)})
	}
	var mu sync.Mutex
	var firstFour []string
	tr := TransportFunc(func(_ context.Context, addr string, _ []byte) ([]byte, error) {
		mu.Lock()
		if len(firstFour) < 4 {
			firstFour = append(firstFour, addr)
		}
		mu.Unlock()
		return nil, errors.New("dead")
	})
	c := &Client{Transport: tr, Starts: starts}
	c.Enable()
	_, _ = c.Lookup(context.Background(), private[32:])
	for _, router := range routers {
		found := false
		for _, asked := range firstFour {
			if asked == router.Address {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("router %s was not in first batch %v", router.Address, firstFour)
		}
	}
}

func TestReview3PublishPartialStoreSucceedsOnPutTimeout(t *testing.T) {
	old := lookupTimeout
	lookupTimeout = 50 * time.Millisecond
	defer func() { lookupTimeout = old }()

	private := testKey(t, 217)
	item, _ := NewItem(private, 1, []byte("partial-put"))
	starts := make([]Node, 4)
	for i := range starts {
		starts[i] = Node{ID: sha1.Sum([]byte{byte(30 + i)}), Address: fmt.Sprintf("192.0.2.%d:6881", 60+i)}
	}
	var puts atomic.Int32
	tr := TransportFunc(func(ctx context.Context, addr string, req []byte) ([]byte, error) {
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		q, _ := dictString(top.dict, "q")
		var id ID
		for _, s := range starts {
			if s.Address == addr {
				id = s.ID
			}
		}
		if string(q) == "get" {
			return encode(bvalue{kind: bdict, dict: map[string]bvalue{
				"r": {kind: bdict, dict: map[string]bvalue{"id": bstr(id[:]), "token": bstr([]byte("tok"))}},
				"t": bstr(tx), "y": bstr([]byte("r")),
			}}), nil
		}
		if puts.Add(1) > 1 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: map[string]bvalue{"id": bstr(id[:])}},
			"t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})
	c := &Client{Transport: tr, Starts: starts}
	c.Enable()
	res, err := c.Publish(context.Background(), item)
	if err != nil || res.Stored < 1 {
		t.Fatalf("partial store returned error on put timeout: res=%+v err=%v", res, err)
	}
}

func TestReview3SequenceAfterClockBack(t *testing.T) {
	network := newTestDHT(8)
	private := testKey(t, 218)
	now := time.Unix(2000000000, 0)
	c := testClient(network, firstNodes(network, 0, 8))
	c.Now = func() time.Time { return now }
	if _, err := c.PublishCard(context.Background(), private, []byte("ahead")); err != nil {
		t.Fatal(err)
	}
	// Clock corrected backward by 1 year.
	now = now.Add(-365 * 24 * time.Hour)
	if _, err := c.PublishCard(context.Background(), private, []byte("corrected")); err != nil {
		t.Fatalf("PublishCard failed after clock moved back: %v", err)
	}
	got, ok := c.Items.Get(private[32:])
	if !ok || got.Seq != 2000000001 || string(got.Value) != "corrected" {
		t.Fatalf("after clock correction: ok=%v got=%+v, want seq 2000000001", ok, got)
	}
}

func TestReview3ValidItemKeptBesideBadNodeList(t *testing.T) {
	private := testKey(t, 219)
	item, _ := NewItem(private, 1, []byte("good-item"))
	holder := Node{ID: sha1.Sum([]byte("holder-bad-nodes")), Address: "192.0.2.70:6881"}

	// Construct a compact node entry with port 0 (invalid).
	var badNodes [26]byte
	copy(badNodes[:20], holder.ID[:])
	copy(badNodes[20:24], []byte{198, 51, 100, 5})
	// bytes 24..25 remain 0 (port 0)

	tr := TransportFunc(func(_ context.Context, _ string, req []byte) ([]byte, error) {
		tx, _ := TransactionOf(req)
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: map[string]bvalue{
				"id": bstr(holder.ID[:]), "nodes": bstr(badNodes[:]),
				"k": bstr(item.Key), "seq": bnum(item.Seq), "sig": bstr(item.Sig), "v": bstr(item.Value),
			}},
			"t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})
	c := &Client{Transport: tr, Starts: []Node{holder}}
	c.Enable()
	res, err := c.Lookup(context.Background(), item.Key)
	if err != nil || res.Item == nil || string(res.Item.Value) != "good-item" || res.Answered != 1 {
		t.Fatalf("valid item discarded because of bad node list: res=%+v err=%v", res, err)
	}
}

func TestReview3RandomTransactionIDs(t *testing.T) {
	c := &Client{}
	tx1 := c.transaction()
	tx2 := c.transaction()
	if len(tx1) != 4 || len(tx2) != 4 {
		t.Fatalf("transaction id lengths = %d, %d; want 4", len(tx1), len(tx2))
	}
	if string(tx1) == string(tx2) {
		t.Fatal("transaction ids repeated")
	}
	if string(tx1) == "\x00\x01" || string(tx1) == "\x00\x00\x00\x01" {
		t.Fatalf("transaction id looks sequential: %x", tx1)
	}
}
