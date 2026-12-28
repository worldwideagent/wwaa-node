package carrier

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Fault 1: dht.go:263-286 (lookupDone)
// Dead/unresponsive nodes in ordered[:ClosestCount] satisfy lookupDone once 8 distant
// nodes have answered, so 8 fake/dead close IDs abort the lookup before honest holders are asked.
func TestFaultLookupAbortsOnDeadClosest(t *testing.T) {
	private := testKey(t, 120)
	item, _ := NewItem(private, 1, []byte("honest-card"))
	target := Target(item.Key)

	// 9 dead nodes (3 full batches of 3) with XOR distance 1..9 from target.
	deadClosest := make([]Node, 9)
	for i := 0; i < 9; i++ {
		id := target
		id[19] ^= byte(i + 1)
		deadClosest[i] = Node{ID: id, Address: fmt.Sprintf("192.0.2.%d:%d", 10+i, 1000+i)}
	}
	// 1 live honest node right behind them (XOR distance 10) holding the item.
	honestID := target
	honestID[19] ^= 10
	honestNode := Node{ID: honestID, Address: "192.0.2.20:6881"}

	// 8 distant live bootstrap nodes; only the last batch (starts[6..7]) refers to the closer nodes
	// so all 8 bootstrap nodes answer first (answered == 8), then 3 batches of dead closest nodes run.
	starts := make([]Node, 8)
	for i := 0; i < 8; i++ {
		id := target
		id[0] ^= byte(0x80 + i)
		starts[i] = Node{ID: id, Address: fmt.Sprintf("198.51.100.%d:%d", 30+i, 2000+i)}
	}

	tr := TransportFunc(func(_ context.Context, addr string, req []byte) ([]byte, error) {
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		if addr == honestNode.Address {
			return encode(bvalue{kind: bdict, dict: map[string]bvalue{
				"r": {kind: bdict, dict: map[string]bvalue{
					"id": bstr(honestNode.ID[:]), "k": bstr(item.Key), "seq": bnum(item.Seq), "sig": bstr(item.Sig), "v": bstr(item.Value),
				}},
				"t": bstr(tx), "y": bstr([]byte("r")),
			}}), nil
		}
		for i, s := range starts {
			if addr == s.Address {
				var referral []Node
				if i == 6 {
					referral = []Node{deadClosest[8], honestNode}
				} else if i == 7 {
					referral = deadClosest[:8]
				}
				r := map[string]bvalue{"id": bstr(s.ID[:])}
				if len(referral) > 0 {
					r["nodes"] = bstr(testCompactNodes(referral))
				}
				return encode(bvalue{kind: bdict, dict: map[string]bvalue{
					"r": {kind: bdict, dict: r},
					"t": bstr(tx), "y": bstr([]byte("r")),
				}}), nil
			}
		}
		return nil, errors.New("dead")
	})

	client := &Client{Transport: tr, Starts: starts}
	client.Enable()
	res, err := client.Lookup(context.Background(), item.Key)
	if err != nil || res.Item == nil || string(res.Item.Value) != "honest-card" {
		t.Fatalf("lookup aborted before asking honest node (asked=%d, answered=%d): %+v, err=%v", res.Asked, res.Answered, res, err)
	}
}

// Fault 2: dht.go:204-238 (Client.lookup)
// A conflict on a lower sequence sets conflict=true and is never cleared when a higher
// sequence arrives later in the same lookup, returning both a valid item and ErrConflict.
func TestFaultConflictNotClearedByHigherSeq(t *testing.T) {
	private := testKey(t, 121)
	target := Target(private[32:])
	lowA, _ := NewItem(private, 5, []byte("low-A"))
	lowB, _ := NewItem(private, 5, []byte("low-B"))
	high, _ := NewItem(private, 6, []byte("high-C"))

	n1 := Node{ID: target, Address: "192.0.2.40:1"}
	n2 := Node{ID: target, Address: "192.0.2.40:2"}
	n2.ID[19] ^= 1
	n3 := Node{ID: target, Address: "192.0.2.40:3"}
	n3.ID[19] ^= 2

	tr := TransportFunc(func(_ context.Context, addr string, req []byte) ([]byte, error) {
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		var it Item
		var id ID
		var extra []Node
		switch addr {
		case n1.Address:
			it, id, extra = lowA, n1.ID, []Node{n3}
		case n2.Address:
			it, id = lowB, n2.ID
		case n3.Address:
			it, id = high, n3.ID
		}
		r := map[string]bvalue{
			"id": bstr(id[:]), "k": bstr(it.Key), "seq": bnum(it.Seq), "sig": bstr(it.Sig), "v": bstr(it.Value),
		}
		if len(extra) > 0 {
			r["nodes"] = bstr(testCompactNodes(extra))
		}
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: r}, "t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})

	client := &Client{Transport: tr, Starts: []Node{n1, n2}}
	client.Enable()
	res, err := client.Lookup(context.Background(), private[32:])
	if err != nil || res.Item == nil || res.Item.Seq != 6 || string(res.Item.Value) != "high-C" {
		t.Fatalf("higher sequence should resolve lower-sequence conflict cleanly: item=%+v, err=%v", res.Item, err)
	}
}

// Fault 3: dht.go:402-424 (Client.Publish)
// Publish mutates c.Items before checking ErrRate, and records c.lastPut before checking
// Starts/storing, so a rate-limited Publish poisons c.Items with an unpublished sequence
// and a failed Publish with no starts burns the 1-hour put quota.
func TestFaultPublishMutatesStateBeforeRateAndSend(t *testing.T) {
	network := newTestDHT(8)
	now := time.Unix(10000, 0)
	private := testKey(t, 122)
	pub := testClient(network, firstNodes(network, 0, 8))
	pub.Now = func() time.Time { return now }

	item1, _ := NewItem(private, 1, []byte("v1"))
	if _, err := pub.Publish(context.Background(), item1); err != nil {
		t.Fatal(err)
	}

	// 10 minutes later, rate-limited Publish of seq=2 ("draft") must be rejected WITHOUT storing seq=2 in pub.Items.
	now = now.Add(10 * time.Minute)
	draft2, _ := NewItem(private, 2, []byte("draft"))
	if _, err := pub.Publish(context.Background(), draft2); !errors.Is(err, ErrRate) {
		t.Fatalf("expected ErrRate, got %v", err)
	}

	// After the hour passes, publishing seq=2 ("final") must succeed because "draft" was never published.
	now = now.Add(50 * time.Minute)
	final2, _ := NewItem(private, 2, []byte("final"))
	if _, err := pub.Publish(context.Background(), final2); err != nil {
		t.Fatalf("rate-limited publish poisoned Reader state: %v", err)
	}
}

// Fault 4: dht.go:415, recover.go:117,133,151,183, https.go:109 (Backward clock jumps)
// Stepping the clock backward stalls Publish, Recovery, and HTTPService expiry for the jump plus interval.
func TestFaultClockJumpBackwardStalls(t *testing.T) {
	// 4a. Recovery stalls after backward clock jump even after ContactSilence elapses.
	clock := &fakeClock{now: time.Unix(100000, 0)}
	rec := &Recovery{
		Clock:  clock,
		Lookup: func(context.Context, []byte) (Item, error) { return Item{}, nil },
	}
	_ = rec.Remember(rememberedKey(1))
	rec.Enable()
	// Clock jumps back 24 hours, then 65 seconds pass without contact.
	clock.Advance(-24 * time.Hour)
	clock.Advance(65 * time.Second)
	res, err := rec.Recover(context.Background())
	if err != nil || res.Attempted == 0 {
		t.Errorf("Recovery stalled after backward clock jump: %+v, %v", res, err)
	}
	// 4b. Client.Publish stalls after backward clock jump even after PutInterval elapses.
	network := newTestDHT(8)
	now := time.Unix(100000, 0)
	pub := testClient(network, firstNodes(network, 0, 8))
	pub.Now = func() time.Time { return now }
	priv := testKey(t, 126)
	it1, _ := NewItem(priv, 1, []byte("v1"))
	if _, err := pub.Publish(context.Background(), it1); err != nil {
		t.Fatal(err)
	}
	now = now.Add(-24 * time.Hour)
	now = now.Add(2 * time.Hour)
	it2, _ := NewItem(priv, 2, []byte("v2"))
	if _, err := pub.Publish(context.Background(), it2); err != nil {
		t.Fatalf("Client.Publish stalled after backward clock jump: %v", err)
	}
}

// Fault 5: https.go:78-84, 107-114 (HTTPService.rates memory leak)
// Expired rate-limit entries are never purged from HTTPService.rates, leaking memory without bound.
func TestFaultHTTPServiceRatesMemoryLeak(t *testing.T) {
	now := time.Unix(0, 0)
	service := NewHTTPService()
	service.Now = func() time.Time { return now }
	service.Enable()
	path := "/bep44/" + string(bytes.Repeat([]byte("00"), 20))

	for i := 0; i < 500; i++ {
		remote := fmt.Sprintf("[2001:%04x::1]:1234", i<<4)
		serveRequest(service, http.MethodGet, path, remote, nil)
	}
	now = now.Add(time.Hour)
	serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil)

	service.mu.Lock()
	leaked := len(service.rates)
	service.mu.Unlock()
	if leaked > 10 {
		t.Fatalf("HTTPService.rates leaked %d expired address-group entries", leaked)
	}
}

// Fault 6: https.go:139 (HTTPService.putHTTP nil Body panic)
// Calling ServeHTTP with a PUT request whose Body is nil (as returned by http.NewRequest) panics.
func TestFaultHTTPPutNilBodyPanics(t *testing.T) {
	service := NewHTTPService()
	service.Enable()
	item, _ := NewItem(testKey(t, 123), 1, []byte("card"))
	req, err := http.NewRequest(http.MethodPut, "https://relay"+targetPath(item), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.RemoteAddr = "198.51.100.1:1"
	rec := httptest.NewRecorder()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("ServeHTTP panicked on nil PUT Body: %v", r)
		}
	}()
	service.ServeHTTP(rec, req)
}

// Fault 7: https.go:235-277 (HTTPClient.Get missing sequence tracking & 409 ErrConflict mapping)
// HTTPClient.Get fails to map HTTP 409 Conflict to ErrConflict and never enforces reader
// sequence monotonicity or equal-sequence conflict detection across responses.
func TestFaultHTTPClientConflictAndRollback(t *testing.T) {
	service := NewHTTPService()
	service.Enable()
	client := &HTTPClient{Doer: directDoer(service)}
	client.Enable()

	private := testKey(t, 124)
	a, _ := NewItem(private, 5, []byte("A"))
	b, _ := NewItem(private, 5, []byte("B"))
	if err := client.Put(context.Background(), "https://relay", a); err != nil {
		t.Fatal(err)
	}
	_ = client.Put(context.Background(), "https://relay", b) // triggers server conflict

	if _, err := client.Get(context.Background(), "https://relay", a.Key); !errors.Is(err, ErrConflict) {
		t.Errorf("HTTPClient.Get on conflicted item returned %v, want ErrConflict", err)
	}

	// Also verify HTTPClient.Get refuses a lower sequence after seeing a higher one.
	priv2 := testKey(t, 127)
	hi, _ := NewItem(priv2, 10, []byte("new"))
	lo, _ := NewItem(priv2, 9, []byte("old"))
	hiBody, _ := hi.Encode()
	loBody, _ := lo.Encode()
	calls := 0
	client2 := &HTTPClient{Doer: doerFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		body := hiBody
		if calls > 1 {
			body = loBody
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	})}
	client2.Enable()
	if _, err := client2.Get(context.Background(), "https://relay", priv2[32:]); err != nil {
		t.Fatalf("first get: %v", err)
	}
	if _, err := client2.Get(context.Background(), "https://relay", priv2[32:]); !errors.Is(err, ErrSequence) {
		t.Fatalf("HTTPClient.Get accepted lower sequence 9 after 10: err=%v", err)
	}
}

// Fault 8: recover.go:117-122, 151-156, https.go:78-84 (Fixed-window double burst)
// Because Recovery.window is anchored at Enable(), 16 lookups at 59m59s followed by 16 more
// at 60m00s execute 32 lookups within 2 seconds, violating "at most 16 keys in an hour".
func TestFaultRecoveryFixedWindowDoubleBurst(t *testing.T) {
	clock := &fakeClock{now: time.Unix(0, 0)}
	total := 0
	rec := &Recovery{
		Clock: clock,
		Lookup: func(context.Context, []byte) (Item, error) {
			total++
			return Item{}, nil
		},
	}
	for i := 0; i < 32; i++ {
		_ = rec.Remember(rememberedKey(i))
	}
	rec.Enable()
	// Stay in contact until 58m59s, then 60s of silence triggers recovery at 59m59s.
	clock.Advance(58*time.Minute + 59*time.Second)
	rec.Contact()
	clock.Advance(time.Minute) // now = 59m59s
	_, _ = rec.Recover(context.Background())

	// 2 seconds later (now = 60m01s), still within 1 hour of the first 16 lookups!
	clock.Advance(2 * time.Second)
	_, _ = rec.Recover(context.Background())

	if total > MaxKeysHour {
		t.Errorf("Recovery ran %d lookups in 2 seconds (limit %d per hour)", total, MaxKeysHour)
	}

	// Same fixed-window flaw in HTTPService: 60 requests at 59.999s + 60 at 60.001s = 120 in 2ms.
	now := time.Unix(59, int64(999*time.Millisecond))
	service := NewHTTPService()
	service.Now = func() time.Time { return now }
	service.Enable()
	path := "/bep44/" + string(bytes.Repeat([]byte("00"), 20))
	allowed := 0
	for i := 0; i < 60; i++ {
		if serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil).Code != http.StatusTooManyRequests {
			allowed++
		}
	}
	now = now.Add(2 * time.Millisecond)
	for i := 0; i < 60; i++ {
		if serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil).Code != http.StatusTooManyRequests {
			allowed++
		}
	}
	if allowed > HTTPRequestsMinute {
		t.Fatalf("HTTPService allowed %d requests in 2ms (limit %d per minute)", allowed, HTTPRequestsMinute)
	}
}

// Fault 9: dht.go:196-200 (Client.lookup ignores mismatched r.id on non-zero node.ID)
// When a peer replies with a different r.id than the advertised node.ID, Client.lookup
// keeps the forged node.ID for closest-8 ranking instead of rejecting or replacing it.
func TestFaultDHTIgnoresMismatchedResponderID(t *testing.T) {
	private := testKey(t, 125)
	item, _ := NewItem(private, 1, []byte("card"))
	target := Target(item.Key)

	claimedID := target // forged ID at distance 0
	actualID := sha1.Sum([]byte("actual-far-node"))
	liar := Node{ID: claimedID, Address: "192.0.2.50:6881"}

	tr := TransportFunc(func(_ context.Context, _ string, req []byte) ([]byte, error) {
		top, _ := parseBencode(req)
		tx, _ := dictString(top.dict, "t")
		return encode(bvalue{kind: bdict, dict: map[string]bvalue{
			"r": {kind: bdict, dict: map[string]bvalue{
				"id": bstr(actualID[:]), "k": bstr(item.Key), "seq": bnum(item.Seq), "sig": bstr(item.Sig), "v": bstr(item.Value),
			}},
			"t": bstr(tx), "y": bstr([]byte("r")),
		}}), nil
	})
	c := &Client{Transport: tr, Starts: []Node{liar}}
	c.Enable()
	res, err := c.Lookup(context.Background(), item.Key)
	if err == nil && len(res.Closest) > 0 && res.Closest[0].ID == claimedID {
		t.Fatalf("accepted forged node ID %x despite responder reporting r.id=%x", claimedID[:4], actualID[:4])
	}
}

// Fault 10: dht_test.go:84-97 (TestDHTRejectsBadAnswers/many never sends >8 nodes)
// Demonstrates that testDHT's "many" behavior truncates routes to 8 before encoding.
func TestFaultExistingManyNodesTestTruncatesToEight(t *testing.T) {
	network := newTestDHT(2)
	nodes := firstNodes(network, 0, 2)
	bad := network.nodes[nodes[1].Address]
	bad.behavior = "many"

	req := encode(bvalue{kind: bdict, dict: map[string]bvalue{
		"a":  {kind: bdict, dict: map[string]bvalue{"id": bstr(make([]byte, 20)), "target": bstr(make([]byte, 20))}},
		"q":  bstr([]byte("get")),
		"ro": bnum(1),
		"t":  bstr([]byte("ab")),
		"y":  bstr([]byte("q")),
	}})
	resp, err := network.Query(context.Background(), bad.node.Address, req)
	if err != nil {
		t.Fatal(err)
	}
	top, err := parseBencode(resp)
	if err != nil {
		t.Fatal(err)
	}
	compact, _ := dictString(top.dict["r"].dict, "nodes")
	count := len(compact) / 26
	if count <= ClosestCount {
		t.Fatalf("testDHT behavior=\"many\" sent only %d nodes (truncated to <=8), so TestDHTRejectsBadAnswers/many never tested >8 nodes", count)
	}
	_ = binary.BigEndian
	_ = net.ParseIP
}
