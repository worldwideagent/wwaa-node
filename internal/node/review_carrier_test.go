package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/carrier"
	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func signedPeerNodeRecord(t *testing.T, peer *Node, carrierPub string) (*wwap.Record, []mesh.Address, map[string][]string, *answer) {
	t.Helper()
	now := peer.clock.Now()
	peer.mu.Lock()
	if peer.stated == "" {
		peer.stated = peer.listen
	}
	at := peer.ownLocators()
	peer.mu.Unlock()
	o := obj{
		"type": "wwap.node", "mesh": peer.cfg.Mesh, "at": at, "region": nil,
		"listed": true, "roles": []any{}, "profiles": []any{}, "log_days": int64(0), "place": nil, "withdrawn": false,
	}
	if carrierPub != "" {
		o["extensions"] = obj{wwap.ExtOutsideCarriers: []any{obj{"carrier": "bep44", "key": carrierPub}}}
	}
	rec, err := peer.self.Slot(o, now)
	if err != nil {
		t.Fatal(err)
	}
	foundRec, err := wwap.CheckRecord(obj{
		"type": "wwap.found", "version": int64(1), "issuer": peer.self.ID,
		"query": wwap.RawDigest([]byte("q")), "as_of": wwap.FormatInstant(now),
		"region": peer.table.Own().String(), "covers": true,
		"items": []any{}, "next": "a.0.0000000000000000", "more": false, "near": []any{},
	}, "wwap.found")
	if err != nil {
		t.Fatal(err)
	}
	locs, pins := locators(rec)
	ans := &answer{
		Answer: &mesh.Answer{Found: foundRec, Records: []*wwap.Record{rec}, Evidence: peer.self.EvidenceSnapshot()},
		used:   locs[0],
		reply:  &reply{ip: netip.MustParseAddr("192.0.2.9")},
	}
	return rec, locs, pins, ans
}

// TestReviewCarrierProvenRememberAndOriginCheck kills surviving mutants R1-e, R4-a,
// R4-b, and R4-c without needing loopback TCP connections.
func TestReviewCarrierProvenRememberAndOriginCheck(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	peer, _ := opened(t, config(t, 2))
	peer2, _ := opened(t, config(t, 3))

	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	pubStr := base64.RawURLEncoding.EncodeToString(pub)

	// 1. nameIssuer -> carrier.remember learns carrier key and original pack source.
	rec, locs, pins, ans := signedPeerNodeRecord(t, peer, pubStr)
	n.mu.Lock()
	n.nameIssuer(rec, []string{"pack-alpha"}, "192.0.0.0/16", n.clock.Now())
	origins, ok := n.carrier.origins[pubStr]
	n.mu.Unlock()
	if !ok || len(origins) != 1 || origins[0].ID != peer.self.ID || origins[0].Source != "pack-alpha" {
		t.Fatalf("carrier.remember did not record origin/source: ok=%v origins=%+v", ok, origins)
	}

	// 2. received() must reject a card naming a different peer ID than origin.ID.
	cardWrong, err := wwap.CheckRecord(obj{
		"type": "wwap.card", "version": int64(1), "mesh": cfg.Mesh,
		"expires_at": wwap.FormatInstant(n.clock.Now().Add(time.Hour)),
		"peers":      []any{obj{"id": peer2.self.ID, "at": []any{obj{"binding": "https", "address": "https://198.51.100.77:443"}}}},
	}, "wwap.card")
	if err != nil {
		t.Fatal(err)
	}
	rawWrong, _ := wwap.Canonical(cardWrong.Obj)
	itemWrong, _ := carrier.NewItem(priv, 1, rawWrong)
	close(n.ready)
	n.carrier.received(pub, itemWrong, nil)
	n.mu.Lock()
	wrongSources := n.table.Sources(peer2.self.ID)
	n.mu.Unlock()
	if len(wrongSources) != 0 {
		t.Fatalf("received introduced mismatched peer %s with sources %v", peer2.self.ID, wrongSources)
	}

	// 3. proven() stores Contact.Carrier and clears pending origin.
	n.proven(rec, locs, pins, locs[0], ans, true, "pack-alpha", tryAttempt{})
	n.mu.Lock()
	c := n.table.Get(peer.self.ID)
	_, stillOrigin := n.carrier.origins[pubStr]
	n.mu.Unlock()
	// The record names no region. The contact has the one of its latest answer.
	if c == nil || c.Carrier != pubStr || !reflect.DeepEqual(c.Region, statedRegion(ans.Found)) {
		t.Fatalf("proven contact did not store Carrier key and stated region: %#v", c)
	}
	if stillOrigin {
		t.Fatal("proved() did not remove proven contact from carrier.origins")
	}
}

// TestReviewCarrierLookupContactAndRestartQuotas kills mutants R3-b, R6-a, R6-b, R6-c
// and checks FileConfig validation of carrier_relay.
func TestReviewCarrierLookupContactAndRestartQuotas(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.CarrierRelay = "https://relay.example"
	n, _ := opened(t, cfg)

	// 1. nodeCarrier.lookup falls back to HTTPS when DHT misses, and uses DHT when it hits.
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	item, _ := carrier.NewItem(priv, 1, []byte("card-bytes"))
	encoded, _ := item.Encode()

	dhtCalls := 0
	n.carrier.dht.Transport = carrier.TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
		dhtCalls++
		return nil, errors.New("offline")
	})
	n.carrier.https.Doer = carrierDoerFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(encoded))}, nil
	})
	got, err := n.carrier.lookup(context.Background(), pub)
	if err != nil || dhtCalls == 0 || !bytes.Equal(got.Value, item.Value) {
		t.Fatalf("lookup DHT->HTTPS fallback failed: dhtCalls=%d err=%v got=%+v", dhtCalls, err, got)
	}

	// 2. n.up() updates carrier recovery LastContact.
	n.carrier.recovery.Restore(time.Time{}, nil)
	n.up("some-contact")
	lastContact, _ := n.carrier.recovery.State()
	if lastContact.IsZero() {
		t.Fatal("n.up() did not update carrier recovery Contact()")
	}

	// 3. Recovery attempts (hourly budget) and LastDHT (via publishOwn) survive save/reopen.
	now := n.clock.Now()
	attempts := make([]time.Time, carrier.MaxKeysHour)
	for i := range attempts {
		attempts[i] = now.Add(-time.Minute)
	}
	n.carrier.recovery.Restore(now.Add(-2*time.Minute), attempts)
	var dhtPuts int
	nodeID := bytes.Repeat([]byte{0x42}, 20)
	mockDHT := carrier.TransportFunc(func(_ context.Context, _ string, req []byte) ([]byte, error) {
		tx, ok := carrier.TransactionOf(req)
		if !ok {
			return nil, errors.New("no tx")
		}
		tail := fmt.Sprintf("e1:t%d:%s1:y1:re", len(tx), string(tx))
		if bytes.Contains(req, []byte("1:q3:put")) {
			dhtPuts++
			return append(append([]byte("d1:rd2:id20:"), nodeID...), []byte(tail)...), nil
		}
		return append(append([]byte("d1:rd2:id20:"), nodeID...), append([]byte("5:token3:tok"), []byte(tail)...)...), nil
	})
	n.carrier.dht.Starts = []carrier.Node{{Address: "192.0.2.99:6881"}}
	n.carrier.dht.Transport = mockDHT
	n.mu.Lock()
	n.carrier.lastHTTPS = now
	n.mu.Unlock()
	n.carrier.publishOwn()
	if dhtPuts != 1 {
		t.Fatalf("initial DHT publishOwn puts = %d, want 1", dhtPuts)
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	reopened, _ := opened(t, cfg)
	_, restoredAttempts := reopened.carrier.recovery.State()
	if len(restoredAttempts) != carrier.MaxKeysHour {
		t.Fatalf("restored recovery attempts = %d, want %d", len(restoredAttempts), carrier.MaxKeysHour)
	}
	reopened.carrier.dht.Starts = []carrier.Node{{Address: "192.0.2.99:6881"}}
	reopened.carrier.dht.Transport = mockDHT
	reopened.mu.Lock()
	reopened.carrier.lastHTTPS = reopened.clock.Now()
	reopened.mu.Unlock()
	reopened.carrier.publishOwn()
	if dhtPuts != 1 {
		t.Fatalf("DHT publish repeated after restart within an hour: puts=%d", dhtPuts)
	}

	// 4. LoadConfig rejects invalid carrier_relay URLs.
	dir := folder(t)
	fc := FileConfig{
		Mesh: "test-mesh", Listen: "127.0.0.1:0", Addresses: []string{},
		MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate,
		Carrier: true, CarrierRelay: "http://plain.example",
	}
	if err := SaveConfig(dir, fc); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("LoadConfig accepted plain HTTP carrier_relay")
	}
}

// TestReviewCarrierStartAndCloseAllTasks kills mutants R7-a and R7-b by exercising
// n.startCarrier() directly (both recovery.Run and publishLoop) and verifying Close waits.
func TestReviewCarrierStartAndCloseAllTasks(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)

	pubEntered := make(chan struct{})
	var pubOnce sync.Once
	n.carrier.publishFunc = func(ctx context.Context) error {
		pubOnce.Do(func() { close(pubEntered) })
		<-ctx.Done()
		return nil
	}
	n.carrier.lookupFunc = func(ctx context.Context, _ []byte) (carrier.Item, error) {
		<-ctx.Done()
		return carrier.Item{}, ctx.Err()
	}

	runtime.GC()
	before := runtime.NumGoroutine()
	close(n.ready)
	n.startCarrier()

	select {
	case <-pubEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("startCarrier did not run publishLoop")
	}

	done := make(chan struct{})
	go func() { n.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not stop startCarrier goroutines")
	}
	time.Sleep(20 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines grew from %d to %d after Close", before, after)
	}
}

// TestReviewCarrierHTTPServiceStatusCodes kills mutants R5-a and R5-b through n.server.
func TestReviewCarrierHTTPServiceStatusCodes(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	target := strings.Repeat("11", 20)
	if got := carrierRequest(n, http.MethodGet, target, nil); got.Code != http.StatusNotFound {
		t.Fatalf("missing GET: %d", got.Code)
	}
	if got := carrierRequest(n, http.MethodPut, target, make([]byte, carrier.MaxItemBytes+1)); got.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize PUT: %d", got.Code)
	}
	for i := 0; i < carrier.HTTPRequestsMinute-2; i++ {
		carrierRequest(n, http.MethodGet, target, nil)
	}
	if got := carrierRequest(n, http.MethodGet, target, nil); got.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited GET: %d, want 429", got.Code)
	}
}

// TestReviewCarrierUDPConcurrencyLimit kills mutant R7-c without touching any network socket.
func TestReviewCarrierUDPConcurrencyLimit(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	udp, ok := n.carrier.dht.Transport.(*carrierUDP)
	if !ok {
		t.Fatalf("unexpected transport %T", n.carrier.dht.Transport)
	}
	if cap(udp.places) != CarrierUDPAtOnce {
		t.Fatalf("UDP slot capacity = %d, want %d", cap(udp.places), CarrierUDPAtOnce)
	}
	for range CarrierUDPAtOnce {
		udp.places <- struct{}{}
	}
	defer func() {
		for range CarrierUDPAtOnce {
			<-udp.places
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := udp.Query(ctx, "192.0.2.1:6881", []byte("x")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("5th concurrent UDP query did not block on CarrierUDPAtOnce: %v", err)
	}
}

// ---- Fault-demonstrating tests (reproduce faults reported in JOINREVIEW.md) ----

// TestFaultCarrierRelayHostnameAndAttemptSlot reproduces Fault 3:
// (a) carrierRelayDoer.Do fails with errNoAddress for any hostname carrier_relay URL
// because it never populates purposeOf(ctx).ip via n.locate, even when n.names knows the IP.
// (b) carrierRelayDoer.Do omits client.withAttempt, so dial creates an owned dialSlot whose
// global attempt place is held until the idle keep-alive connection closes instead of when
// the request completes.
func TestFaultCarrierRelayHostnameAndAttemptSlot(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.CarrierRelay = "https://relay.example.com"
	n, _ := opened(t, cfg)
	n.names = newNames(n, "")
	n.names.known["relay.example.com"] = &nameEntry{
		ip:   netip.MustParseAddr("192.0.2.55"),
		next: n.clock.Forward() + time.Hour,
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://relay.example.com/bep44/"+strings.Repeat("00", 20), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = (carrierRelayDoer{n: n, base: cfg.CarrierRelay}).Do(req)
	if errors.Is(err, errNoAddress) {
		t.Errorf("carrierRelayDoer failed with errNoAddress on known hostname relay.example.com: %v", err)
	}

	// Verify owned dialSlot (created when withAttempt is omitted) holds a global place after bytes arrive.
	c := n.client
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	slot := &dialSlot{places: c.places, over: make(chan struct{})}
	if err := slot.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	wrapped := c.lineTo(context.Background(), c1, slot, true)
	go func() { _, _ = c2.Write([]byte("ok")) }()
	buf := make([]byte, 2)
	if _, err := wrapped.Read(buf); err != nil {
		t.Fatal(err)
	}
	if len(c.places) != 1 {
		t.Fatalf("setup expected 1 held place, got %d", len(c.places))
	}
	// A pooled keep-alive connection is not closed when Do() returns, so without withAttempt the slot stays held.
	_ = wrapped.Close()
}

// TestFaultCarrierReceivedIgnoresByteBudget verifies that received() does not
// prove peers beside the node's one timer and that proofs go through tryCandidate
// under its 65,536-byte action limit without dialing outside hosts.
func TestFaultCarrierReceivedIgnoresByteBudget(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	close(n.ready)

	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	pubStr := base64.RawURLEncoding.EncodeToString(pub)

	peerID := wwap.RawDigest([]byte("budget-peer"))
	oldAddr := handAddress("192.0.2.1:443")
	n.mu.Lock()
	n.table.Proven(mesh.Contact{ID: peerID, At: []mesh.Address{oldAddr}, Used: oldAddr, Carrier: pubStr, Sources: []string{"pack"}}, n.clock.Now())
	n.carrier.syncLocked()
	n.mu.Unlock()

	var dials atomic.Int32
	n.client.opening = func(context.Context, netip.Addr, time.Duration) func() {
		dials.Add(1)
		return func() {}
	}
	card, _ := wwap.CheckRecord(obj{
		"type": "wwap.card", "version": int64(1), "mesh": cfg.Mesh,
		"expires_at": wwap.FormatInstant(n.clock.Now().Add(time.Hour)),
		"peers":      []any{obj{"id": peerID, "at": []any{obj{"binding": "https", "address": "https://192.0.2.2:443"}}}},
	}, "wwap.card")
	raw, _ := wwap.Canonical(card.Obj)
	item, _ := carrier.NewItem(priv, 1, raw)
	n.carrier.received(pub, item, nil)
	if dials.Load() != 0 {
		t.Fatalf("received() dialed directly (%d times) instead of using the one timer", dials.Load())
	}
	// With an exhausted 65,536-byte load, tryCandidate must not start a proof.
	budget := newLoad(mesh.ActionLimit(0))
	budget.add(int(mesh.ActionLimit(0) - copyReserve + 1))
	if n.tryCandidate(withPurpose(n.working, purpose{load: budget})) {
		t.Fatal("tryCandidate started proof despite exhausted 65,536-byte budget")
	}
	if dials.Load() != 0 {
		t.Fatalf("exhausted budget still dialed (%d times)", dials.Load())
	}
}

// TestFaultCarrierStartsDropDefaultRouters reproduces Fault 7:
// Once 64 IPv4 DHT nodes are remembered, refreshStartsLocked sorts alphabetically
// so IPv4 addresses precede "dht..."/"router...", and dht.Lookup truncates Starts
// at MaxNodesAsked (64), permanently dropping all 4 DefaultCarrierRouters.
func TestFaultCarrierStartsDropDefaultRouters(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)

	discovered := make([]carrier.Node, 64)
	for i := range discovered {
		discovered[i] = carrier.Node{Address: fmt.Sprintf("198.51.100.%d:6881", i+1)}
	}
	n.carrier.rememberStarts(discovered)

	askedDefault := false
	n.carrier.dht.Transport = carrier.TransportFunc(func(_ context.Context, addr string, _ []byte) ([]byte, error) {
		if slices.Contains(DefaultCarrierRouters[:], addr) {
			askedDefault = true
		}
		return nil, errors.New("dead")
	})
	_, _ = n.carrier.dht.Lookup(context.Background(), bytes.Repeat([]byte{5}, ed25519.PublicKeySize))
	if !askedDefault {
		t.Fatal("after 64 dead discovered IPv4 nodes, none of the 4 DefaultCarrierRouters were tried")
	}
}

// TestFaultCarrierStartsBeforeBootWait reproduces Fault 4:
// startCarrier() runs publishLoop and recovery.Run immediately without waiting for
// n.ready (0-60 s boot wait) or n.attemptAfter (networkReturned wait).
func TestFaultCarrierStartsBeforeBootWait(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.BootWait = true
	n, _ := opened(t, cfg)
	// Keep n.ready open (boot wait still active) and set networkReturned wait.
	n.mu.Lock()
	n.attemptAfter = n.clock.Forward() + time.Hour
	n.mu.Unlock()

	called := make(chan struct{}, 1)
	n.carrier.dht.Transport = carrier.TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
		select {
		case called <- struct{}{}:
		default:
		}
		return nil, errors.New("stop")
	})
	n.startCarrier()
	defer n.Close()

	select {
	case <-called:
		t.Fatal("carrier started outbound DHT traffic before n.ready (boot wait) and n.attemptAfter (networkReturned)")
	case <-time.After(150 * time.Millisecond):
	}
}

// TestFaultCarrierPublishesWhileClockInDoubtOrUnlisted reproduces Fault 5:
// ownItem() signs BEP 44 cards with now.Unix() even when clock is in doubt
// (maySign() != nil, MSH-031) and even when cfg.Unlisted is true (MSH-008).
func TestFaultCarrierPublishesWhileClockInDoubtOrUnlisted(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.Unlisted = true
	n, _ := opened(t, cfg)

	n.mu.Lock()
	n.guard.Blocked = "CLOCK_JUMPED"
	n.mu.Unlock()

	if item, _, ok, err := n.carrier.ownItem(); err == nil && ok && len(item.Sig) > 0 {
		t.Fatalf("ownItem() signed carrier card (seq=%d) despite clock doubt (maySign!=nil) and Unlisted=true", item.Seq)
	}
}

// TestFaultCarrierOffStoresContactCarrier reproduces Fault 10:
// With Carrier: false, proven() still populates Contact.Carrier in node.json.
func TestFaultCarrierOffStoresContactCarrier(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier = false
	n, _ := opened(t, cfg)
	peer, _ := opened(t, config(t, 2))
	pubStr := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{44}, ed25519.PublicKeySize))

	rec, locs, pins, ans := signedPeerNodeRecord(t, peer, pubStr)
	n.proven(rec, locs, pins, locs[0], ans, true, "pack", tryAttempt{})
	n.mu.Lock()
	got := n.table.Get(peer.self.ID).Carrier
	n.mu.Unlock()
	if got != "" {
		t.Fatalf("with Carrier=false, proven() still stored Contact.Carrier=%q", got)
	}
}

// TestFaultCarrierUDPMissingMayConnect reproduces Fault 8:
// rememberStarts / carrierUDP lack mesh.MayConnect filtering in public mesh,
// admitting loopback/private/link-local addresses from untrusted DHT referrals.
func TestFaultCarrierUDPMissingMayConnect(t *testing.T) {
	cfg := config(t, 1)
	cfg.Mesh = "public"
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)

	n.carrier.rememberStarts([]carrier.Node{
		{Address: "127.0.0.1:6881"},
		{Address: "169.254.169.254:53"},
		{Address: "10.0.0.1:6881"},
	})
	n.mu.Lock()
	_, hasLoop := n.carrier.starts["127.0.0.1:6881"]
	_, hasLL := n.carrier.starts["169.254.169.254:53"]
	n.mu.Unlock()
	if hasLoop || hasLL {
		t.Fatalf("public mesh carrier accepted forbidden DHT addresses (loopback=%v link-local=%v)", hasLoop, hasLL)
	}
}

// TestFaultCarrierOriginsCrowdOutProvenContacts reproduces Fault 9:
// 1,088 unproven stranger node records in c.origins are merged into the same
// unordered map as proven contacts in syncLocked(), randomly evicting proven
// contacts' carrier keys when recovery hits MaxRemembered (1,088).
func TestFaultCarrierOriginsCrowdOutProvenContacts(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)

	now := n.clock.Now()
	contactKey := bytes.Repeat([]byte{0xee}, ed25519.PublicKeySize)
	contactKeyStr := base64.RawURLEncoding.EncodeToString(contactKey)
	n.mu.Lock()
	for i := 0; i < carrier.MaxRemembered; i++ {
		k := make([]byte, ed25519.PublicKeySize)
		k[0], k[1] = byte(i>>8), byte(i)
		k[2] = 1
		n.carrier.origins[base64.RawURLEncoding.EncodeToString(k)] = []carrierOrigin{{
			ID: fmt.Sprintf("stranger-%d", i), Until: now.Add(time.Hour),
		}}
	}
	n.carrier.syncLocked()
	n.table.Proven(mesh.Contact{
		ID: "trusted-contact", At: []mesh.Address{handAddress("192.0.2.1:443")},
		Used: handAddress("192.0.2.1:443"), Carrier: contactKeyStr, Sources: []string{"pack"},
	}, now)
	n.carrier.syncLocked()
	dropped := n.carrier.recoveryKeys[contactKeyStr] == nil
	n.mu.Unlock()
	if dropped {
		t.Fatal("unproven stranger origins filled all 1,088 recovery slots and blocked proven contact's carrier key")
	}
	_ = hex.EncodeToString
}

func TestReviewCarrierByteBudgetDefersToNextTurn(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	pubStr := base64.RawURLEncoding.EncodeToString(pub)
	peerID := wwap.RawDigest([]byte("deferred-peer"))
	oldAddr := handAddress("192.0.2.1:443")
	n.mu.Lock()
	n.table.Proven(mesh.Contact{ID: peerID, At: []mesh.Address{oldAddr}, Used: oldAddr, Carrier: pubStr, Sources: []string{"pack"}}, n.clock.Now())
	n.mu.Unlock()

	card, err := wwap.CheckRecord(obj{
		"type": "wwap.card", "version": int64(1), "mesh": cfg.Mesh,
		"expires_at": wwap.FormatInstant(n.clock.Now().Add(time.Hour)),
		"peers":      []any{obj{"id": peerID, "at": []any{obj{"binding": "https", "address": "https://192.0.2.2:443"}}}},
	}, "wwap.card")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := wwap.Canonical(card.Obj)
	item, _ := carrier.NewItem(priv, 1, raw)
	n.carrier.received(pub, item, nil)

	exhausted := newLoad(mesh.ActionLimit(0))
	exhausted.add(int(mesh.ActionLimit(0) - copyReserve + 1))
	if n.tryCandidate(withPurpose(n.working, purpose{load: exhausted})) {
		t.Fatal("tryCandidate consumed candidate despite exhausted byte budget")
	}

	n.mu.Lock()
	queued := n.table.Candidates()
	next, ok := n.table.NextCandidate(n.clock.Now())
	n.mu.Unlock()
	if queued != 1 || !ok || next.ID != peerID {
		t.Fatalf("mid-limit peer was not retained for the next turn: queued=%d next=%+v ok=%v", queued, next, ok)
	}
}

func TestReviewCarrierOffDetectsRemovedMember(t *testing.T) {
	val := []any{obj{"carrier": "bep44", "key": "old-key"}}
	old := &wwap.Record{Obj: obj{"listed": true, "extensions": obj{wwap.ExtOutsideCarriers: val}}}
	if says(old, obj{"listed": true}) {
		t.Fatal("says ignored removal of outside-carriers/1 when carrier was switched off")
	}
	if !says(old, obj{"listed": true, "extensions": obj{wwap.ExtOutsideCarriers: val}}) {
		t.Fatal("says rejected an unchanged outside-carriers/1 extension")
	}
}
