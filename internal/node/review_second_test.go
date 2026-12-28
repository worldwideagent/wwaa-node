package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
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

// TestReviewSecondCarrierOffRemovesMemberAndIgnoresContactKey checks that switching
// Carrier off re-signs the own node record without "carrier" and that proven()
// does not store Contact.Carrier while off.
func TestReviewSecondCarrierOffRemovesMemberAndIgnoresContactKey(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	if got := carrierKeyOf(n.current(obj{"type": "wwap.node"}, n.clock.Now())); got == "" {
		t.Fatal("carrier-on node did not sign carrier key")
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	n.Close()

	cfg.Carrier = false
	off, _ := opened(t, cfg)
	if err := off.signRecords(); err != nil {
		t.Fatal(err)
	}
	rec := off.current(obj{"type": "wwap.node"}, off.clock.Now())
	if carrierKeyOf(rec) != "" {
		t.Fatalf("carrier-off re-sign retained outside-carriers/1 extension: %v", carrierKeyOf(rec))
	}

	peer, _ := opened(t, config(t, 2))
	pubStr := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{51}, ed25519.PublicKeySize))
	prec, locs, pins, ans := signedPeerNodeRecord(t, peer, pubStr)
	off.proven(prec, locs, pins, locs[0], ans, true, "pack", tryAttempt{})
	off.mu.Lock()
	storedKey := off.table.Get(peer.self.ID).Carrier
	off.mu.Unlock()
	if storedKey != "" {
		t.Fatalf("carrier-off node stored Contact.Carrier = %q", storedKey)
	}
}

// TestReviewSecondStartCarrierUsesStartTask verifies that Close() actually waits
// for publishLoop started by startCarrier() to finish cleanup.
func TestReviewSecondStartCarrierUsesStartTask(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)

	entered := make(chan struct{})
	var once sync.Once
	var exited atomic.Bool
	n.carrier.publishFunc = func(ctx context.Context) error {
		once.Do(func() { close(entered) })
		<-ctx.Done()
		time.Sleep(80 * time.Millisecond)
		exited.Store(true)
		return nil
	}
	n.carrier.lookupFunc = func(ctx context.Context, _ []byte) (carrier.Item, error) {
		<-ctx.Done()
		return carrier.Item{}, ctx.Err()
	}

	close(n.ready)
	n.startCarrier()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("startCarrier did not start publishLoop")
	}

	n.Close()
	if !exited.Load() {
		t.Fatal("Close returned before publishLoop exited (not tracked via startTask)")
	}
}

// TestReviewSecondForgetStartsEvictsFailedDiscoveries verifies that failed discovered
// DHT nodes are evicted by lookup when another node answers (not an outage), while
// DefaultCarrierRouters remain retained.
func TestReviewSecondForgetStartsEvictsFailedDiscoveries(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)

	dead := carrier.Node{Address: "198.51.100.77:6881"}
	n.carrier.rememberStarts([]carrier.Node{dead})
	routerID := carrier.Target([]byte("alive-router"))
	n.carrier.dht.Transport = carrier.TransportFunc(func(_ context.Context, addr string, req []byte) ([]byte, error) {
		if addr == DefaultCarrierRouters[0] {
			tx, _ := carrier.TransactionOf(req)
			tail := "e1:t" + string(rune('0'+len(tx))) + ":" + string(tx) + "1:y1:re"
			return append(append([]byte("d1:rd2:id20:"), routerID[:]...), []byte(tail)...), nil
		}
		return nil, errors.New("dead")
	})
	_, _ = n.carrier.lookup(context.Background(), bytes.Repeat([]byte{61}, ed25519.PublicKeySize))

	n.mu.Lock()
	_, stillDead := n.carrier.starts[dead.Address]
	missingDefault := 0
	for _, addr := range DefaultCarrierRouters {
		if _, ok := n.carrier.starts[addr]; !ok {
			missingDefault++
		}
	}
	n.mu.Unlock()
	if stillDead {
		t.Fatalf("failed discovered node %s was not evicted from starts", dead.Address)
	}
	if missingDefault != 0 {
		t.Fatalf("%d default routers were evicted from starts", missingDefault)
	}
}

// TestReviewSecondReceivedActionLimitAndKnownFirst verifies that received()
// preserves null region and original source without loopback sockets and queues
// known contacts before unproven origins for the node's one timer.
func TestReviewSecondReceivedActionLimitAndKnownFirst(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	close(n.ready)

	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{62}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	pubStr := base64.RawURLEncoding.EncodeToString(pub)

	knownID := wwap.RawDigest([]byte("known-first-peer"))
	unknownID := wwap.RawDigest([]byte("unknown-second-peer"))
	oldAddr := handAddress("192.0.2.11:443")

	n.mu.Lock()
	n.table.Proven(mesh.Contact{
		ID: knownID, At: []mesh.Address{oldAddr}, Used: oldAddr,
		IP: netip.MustParseAddr("192.0.2.11"), Region: nil, Carrier: pubStr, Sources: []string{"pack original"},
	}, n.clock.Now())
	n.carrier.origins[pubStr] = []carrierOrigin{{ID: unknownID, Source: "pack-unknown", Until: n.clock.Now().Add(time.Hour)}}
	n.carrier.syncLocked()
	n.mu.Unlock()

	// Place unknownID BEFORE knownID in the card to verify known-first queuing.
	card, err := wwap.CheckRecord(obj{
		"type": "wwap.card", "version": int64(1), "mesh": cfg.Mesh,
		"expires_at": wwap.FormatInstant(n.clock.Now().Add(time.Hour)),
		"peers": []any{
			obj{"id": unknownID, "at": []any{obj{"binding": "https", "address": "https://198.51.100.22:443"}}},
			obj{"id": knownID, "at": []any{obj{"binding": "https", "address": "https://198.51.100.21:443"}}},
		},
	}, "wwap.card")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := wwap.Canonical(card.Obj)
	item, _ := carrier.NewItem(priv, 1, raw)
	n.carrier.received(pub, item, nil)

	n.mu.Lock()
	first, ok1 := n.table.NextCandidate(n.clock.Now())
	second, ok2 := n.table.NextCandidate(n.clock.Now())
	sources := n.table.Sources(knownID)
	n.mu.Unlock()
	if !ok1 || !ok2 || first.ID != knownID || second.ID != unknownID {
		t.Fatalf("candidate order = (%s,%v) then (%s,%v), want known %s before unknown %s", first.ID, ok1, second.ID, ok2, knownID, unknownID)
	}
	if !slices.Equal(sources, []string{"pack original"}) {
		t.Fatalf("known contact sources altered by carrier: %v", sources)
	}
}

// TestReviewSecondCarrierRelayWithAttemptAndVerifiedTLS verifies that carrierRelayDoer.Do
// attaches a withAttempt dialSlot to the dial context and that verifiedHTTP verifies
// TLS certificates normally (InsecureSkipVerify == false, TLS 1.3+).
func TestReviewSecondCarrierRelayWithAttemptAndVerifiedTLS(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.CarrierRelay = "https://relay.example.com"
	n, _ := opened(t, cfg)
	n.names = newNames(n, "")
	n.names.known["relay.example.com"] = &nameEntry{
		ip:   netip.MustParseAddr("192.0.2.55"),
		next: n.clock.Forward() + time.Hour,
	}

	var sawSlot atomic.Bool
	n.client.opening = func(ctx context.Context, _ netip.Addr, _ time.Duration) func() {
		if slotOf(ctx) != nil {
			sawSlot.Store(true)
		}
		return func() {}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://relay.example.com/bep44/"+strings.Repeat("00", 20), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = (carrierRelayDoer{n: n, base: cfg.CarrierRelay}).Do(req)
	if !sawSlot.Load() {
		t.Fatal("carrierRelayDoer.Do did not attach withAttempt dialSlot to dial context")
	}

	hc := n.client.verifiedHTTP(cfg.CarrierRelay)
	tr, ok := hc.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		t.Fatalf("unexpected transport %T", hc.Transport)
	}
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.VerifyConnection != nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("verifiedHTTP TLS config weakened: InsecureSkipVerify=%v VerifyConnection=%v MinVersion=%x",
			tr.TLSClientConfig.InsecureSkipVerify, tr.TLSClientConfig.VerifyConnection != nil, tr.TLSClientConfig.MinVersion)
	}
}

// TestReviewSecondCarrierUDPDialMayConnect verifies that carrierUDP.Query enforces
// mesh.MayConnect in its dialer Control hook for public mesh before sending UDP.
func TestReviewSecondCarrierUDPDialMayConnect(t *testing.T) {
	cfg := config(t, 1)
	cfg.Mesh = "public"
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)

	udp := n.carrier.dht.Transport.(*carrierUDP)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := udp.Query(ctx, "127.0.0.1:6881", []byte("x"))
	if !errors.Is(err, carrier.ErrMalformed) {
		t.Fatalf("public mesh UDP query to loopback returned %v, want %v", err, carrier.ErrMalformed)
	}
}
