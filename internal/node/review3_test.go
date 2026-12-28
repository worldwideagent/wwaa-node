package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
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

func TestReview3CarrierRequiresFinal(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier = true
	cfg.Final = false
	if _, err := Open(cfg); err == nil {
		t.Fatal("Open accepted Carrier=true with Final=false")
	}
	cfg.Final = true
	n, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open rejected Carrier=true with Final=true: %v", err)
	}
	n.Close()
}

func TestReview3StoredItemStillAsksRelay(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.CarrierRelay = "https://relay.example"
	n, _ := opened(t, cfg)

	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{81}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	item1, _ := carrier.NewItem(priv, 1, []byte("addr-1"))
	item2, _ := carrier.NewItem(priv, 2, []byte("addr-2"))
	raw1, _ := item1.Encode()
	raw2, _ := item2.Encode()

	n.carrier.dht.Transport = carrier.TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
		return nil, errors.New("udp blocked")
	})
	current := raw1
	relayCalls := 0
	n.carrier.https.Doer = carrierDoerFunc(func(*http.Request) (*http.Response, error) {
		relayCalls++
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(current))}, nil
	})
	got, err := n.carrier.lookup(context.Background(), pub)
	if err != nil || got.Seq != 1 || relayCalls != 1 {
		t.Fatalf("first lookup: got=%+v err=%v relayCalls=%d", got, err, relayCalls)
	}
	current = raw2
	got, err = n.carrier.lookup(context.Background(), pub)
	if err != nil || got.Seq != 2 || relayCalls != 2 {
		t.Fatalf("second lookup did not ask relay for newer item: got=%+v err=%v relayCalls=%d", got, err, relayCalls)
	}
	// When relay returns an older sequence (seq 1) after reader holds seq 2, highest sequence (seq 2) wins.
	current = raw1
	got, err = n.carrier.lookup(context.Background(), pub)
	if err != nil || got.Seq != 2 || relayCalls != 3 {
		t.Fatalf("older relay item hid higher stored sequence: got=%+v err=%v relayCalls=%d", got, err, relayCalls)
	}
}

func TestReview3HealthyNodeDoesNotLookup(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	now := n.clock.Now()
	addr := handAddress("192.0.2.82:443")
	n.mu.Lock()
	n.table.Proven(mesh.Contact{ID: "healthy", At: []mesh.Address{addr}, Used: addr, Carrier: n.carrier.publicKey}, now)
	n.carrier.syncLocked()
	n.mu.Unlock()
	// Last contact timestamp is older than 60s, but healthy is still live with no failures.
	n.carrier.recovery.Restore(now.Add(-5*time.Minute), nil)
	var lookups int
	n.carrier.lookupFunc = func(context.Context, []byte) (carrier.Item, error) {
		lookups++
		return carrier.Item{}, carrier.ErrNotFound
	}
	if _, err := n.carrier.recovery.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if lookups != 0 {
		t.Fatalf("healthy node ran %d lookups while contact was live with no failures", lookups)
	}
	// Once the contact fails a question, recovery still waits 60s before looking up.
	n.down("healthy")
	if _, err := n.carrier.recovery.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if lookups != 0 {
		t.Fatalf("recovery ran %d lookups immediately after contact failed without waiting 60s", lookups)
	}
	// After 60s without a healthy live contact, recovery runs.
	n.carrier.recovery.Restore(n.clock.Now().Add(-2*time.Minute), nil)
	if _, err := n.carrier.recovery.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if lookups == 0 {
		t.Fatal("recovery did not look up after 60s without a healthy live contact")
	}
}

func TestReview3ContactKeyLearnedAndReplaced(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	peer, _ := opened(t, config(t, 2))
	// Prove peer before it had a carrier key.
	rec0, locs, pins, ans := signedPeerNodeRecord(t, peer, "")
	n.proven(rec0, locs, pins, locs[0], ans, true, "pack", tryAttempt{})
	n.mu.Lock()
	if got := n.table.Get(peer.self.ID).Carrier; got != "" {
		n.mu.Unlock()
		t.Fatalf("initial carrier key = %q, want empty", got)
	}
	n.mu.Unlock()

	// Peer enables carrier; a newer record (or same revision) updates Contact.Carrier.
	key1 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{83}, ed25519.PublicKeySize))
	rec1, _, _, _ := signedPeerNodeRecord(t, peer, key1)
	n.mu.Lock()
	n.nameIssuer(rec1, []string{"pack"}, "192.0.0.0/16", n.clock.Now())
	got1 := n.table.Get(peer.self.ID).Carrier
	rem1 := n.carrier.recovery.Remembered()
	n.mu.Unlock()
	if got1 != key1 || rem1 != 1 {
		t.Fatalf("contact carrier key not learned: got=%q rem=%d", got1, rem1)
	}

	// Peer rotates carrier key; newer record replaces Contact.Carrier.
	key2 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{84}, ed25519.PublicKeySize))
	rec2, _, _, _ := signedPeerNodeRecord(t, peer, key2)
	n.mu.Lock()
	n.nameIssuer(rec2, []string{"pack"}, "192.0.0.0/16", n.clock.Now())
	got2 := n.table.Get(peer.self.ID).Carrier
	// Same revision must also re-learn after Carrier was cleared (e.g. off->on toggle).
	n.info[peer.self.ID].Revision = revisionOf(rec2)
	n.table.Get(peer.self.ID).Carrier = ""
	n.nameIssuer(rec2, []string{"pack"}, "192.0.0.0/16", n.clock.Now())
	gotSame := n.table.Get(peer.self.ID).Carrier
	n.mu.Unlock()
	if got2 != key2 || gotSame != key2 {
		t.Fatalf("contact carrier key not replaced/re-learned: got2=%q gotSame=%q want=%q", got2, gotSame, key2)
	}
}

func TestReview3DHTAddressRulePrivateMesh(t *testing.T) {
	cfg := config(t, 1)
	cfg.Mesh = "private-mesh"
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	udp := n.carrier.dht.Transport.(*carrierUDP)
	for _, bad := range []string{"255.255.255.255:6881", "127.0.0.1:6881", "192.168.1.1:6881", "169.254.169.254:53", "224.0.0.1:6881"} {
		if n.carrier.usableStart(bad) {
			t.Errorf("usableStart accepted %s in private mesh", bad)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := udp.Query(ctx, bad, []byte("x"))
		cancel()
		if !errors.Is(err, carrier.ErrMalformed) {
			t.Errorf("udp.Query(%s) in private mesh = %v, want ErrMalformed", bad, err)
		}
	}
	if !n.carrier.usableStart("198.51.100.5:6881") {
		t.Fatal("usableStart rejected public unicast IP")
	}
}

func TestReview3OutageKeepsRememberedStarts(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	var starts []carrier.Node
	for i := 0; i < 12; i++ {
		starts = append(starts, carrier.Node{Address: fmt.Sprintf("198.51.100.%d:6881", i+1)})
	}
	n.carrier.rememberStarts(starts)
	n.carrier.dht.Transport = carrier.TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
		return nil, errors.New("network is unreachable")
	})
	_, _ = n.carrier.lookup(context.Background(), bytes.Repeat([]byte{85}, ed25519.PublicKeySize))
	n.carrier.publishOwn()
	n.mu.Lock()
	kept := 0
	for _, s := range starts {
		if _, ok := n.carrier.starts[s.Address]; ok {
			kept++
		}
	}
	n.mu.Unlock()
	if kept != len(starts) {
		t.Fatalf("outage deleted remembered starts: kept %d of %d", kept, len(starts))
	}
}

func TestReview3NodeIDRandomPerStart(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.Addresses = []string{"https://124.31.75.21:8443"}
	n1, _ := opened(t, cfg)
	id1 := n1.carrier.dht.NodeID
	pub := n1.carrier.private.Public().(ed25519.PublicKey)
	if id1 == carrier.Target(pub) {
		t.Fatal("DHT NodeID derived from carrier public key")
	}
	if !carrier.ConformsBEP42(id1, "124.31.75.21:6881") {
		t.Fatalf("DHT NodeID %x does not conform to BEP 42 for known own address", id1)
	}
	_ = n1.save()
	n1.Close()

	n2, _ := opened(t, cfg)
	id2 := n2.carrier.dht.NodeID
	n2.Close()
	if id1 == id2 {
		t.Fatal("DHT NodeID did not change on restart")
	}
}

func TestReview3PublishBackoffOnFailure(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.CarrierRelay = "https://relay.example"
	n, _ := opened(t, cfg)
	dhtCalls, httpsCalls := 0, 0
	n.carrier.dht.Transport = carrier.TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
		dhtCalls++
		return nil, errors.New("udp blocked")
	})
	n.carrier.https.Doer = carrierDoerFunc(func(*http.Request) (*http.Response, error) {
		httpsCalls++
		return nil, errors.New("relay down")
	})
	n.carrier.publishOwn()
	if dhtCalls == 0 || httpsCalls != 1 {
		t.Fatalf("initial attempt: dht=%d https=%d", dhtCalls, httpsCalls)
	}
	n.mu.Lock()
	w1 := n.carrier.waitDHT
	n.mu.Unlock()
	if w1 != time.Minute {
		t.Fatalf("first backoff = %v, want 1m", w1)
	}
	// Immediate retry must be skipped while within backoff window.
	prevDHT := dhtCalls
	n.carrier.publishOwn()
	if dhtCalls != prevDHT || httpsCalls != 1 {
		t.Fatalf("failed publication retried before backoff: dht=%d->%d https=%d", prevDHT, dhtCalls, httpsCalls)
	}
	// Check exponential sequence: 1m -> 2m -> 4m -> ... -> 60m.
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour}
	var got time.Duration
	for _, w := range want {
		got = nextCarrierBackoff(got)
		if got != w {
			t.Fatalf("nextCarrierBackoff = %v, want %v", got, w)
		}
	}
}

func TestReview3WrongIDDoesNotEvictStart(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	realID := carrier.Target([]byte("live-start-real"))
	wrongID := carrier.Target([]byte("forged-start-id"))
	liveStart := carrier.Node{ID: realID, Address: "198.51.100.77:6881"}
	n.carrier.rememberStarts([]carrier.Node{liveStart})

	// Router answers naming liveStart with wrongID, and liveStart answers with realID.
	routerAddr := DefaultCarrierRouters[0]
	routerID := carrier.Target([]byte("router-1"))
	var compact [26]byte
	copy(compact[:20], wrongID[:])
	copy(compact[20:24], []byte{198, 51, 100, 77})
	compact[24], compact[25] = byte(6881>>8), byte(6881&0xff)

	n.carrier.dht.SetStarts([]carrier.Node{{Address: routerAddr}})
	n.carrier.dht.Transport = carrier.TransportFunc(func(_ context.Context, addr string, req []byte) ([]byte, error) {
		tx, ok := carrier.TransactionOf(req)
		if !ok {
			return nil, errors.New("no tx")
		}
		txPart := fmt.Sprintf("1:t%d:%s1:y1:re", len(tx), string(tx))
		if addr == routerAddr {
			return append(append(append([]byte("d1:rd2:id20:"), routerID[:]...), append([]byte("5:nodes26:"), compact[:]...)...), append([]byte("e"), []byte(txPart)...)...), nil
		}
		if addr == liveStart.Address {
			return append(append([]byte("d1:rd2:id20:"), realID[:]...), append([]byte("e"), []byte(txPart)...)...), nil
		}
		return nil, errors.New("dead")
	})
	_, _ = n.carrier.lookup(context.Background(), bytes.Repeat([]byte{86}, ed25519.PublicKeySize))
	n.mu.Lock()
	_, stillThere := n.carrier.starts[liveStart.Address]
	n.mu.Unlock()
	if !stillThere {
		t.Fatal("live start node was evicted because another answer named it with a wrong ID")
	}
}

func TestReview3NodeLookupReturnsOfflineWhenUnanswered(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	n.carrier.dht.Transport = carrier.TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
		return nil, errors.New("unreachable")
	})
	_, err := n.carrier.lookup(context.Background(), bytes.Repeat([]byte{87}, ed25519.PublicKeySize))
	if !errors.Is(err, carrier.ErrOffline) {
		t.Fatalf("unanswered lookup error = %v, want ErrOffline", err)
	}
}

func TestReview3ChangedOwnAddressPublishesAtOnce(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.Real, cfg.MaxRecords, cfg.MaxBytes = true, DefaultMaxRecords, DefaultMaxBytes
	cfg.Addresses = []string{"https://198.51.100.1:8443"}
	cfg.CarrierRelay = "https://relay.example"
	n, _ := opened(t, cfg)
	var seen []string
	doer := carrierDoerFunc(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		item, err := carrier.ParseItem(body)
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, string(item.Value))
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})
	n.mu.Lock()
	n.carrier.lastDHT = n.clock.Now()
	n.mu.Unlock()
	n.carrier.https.Doer = doer
	n.carrier.publishOwn()
	if len(seen) != 1 {
		t.Fatalf("initial publish count = %d, want 1", len(seen))
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	n.Close()

	// Restart with a new public address within the same hour: must publish at once.
	cfg.Addresses = []string{"https://198.51.100.2:8443"}
	n2, _ := opened(t, cfg)
	n2.mu.Lock()
	n2.carrier.lastDHT = n2.clock.Now()
	n2.mu.Unlock()
	n2.carrier.https.Doer = doer
	n2.carrier.publishOwn()
	n2.Close()
	if len(seen) != 2 || !bytes.Contains([]byte(seen[1]), []byte("198.51.100.2")) {
		t.Fatalf("changed own address was not published at once: seen=%v", seen)
	}
}

func TestReview3OwnItemSequenceAfterClockBack(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	future := n.clock.Now().Unix() + 365*24*3600
	futureItem, err := carrier.NewItem(n.carrier.private, future, []byte("future-card"))
	if err != nil {
		t.Fatal(err)
	}
	if err := n.carrier.reader.Add(futureItem); err != nil {
		t.Fatal(err)
	}
	item, _, ok, err := n.carrier.ownItem()
	if err != nil || !ok || item.Seq != future+1 {
		t.Fatalf("ownItem after clock ahead: ok=%v seq=%d err=%v (want %d)", ok, item.Seq, err, future+1)
	}
}

func TestReview3RecoveredProofsGoThroughOneTimer(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.Real, cfg.MaxRecords, cfg.MaxBytes = true, DefaultMaxRecords, DefaultMaxBytes
	n, _ := opened(t, cfg)
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{88}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	pubStr := base64.RawURLEncoding.EncodeToString(pub)
	peerID := wwap.RawDigest([]byte("timer-peer"))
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
		"peers":      []any{obj{"id": peerID, "at": []any{obj{"binding": "https", "address": "https://peer.example:443"}}}},
	}, "wwap.card")
	raw, _ := wwap.Canonical(card.Obj)
	item, _ := carrier.NewItem(priv, 1, raw)
	n.carrier.received(pub, item, nil)
	if dials.Load() != 0 {
		t.Fatalf("received() dialed directly (%d times) instead of queuing for the one timer", dials.Load())
	}
	// With an exhausted one-timer budget, tryCandidate must not start a proof and must keep the candidate.
	exhausted := newLoad(mesh.ActionLimit(0))
	exhausted.add(int(mesh.ActionLimit(0) - copyReserve + 1))
	if n.tryCandidate(withPurpose(n.working, purpose{load: exhausted})) {
		t.Fatal("tryCandidate started proof despite exhausted byte budget")
	}
	n.mu.Lock()
	next, ok := n.table.NextCandidate(n.clock.Now())
	n.mu.Unlock()
	if !ok || next.ID != peerID || len(next.At) == 0 || next.At[0].Address != "https://peer.example:443" {
		t.Fatalf("recovered peer not queued for one timer: ok=%v next=%+v", ok, next)
	}
}

func TestReview3LongAddressesTrimmedToFit(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.Real, cfg.MaxRecords, cfg.MaxBytes = true, DefaultMaxRecords, DefaultMaxBytes
	pad := strings.Repeat("a", 350)
	cfg.Addresses = []string{
		"https://198.51.100.1:8443/" + pad,
		"https://198.51.100.2:8443/" + pad,
		"https://198.51.100.3:8443/" + pad,
		"https://198.51.100.4:8443/" + pad,
	}
	n, _ := opened(t, cfg)
	item, addrs, ok, err := n.carrier.ownItem()
	if err != nil || !ok || len(addrs) == 0 || len(addrs) >= len(cfg.Addresses) {
		t.Fatalf("ownItem with 4 long addresses: ok=%v len(addrs)=%d err=%v", ok, len(addrs), err)
	}
	if len(item.Value) == 0 || !bytes.Contains(item.Value, []byte("198.51.100.1")) {
		t.Fatalf("trimmed card missing first address: %s", item.Value)
	}
}

func TestReview3OperatorSeesCarrierFailuresOncePerHour(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.Real, cfg.MaxRecords, cfg.MaxBytes = true, DefaultMaxRecords, DefaultMaxBytes
	cfg.Events = false
	cfg.Addresses = []string{"https://198.51.100.1:8443"}
	n, log := opened(t, cfg)
	n.carrier.dht.Transport = carrier.TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
		return nil, errors.New("udp blocked")
	})
	// Fail publish twice within the hour: readable line must appear once.
	n.carrier.publishOwn()
	n.mu.Lock()
	n.carrier.nextDHT = time.Time{}
	n.mu.Unlock()
	n.carrier.publishOwn()
	if got := strings.Count(log.String(), "Carrier publication failed (dht)."); got != 1 {
		t.Fatalf("readable publish failure lines = %d, want 1\n%s", got, log.String())
	}
	// Fail recovery lookup twice within the hour: readable line must appear once.
	n.carrier.received(bytes.Repeat([]byte{89}, ed25519.PublicKeySize), carrier.Item{}, carrier.ErrNotFound)
	n.carrier.received(bytes.Repeat([]byte{89}, ed25519.PublicKeySize), carrier.Item{}, carrier.ErrNotFound)
	if got := strings.Count(log.String(), "Carrier recovery lookup failed."); got != 1 {
		t.Fatalf("readable lookup failure lines = %d, want 1\n%s", got, log.String())
	}
}

func TestReview3StoredConflictNotReportedOnRestart(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, ed25519.SeedSize))
	a, _ := carrier.NewItem(priv, 1, []byte("value-a"))
	b, _ := carrier.NewItem(priv, 1, []byte("value-b"))
	if err := n.carrier.reader.Add(a); err != nil {
		t.Fatal(err)
	}
	if err := n.carrier.reader.Add(b); !errors.Is(err, carrier.ErrConflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	n.Close()

	reopened, _ := opened(t, cfg)
	defer reopened.Close()
	if got := reopened.count.Errors.Load(); got != 0 {
		t.Fatalf("reopening stored conflict logged %d new errors, want 0", got)
	}
	if _, ok := reopened.carrier.reader.Get(priv.Public().(ed25519.PublicKey)); ok {
		t.Fatal("stored conflict was not preserved across restart")
	}
}

func TestReview3UDPIgnoresWrongTxAndForeignAddr(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback UDP unavailable: %v", err)
	}
	defer srv.Close()
	other, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback UDP unavailable: %v", err)
	}
	defer other.Close()

	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	defer n.Close()
	udp := n.carrier.dht.Transport.(*carrierUDP)
	udp.allowLocal = true

	req := []byte("d1:q3:get1:t4:abcd1:y1:qe")
	wrongTx := []byte("d1:rd2:id20:01234567890123456789e1:t4:zzzz1:y1:re")
	rightTx := []byte("d1:rd2:id20:01234567890123456789e1:t4:abcd1:y1:re")
	foreignTx := []byte("d1:rd2:id20:99999999999999999999e1:t4:abcd1:y1:re")

	go func() {
		buf := make([]byte, 1024)
		_, clientAddr, err := srv.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = other.WriteTo(foreignTx, clientAddr)
		_, _ = srv.WriteTo(wrongTx, clientAddr)
		time.Sleep(15 * time.Millisecond)
		_, _ = srv.WriteTo(rightTx, clientAddr)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := udp.Query(ctx, srv.LocalAddr().String(), req)
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("sandbox blocked loopback UDP: %v", err)
		}
		t.Fatalf("Query failed: %v", err)
	}
	if !bytes.Equal(got, rightTx) {
		t.Fatalf("Query accepted wrong packet: got %q, want %q", got, rightTx)
	}
}

func TestReview3CopiedKeyDoesNotBlockOwner(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	copier, _ := opened(t, config(t, 2))
	owner, _ := opened(t, config(t, 3))

	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	pubStr := base64.RawURLEncoding.EncodeToString(pub)

	recCopier, _, _, _ := signedPeerNodeRecord(t, copier, pubStr)
	recOwner, _, _, _ := signedPeerNodeRecord(t, owner, pubStr)
	now := n.clock.Now()
	n.mu.Lock()
	n.nameIssuer(recCopier, []string{"pack-m"}, "192.0.0.0/16", now)
	n.nameIssuer(recOwner, []string{"pack-v"}, "192.0.0.0/16", now)
	n.mu.Unlock()

	card, _ := wwap.CheckRecord(obj{
		"type": "wwap.card", "version": int64(1), "mesh": cfg.Mesh,
		"expires_at": wwap.FormatInstant(now.Add(time.Hour)),
		"peers":      []any{obj{"id": owner.self.ID, "at": []any{obj{"binding": "https", "address": "https://198.51.100.91:443"}}}},
	}, "wwap.card")
	raw, _ := wwap.Canonical(card.Obj)
	item, _ := carrier.NewItem(priv, 1, raw)
	n.carrier.received(pub, item, nil)

	n.mu.Lock()
	sources := n.table.Sources(owner.self.ID)
	n.mu.Unlock()
	if len(sources) != 1 || sources[0] != "pack-v" {
		t.Fatalf("copied key blocked owner from recovery: sources=%v", sources)
	}
}

func TestReview3UDPPlacesCoverConcurrentLookups(t *testing.T) {
	if CarrierUDPAtOnce < 2*carrier.LookupWidth || CarrierUDPAtOnce < 8 {
		t.Fatalf("CarrierUDPAtOnce = %d, want >= 8", CarrierUDPAtOnce)
	}
}

func TestReview3CarrierOffClearsStoredContactKeys(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	addr := handAddress("192.0.2.92:443")
	n.mu.Lock()
	n.table.Proven(mesh.Contact{ID: "peer-on", At: []mesh.Address{addr}, Used: addr, Carrier: n.carrier.publicKey}, n.clock.Now())
	n.mu.Unlock()
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	n.Close()

	cfg.Carrier = false
	off, _ := opened(t, cfg)
	n2Key := off.table.Get("peer-on").Carrier
	if n2Key != "" {
		off.Close()
		t.Fatalf("Carrier=false retained Contact.Carrier=%q on Open", n2Key)
	}
	if err := off.save(); err != nil {
		off.Close()
		t.Fatal(err)
	}
	off.Close()

	reopened, _ := opened(t, cfg)
	defer reopened.Close()
	if got := reopened.table.Get("peer-on").Carrier; got != "" {
		t.Fatalf("Carrier=false retained Contact.Carrier=%q in node.json", got)
	}
}

func TestNotes5OutsideCarriersUnknownEntryIgnored(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	own := n.current(obj{"type": "wwap.node"}, n.clock.Now())
	list, ok := own.Map("extensions")[wwap.ExtOutsideCarriers].([]any)
	if !ok || len(list) != 1 {
		t.Fatalf("own outside-carriers/1 = %#v", own.Map("extensions")[wwap.ExtOutsideCarriers])
	}
	entry, _ := list[0].(obj)
	if entry["carrier"] != "bep44" || entry["key"] != n.carrier.publicKey {
		t.Fatalf("own outside-carriers/1[0] = %#v, want bep44/%s", entry, n.carrier.publicKey)
	}
	if n.carrier.publicKey == n.self.Pin || n.carrier.publicKey == n.self.ID {
		t.Fatal("carrier key reused identity or TLS key material")
	}

	bepKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{93}, ed25519.PublicKeySize))
	withUnknown := &wwap.Record{Obj: obj{
		"extensions": obj{wwap.ExtOutsideCarriers: []any{
			obj{"carrier": "alpha", "key": "opaque"},
			obj{"carrier": "bep44", "key": bepKey},
			obj{"carrier": "urn:example:carrier", "key": "other"},
		}},
	}}
	if got := carrierKeyOf(withUnknown); got != bepKey {
		t.Fatalf("carrierKeyOf with unknown entries = %q, want %q", got, bepKey)
	}
	onlyUnknown := &wwap.Record{Obj: obj{
		"extensions": obj{wwap.ExtOutsideCarriers: []any{obj{"carrier": "urn:example:carrier", "key": "other"}}},
	}}
	if got := carrierKeyOf(onlyUnknown); got != "" {
		t.Fatalf("carrierKeyOf with only unknown carrier = %q, want empty", got)
	}
}

func TestNotes6StoredStartsLimit32(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	discovered := make([]carrier.Node, 64)
	for i := range discovered {
		discovered[i] = carrier.Node{Address: fmt.Sprintf("198.51.100.%d:6881", i+1)}
	}
	n.carrier.rememberStarts(discovered)
	if got := len(n.carrier.dht.Starts); got != 32 {
		t.Fatalf("dht.Starts = %d, want 32", got)
	}
	for _, router := range DefaultCarrierRouters {
		if !slices.ContainsFunc(n.carrier.dht.Starts, func(s carrier.Node) bool { return s.Address == router }) {
			t.Fatalf("default router %s missing from 32 starts", router)
		}
	}
	var mu sync.Mutex
	asked := map[string]bool{}
	n.carrier.dht.Transport = carrier.TransportFunc(func(_ context.Context, addr string, _ []byte) ([]byte, error) {
		mu.Lock()
		asked[addr] = true
		mu.Unlock()
		return nil, errors.New("dead")
	})
	_, _ = n.carrier.dht.Lookup(context.Background(), bytes.Repeat([]byte{94}, ed25519.PublicKeySize))
	if len(asked) > 32 {
		t.Fatalf("Lookup asked %d addresses, want <= 32", len(asked))
	}
	for _, router := range DefaultCarrierRouters {
		if !asked[router] {
			t.Fatalf("Lookup did not ask default router %s within 32 starts", router)
		}
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	n.Close()

	reopened, _ := opened(t, cfg)
	defer reopened.Close()
	if got := len(reopened.carrier.dht.Starts); got != 32 {
		t.Fatalf("reopened dht.Starts = %d, want 32", got)
	}
}
