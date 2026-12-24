package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/carrier"
	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

func TestReviewThirdDefaultRouterIDRotation(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	address := DefaultCarrierRouters[0]
	oldID := carrier.Target([]byte("old router identity"))
	newID := carrier.Target([]byte("new router identity"))
	n.carrier.rememberStarts([]carrier.Node{{ID: oldID, Address: address}})
	n.mu.Lock()
	start := n.carrier.starts[address]
	n.mu.Unlock()
	if start.ID != (carrier.ID{}) {
		t.Fatalf("default router retained node ID %x", start.ID)
	}
	n.carrier.dht.SetStarts([]carrier.Node{start})
	n.carrier.dht.Transport = carrier.TransportFunc(func(_ context.Context, _ string, request []byte) ([]byte, error) {
		tx, ok := carrier.TransactionOf(request)
		if !ok {
			return nil, errors.New("missing transaction")
		}
		response := append([]byte("d1:rd2:id20:"), newID[:]...)
		response = append(response, []byte("e1:t4:")...)
		response = append(response, tx...)
		return append(response, []byte("1:y1:re")...), nil
	})
	result, err := n.carrier.dht.Lookup(context.Background(), bytes.Repeat([]byte{71}, ed25519.PublicKeySize))
	if !errors.Is(err, carrier.ErrNotFound) || result.Answered != 1 || len(result.Closest) != 1 || result.Closest[0].ID != newID {
		t.Fatalf("rotated default router response rejected: result=%+v err=%v", result, err)
	}
}

func TestReviewThirdLookupDoesNotSerializeNetwork(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	entered := make(chan struct{})
	var calls atomic.Int32
	n.carrier.dht.Transport = carrier.TransportFunc(func(ctx context.Context, _ string, _ []byte) ([]byte, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return nil, errors.New("offline")
	})
	key := bytes.Repeat([]byte{72}, ed25519.PublicKeySize)
	firstCtx, cancelFirst := context.WithCancel(context.Background())
	firstDone := make(chan struct{})
	go func() {
		_, _ = n.carrier.lookup(firstCtx, key)
		close(firstDone)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		cancelFirst()
		t.Fatal("first lookup did not enter transport")
	}
	secondCtx, cancelSecond := context.WithTimeout(context.Background(), 30*time.Millisecond)
	secondDone := make(chan error, 1)
	go func() {
		_, err := n.carrier.lookup(secondCtx, key)
		secondDone <- err
	}()
	select {
	case <-secondDone:
	case <-time.After(200 * time.Millisecond):
		cancelFirst()
		<-firstDone
		<-secondDone
		t.Fatal("second lookup waited for the first lookup's network operation")
	}
	cancelSecond()
	cancelFirst()
	<-firstDone
}

func TestReviewThirdRecoveryKnownContactBeforeOrigin(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	now := n.clock.Now()
	knownKey := bytes.Repeat([]byte{73}, ed25519.PublicKeySize)
	unknownKey := bytes.Repeat([]byte{74}, ed25519.PublicKeySize)
	known := base64.RawURLEncoding.EncodeToString(knownKey)
	unknown := base64.RawURLEncoding.EncodeToString(unknownKey)
	address := handAddress("192.0.2.73:443")
	n.mu.Lock()
	n.table.Proven(mesh.Contact{ID: "known", At: []mesh.Address{address}, Used: address, Carrier: known}, now)
	n.carrier.origins[unknown] = []carrierOrigin{{ID: "unknown", Until: now.Add(time.Hour)}}
	n.carrier.syncLocked()
	n.mu.Unlock()
	n.down("known")
	n.carrier.recovery.Restore(now.Add(-2*time.Minute), nil)
	n.carrier.recovery.Shuffle = func(int, func(int, int)) {}
	var order []string
	n.carrier.lookupFunc = func(_ context.Context, key []byte) (carrier.Item, error) {
		order = append(order, base64.RawURLEncoding.EncodeToString(key))
		return carrier.Item{}, carrier.ErrNotFound
	}
	if _, err := n.carrier.recovery.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != known || order[1] != unknown {
		t.Fatalf("recovery order = %v, want %s before %s", order, known, unknown)
	}
}

func TestReviewThirdCarrierConflictReported(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, log := opened(t, cfg)
	before := n.count.Errors.Load()
	n.carrier.received(bytes.Repeat([]byte{75}, ed25519.PublicKeySize), carrier.Item{}, carrier.ErrConflict)
	if got := n.count.Errors.Load(); got != before+1 {
		t.Fatalf("error count = %d, want %d", got, before+1)
	}
	reports := events(log, "error")
	if len(reports) == 0 || reports[len(reports)-1]["code"] != "CARRIER_CONFLICT" {
		t.Fatalf("conflict was not reported: %v", reports)
	}
}
