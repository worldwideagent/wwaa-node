package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/carrier"
	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func carrierRequest(n *Node, method, target string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://carrier.test/bep44/"+target, bytes.NewReader(body))
	r.RemoteAddr = "192.0.2.1:1234"
	w := httptest.NewRecorder()
	n.server.http.Handler.ServeHTTP(w, r)
	return w
}

func TestCarrierOffByDefault(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	if n.carrier != nil {
		t.Fatal("carrier initialized while off")
	}
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	record := n.current(obj{"type": "wwap.node"}, n.clock.Now())
	if carrierKeyOf(record) != "" {
		t.Fatal("off node signed a carrier extension")
	}
	if _, exists := record.Obj["carrier"]; exists {
		t.Fatal("off node signed a carrier member")
	}
	if got := carrierRequest(n, http.MethodGet, "0000000000000000000000000000000000000000", nil); got.Code != http.StatusNotFound {
		t.Fatalf("off /bep44 status %d", got.Code)
	}
}

func TestCarrierRecordPersistenceAndWithdrawal(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	record := n.current(obj{"type": "wwap.node"}, n.clock.Now())
	if record.Obj["region"] != nil {
		t.Fatalf("new node signed region %v before choosing one", record.Obj["region"])
	}
	public := carrierKeyOf(record)
	decoded, err := wwap.B64Decode(public)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		t.Fatalf("own carrier key: %v, %d bytes", err, len(decoded))
	}
	contact := mesh.Contact{ID: "remembered", Carrier: public, Used: handAddress("192.0.2.2:443")}
	n.mu.Lock()
	n.table.Proven(contact, n.clock.Now())
	n.carrier.syncLocked()
	n.mu.Unlock()
	if n.carrier.recovery.Remembered() != 1 {
		t.Fatal("contact carrier key was not remembered")
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	withdrawal := maps.Clone(record.Obj)
	withdrawNode(withdrawal)
	if ext, _ := withdrawal["extensions"].(obj); ext[wwap.ExtOutsideCarriers] != nil {
		t.Fatal("withdrawal retained outside-carriers/1 extension")
	}
	if _, err := wwap.CheckRecord(withdrawal, "wwap.node"); err != nil {
		t.Fatalf("withdrawal form: %v", err)
	}

	reopened, _ := opened(t, cfg)
	if got := reopened.table.Get("remembered").Carrier; got != public {
		t.Fatalf("stored carrier key %q", got)
	}
	if reopened.carrier.publicKey != public || reopened.carrier.recovery.Remembered() != 1 {
		t.Fatal("carrier state did not survive restart")
	}
}

func TestCarrierHTTPService(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	item, err := carrier.NewItem(private, 1, []byte("opaque card"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := item.Encode()
	id := carrier.Target(item.Key)
	target := hex.EncodeToString(id[:])
	if got := carrierRequest(n, http.MethodPut, target, body); got.Code != http.StatusNoContent {
		t.Fatalf("PUT: %d %s", got.Code, got.Body.String())
	}
	got := carrierRequest(n, http.MethodGet, target, nil)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), body) {
		t.Fatalf("GET: %d, equal %v", got.Code, bytes.Equal(got.Body.Bytes(), body))
	}
}

func TestCarrierRecoveryProvesAddress(t *testing.T) {
	target := start(t, config(t, 1))
	defer target.kill()
	eventually(t, "target node record", 5*time.Second, func() bool {
		target.mu.Lock()
		defer target.mu.Unlock()
		return len(target.records) > 0
	})
	cfg := config(t, 2)
	cfg.Carrier, cfg.Final = true, true
	n, log := opened(t, cfg)
	close(n.ready)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	encoded := base64.RawURLEncoding.EncodeToString(public)
	old := handAddress("192.0.2.3:443")
	n.mu.Lock()
	n.table.Proven(mesh.Contact{ID: target.self.ID, At: []mesh.Address{old}, Used: old, Carrier: encoded, Sources: []string{"pack original"}}, n.clock.Now())
	n.carrier.syncLocked()
	n.mu.Unlock()
	card, err := wwap.CheckRecord(obj{"type": "wwap.card", "version": int64(1), "mesh": n.cfg.Mesh,
		"expires_at": wwap.FormatInstant(n.clock.Now().Add(time.Hour)),
		"peers":      []any{obj{"id": target.self.ID, "at": []any{obj{"binding": "https", "address": httpsAddress(target.cfg.Listen)}}}}}, "wwap.card")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := wwap.Canonical(card.Obj)
	item, err := carrier.NewItem(private, 1, raw)
	if err != nil {
		t.Fatal(err)
	}
	n.carrier.received(public, item, nil)
	ctx, cancel := context.WithTimeout(withPurpose(n.working, purpose{load: newLoad(mesh.ActionLimit(0))}), 60*time.Second)
	n.tryCandidate(ctx)
	cancel()
	n.mu.Lock()
	contact := n.table.Get(target.self.ID)
	n.mu.Unlock()
	if contact != nil && contact.Used == old && strings.Contains(log.String(), "connect: operation not permitted") {
		t.Skip("sandbox refused a loopback TCP connection")
	}
	if contact == nil || contact.Used.Address != httpsAddress(target.cfg.Listen) {
		t.Fatalf("recovered contact: %#v\n%s", contact, log.String())
	}
	if !slices.Equal(contact.Sources, []string{"pack original"}) {
		t.Fatalf("carrier became another source: %v", contact.Sources)
	}
	if contact.Carrier != "" {
		t.Fatalf("target without a carrier key retained %q", contact.Carrier)
	}
	n.Close()
}

func TestCarrierCloseStopsRecovery(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	started := make(chan struct{})
	n.carrier.lookupFunc = func(ctx context.Context, _ []byte) (carrier.Item, error) {
		close(started)
		<-ctx.Done()
		return carrier.Item{}, ctx.Err()
	}
	key := bytes.Repeat([]byte{4}, ed25519.PublicKeySize)
	if err := n.carrier.recovery.Remember(key); err != nil {
		t.Fatal(err)
	}
	n.carrier.recovery.Restore(time.Time{}, nil)
	if !n.startTask(func() { _ = n.carrier.recovery.Run(n.working) }) {
		t.Fatal("recovery did not start")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("recovery did not look up")
	}
	closed := make(chan struct{})
	go func() { n.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not stop recovery")
	}
	if !errors.Is(n.working.Err(), context.Canceled) {
		t.Fatalf("working context: %v", n.working.Err())
	}
}

type carrierDoerFunc func(*http.Request) (*http.Response, error)

func (f carrierDoerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestCarrierHTTPSPublishQuotaPersists(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	cfg.CarrierRelay = "https://relay.test"
	calls := 0
	doer := carrierDoerFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		item, err := carrier.ParseItem(body)
		if err != nil {
			t.Fatal(err)
		}
		card, err := wwap.ParseRecord(item.Value, "wwap.card")
		if err != nil || card.Str("mesh") != cfg.Mesh || len(card.Arr("peers")) != 1 {
			t.Fatalf("published card: %v, %#v", err, card)
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})
	n, _ := opened(t, cfg)
	n.mu.Lock()
	n.carrier.lastDHT = n.clock.Now()
	n.mu.Unlock()
	n.carrier.https.Doer = doer
	n.carrier.publishOwn()
	n.carrier.publishOwn()
	if calls != 1 {
		t.Fatalf("relay calls %d", calls)
	}
	if err := n.save(); err != nil {
		t.Fatal(err)
	}
	reopened, _ := opened(t, cfg)
	reopened.mu.Lock()
	reopened.carrier.lastDHT = reopened.clock.Now()
	reopened.mu.Unlock()
	reopened.carrier.https.Doer = doer
	reopened.carrier.publishOwn()
	if calls != 1 {
		t.Fatalf("relay call after restart within an hour: %d", calls)
	}
}

func TestCarrierCloseStopsDHTTasks(t *testing.T) {
	cfg := config(t, 1)
	cfg.Carrier, cfg.Final = true, true
	n, _ := opened(t, cfg)
	var once sync.Once
	started := make(chan struct{})
	n.carrier.dht.Transport = carrier.TransportFunc(func(ctx context.Context, _ string, _ []byte) ([]byte, error) {
		once.Do(func() { close(started) })
		<-ctx.Done()
		return nil, ctx.Err()
	})
	done := make(chan struct{})
	if !n.startTask(func() {
		_, _ = n.carrier.lookup(n.working, bytes.Repeat([]byte{3}, ed25519.PublicKeySize))
		close(done)
	}) {
		t.Fatal("lookup did not start")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("DHT question did not start")
	}
	n.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("DHT lookup survived Close")
	}
}
