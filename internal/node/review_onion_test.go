package node

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const reviewOtherOnion = "https://sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion"

// onionPipeWithCert is an in-memory SOCKS5+TLS server presenting cert instead of remote.self.Cert.
func onionPipeWithCert(t *testing.T, client, remote *Node, cert tls.Certificate, handler http.Handler) *atomic.Int32 {
	t.Helper()
	var dials atomic.Int32
	client.client.tor.DialLocal = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		if network != "tcp" || address != "127.0.0.1:9050" {
			return nil, fmt.Errorf("local dial %s %s", network, address)
		}
		local, peer := net.Pipe()
		ok := remote.startTask(func() {
			defer peer.Close()
			if _, err := onionTestNegotiate(peer); err != nil {
				return
			}
			server := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
			if err := server.Handshake(); err != nil {
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			req.RemoteAddr = "127.0.0.1:12345"
			req.Close = true
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			resp := rec.Result()
			resp.Close = true
			_ = resp.Write(server)
		})
		if !ok {
			local.Close()
			peer.Close()
			return nil, errClosing
		}
		return local, nil
	}
	return &dials
}

// --- Fault-reproducing tests (expected to fail until repaired) ---

// TestReviewOnionPutAndGetVerifyCurrentPin checks that put and get enforce the current
// wwap.node record's TLS pin for Tor peers even when n.info has no cached pins (e.g., a
// covering node found during a lookup), including in mesh "public".
func TestReviewOnionPutAndGetVerifyCurrentPin(t *testing.T) {
	setup := func(t *testing.T, base int) (*Node, *Node, *wwap.Record, mesh.Peer, *atomic.Int32) {
		t.Helper()
		cCfg, rCfg, wCfg := onionTestConfig(t, base, true), onionTestConfig(t, base+1, true), onionTestConfig(t, base+2, true)
		cCfg.Mesh, rCfg.Mesh, wCfg.Mesh = "public", "public", "public"
		client, _ := opened(t, cCfg)
		remote, _ := opened(t, rCfg)
		wrong, _ := opened(t, wCfg)
		t.Cleanup(client.client.close)
		// Client holds remote's current signed wwap.node with remote.self.Pin,
		// while remote is not yet in client.info (as for a lookup-discovered covering node).
		rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
		onionTestOffer(t, client, remote, rec)
		var served atomic.Int32
		onionPipeWithCert(t, client, remote, wrong.self.Cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			served.Add(1)
			remote.server.http.Handler.ServeHTTP(w, r)
		}))
		close(client.ready)
		peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}, Region: remote.table.Own()}
		return client, remote, rec, peer, &served
	}

	t.Run("put", func(t *testing.T) {
		client, _, _, peer, served := setup(t, 101)
		ownRec := onionTestRecord(t, client, reviewOtherOnion, client.self.Pin)
		f := &offer{records: []*own{{rec: ownRec}}, one: 1024, size: 2048}
		ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
		if _, kept := client.put(ctx, peer, f); kept || served.Load() > 0 {
			t.Fatalf("put succeeded or sent request despite wrong TLS cert for pinned Tor peer (kept=%v, served=%d)", kept, served.Load())
		}
	})

	t.Run("get", func(t *testing.T) {
		client, _, rec, peer, served := setup(t, 121)
		ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
		if _, err := client.get(ctx, peer, rec.Digest()); err == nil || served.Load() > 0 {
			t.Fatalf("get succeeded or sent request despite wrong TLS cert for pinned Tor peer (err=%v, served=%d)", err, served.Load())
		}
	})
}

// TestReviewOnionCardAndStatusUseTorBinding verifies that a real node's Card() emits
// binding "tor" (not "https") for its configured .onion address, and status() reports
// transport "tor" (not "https") for a proven Tor contact.
func TestReviewOnionCardAndStatusUseTorBinding(t *testing.T) {
	cfg := onionTestConfig(t, 104, true)
	cfg.Real = true
	cfg.MaxRecords, cfg.MaxBytes = DefaultMaxRecords, DefaultMaxBytes
	cfg.Addresses = []string{"https://198.51.100.1:8443", onionTestAddress}
	n, _ := opened(t, cfg)

	b, err := n.Card()
	if err != nil {
		t.Fatalf("Card: %v", err)
	}
	r, err := wwap.ParseRecord(b, "wwap.card")
	if err != nil {
		t.Fatalf("ParseRecord(card): %v", err)
	}
	peers := r.Arr("peers")
	if len(peers) == 0 {
		t.Fatal("card has no peers")
	}
	at, _ := peers[0].(obj)["at"].([]any)
	foundTor := false
	for _, item := range at {
		m, _ := item.(obj)
		if m["address"] == onionTestAddress {
			if m["binding"] != "tor" {
				t.Errorf("card binding for %s = %q, want %q", onionTestAddress, m["binding"], "tor")
			}
			foundTor = true
		}
	}
	if !foundTor {
		t.Fatalf("card omitted onion address: %v", at)
	}

	// Prove a Tor contact and check status() reports transport "tor".
	remote, _ := opened(t, onionTestConfig(t, 105, true))
	record := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, n, remote, record)
	onionTestPipe(t, n, remote, remote.server.http.Handler)
	close(n.ready)
	ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}, Region: remote.table.Own()}
	if err := n.prove(ctx, peer, "test"); err != nil {
		t.Fatalf("prove: %v", err)
	}
	st := n.status()
	stPeers, _ := st["peers"].([]obj)
	if len(stPeers) != 1 || stPeers[0]["transport"] != "tor" {
		t.Errorf("status peers = %+v, want transport \"tor\"", stPeers)
	}
	n.client.close()
}

// TestReviewOnionOffKeepsClientLegacyBehavior checks that when TorSOCKS is empty (off),
// Client.http and Client.do do not switch to dialTor or 120s Tor timeouts.
func TestReviewOnionOffKeepsClientLegacyBehavior(t *testing.T) {
	n, _ := opened(t, onionTestConfig(t, 106, false))
	hc := n.client.http(t.Context(), onionTestAddress, nil)
	tr, ok := hc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport %T", hc.Transport)
	}
	if tr.TLSHandshakeTimeout != silence {
		t.Errorf("Tor off: TLSHandshakeTimeout = %v, want legacy %v", tr.TLSHandshakeTimeout, silence)
	}
	_, err := n.client.do(t.Context(), http.MethodGet, onionTestAddress, "/", nil, nil, 0)
	if errors.Is(err, onion.ErrOff) {
		t.Errorf("Tor off: Client.do routed through dialTor and returned onion.ErrOff (%v); legacy path should return errNoAddress", err)
	}
	n.client.close()
}

// TestReviewOnionConfigRequiresHTTPSBesideTor checks MSH-057 ("MAY beside https or a
// mailbox") and case-insensitive rejection of uppercase .ONION in checkConfiguredAddresses.
func TestReviewOnionConfigRequiresHTTPSBesideTor(t *testing.T) {
	if err := checkConfiguredAddresses([]string{onionTestAddress}, true); err == nil {
		t.Error("checkConfiguredAddresses accepted onion-only addresses without https (violates MSH-057)")
	}
	upper := "https://" + strings.ToUpper(strings.TrimPrefix(onionTestAddress, "https://")) + ":443"
	if err := checkConfiguredAddresses([]string{"https://198.51.100.1:8443", upper}, true); err == nil {
		t.Errorf("checkConfiguredAddresses accepted uppercase .ONION address %q", upper)
	}
}

// TestReviewOnionNamingSkipsDNSWhenTorUsable verifies that naming() returns nil without
// starting a DNS lookup when a usable tor locator is already present.
func TestReviewOnionNamingSkipsDNSWhenTorUsable(t *testing.T) {
	n, _ := opened(t, onionTestConfig(t, 107, true))
	remote, _ := opened(t, onionTestConfig(t, 1070, true))
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, n, remote, rec)
	var lookups atomic.Int32
	n.names = &names{
		n:     n,
		known: map[string]*nameEntry{},
		look: func(ctx context.Context, name string) (netip.Addr, error) {
			lookups.Add(1)
			return netip.MustParseAddr("198.51.100.2"), nil
		},
	}
	at := []mesh.Address{
		{Binding: "tor", Address: onionTestAddress},
		{Binding: "https", Address: "https://peer.example:8443"},
	}
	if open := n.naming(remote.self.ID, at); open != nil {
		t.Errorf("naming returned open lookup channel even though tor locator is immediately usable")
	}
	n.Close()
	if got := lookups.Load(); got != 0 {
		t.Errorf("naming triggered %d DNS lookups despite usable tor locator", got)
	}
}

// TestReviewOnionPublicProveRejectsDroppedPin checks that in mesh "public", proveAt
// refuses a Tor contact if the peer responds with a newer wwap.node record lacking a pin.
func TestReviewOnionPublicProveRejectsDroppedPin(t *testing.T) {
	cCfg, rCfg := onionTestConfig(t, 108, true), onionTestConfig(t, 109, true)
	cCfg.Mesh, rCfg.Mesh = "public", "public"
	client, _ := opened(t, cCfg)
	remote, _ := opened(t, rCfg)

	// Client initially holds an older pinned record for remote.
	oldRec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, oldRec)
	// Remote then publishes a newer pinless record for the same onion address.
	_ = onionTestRecord(t, remote, onionTestAddress, "")
	client.clock.offset.Add(5000)

	onionTestPipe(t, client, remote, remote.server.http.Handler)
	close(client.ready)

	ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}, Region: remote.table.Own()}
	if err := client.prove(ctx, peer, "test"); err == nil {
		t.Fatal("public prove accepted a Tor contact whose current returned wwap.node has no TLS pin")
	}
	client.client.close()
}

// --- Mutation-killing tests strengthening JOIN.md §3 rows (pass on current repo) ---

// TestReviewOnionNodeNoDNSLookup strengthens JOIN.md row 2 by exercising Node.locate
// and Node.prove with an active DNS resolver and asserting zero DNS lookups.
func TestReviewOnionNodeNoDNSLookup(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 110, true))
	remote, _ := opened(t, onionTestConfig(t, 111, true))
	var lookups atomic.Int32
	client.names = &names{
		n:     client,
		known: map[string]*nameEntry{},
		look: func(ctx context.Context, name string) (netip.Addr, error) {
			lookups.Add(1)
			return netip.Addr{}, errors.New("unexpected DNS lookup")
		},
	}
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)
	onionTestPipe(t, client, remote, remote.server.http.Handler)
	close(client.ready)

	a := mesh.Address{Binding: "tor", Address: onionTestAddress}
	if ip, open := client.locate(a); ip.IsValid() || open != nil {
		t.Fatalf("locate(tor) = (%v, %v), want invalid IP and nil channel", ip, open)
	}
	ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{a}, Region: remote.table.Own()}
	if err := client.prove(ctx, peer, "test"); err != nil {
		t.Fatalf("prove: %v", err)
	}
	if lookups.Load() != 0 {
		t.Fatalf("DNS lookups = %d, want 0", lookups.Load())
	}
	client.client.close()
}

// deadlineConn records deadlines set by line.Read/Write.
type deadlineConn struct {
	net.Conn
	readDeadline  time.Time
	writeDeadline time.Time
}

func (d *deadlineConn) SetReadDeadline(t time.Time) error  { d.readDeadline = t; return nil }
func (d *deadlineConn) SetWriteDeadline(t time.Time) error { d.writeDeadline = t; return nil }
func (d *deadlineConn) Read(b []byte) (int, error)         { return 0, io.EOF }
func (d *deadlineConn) Write(b []byte) (int, error)        { return len(b), nil }

// TestReviewOnionNodeTimeoutsUse120s strengthens JOIN.md row 3 by checking that
// internal/node uses onion.IdleTimeout (120s) in client.http and outside.line.
func TestReviewOnionNodeTimeoutsUse120s(t *testing.T) {
	n, log := opened(t, onionTestConfig(t, 112, true))
	tr := n.client.http(withPurpose(t.Context(), purpose{tor: true}), onionTestAddress, nil).Transport.(*http.Transport)
	if tr.TLSHandshakeTimeout != onion.IdleTimeout {
		t.Fatalf("TLSHandshakeTimeout = %v, want %v", tr.TLSHandshakeTimeout, onion.IdleTimeout)
	}
	dc := &deadlineConn{}
	ctx := withPurpose(t.Context(), purpose{tor: true})
	l := n.client.lineTo(ctx, dc, nil, false).(*line)
	before := time.Now()
	_, _ = l.Read(make([]byte, 1))
	if d := dc.readDeadline.Sub(before); d < onion.IdleTimeout+45*time.Second {
		t.Fatalf("Tor line.Read deadline = %v, want ~%v", d, onion.IdleTimeout+50*time.Second)
	}
	before = time.Now()
	_, _ = l.Write([]byte("x"))
	if d := dc.writeDeadline.Sub(before); d < onion.IdleTimeout-5*time.Second {
		t.Fatalf("Tor line.Write deadline = %v, want ~%v", d, onion.IdleTimeout)
	}
	// Verify early() uses 120s (not 10s): 20s silence on a Tor line must still be flagged early.
	l.open, l.bytes, l.last = 1, 10, time.Now().Add(-20*time.Second)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	dc.Conn = c1
	l.early("question")
	if evs := events(log, "ended_early"); len(evs) != 1 {
		t.Fatalf("Tor line.early at 20s logged %d ended_early events, want 1", len(evs))
	}
	n.client.close()
}

// TestReviewOnionRequiresCurrentRecordAndMatchingPinAndSlot strengthens JOIN.md row 4:
// rejects missing/withdrawn/unmatched records without dialing, rejects wrong TLS pins,
// and blocks a 9th concurrent attempt when all 8 attempt places are held.
func TestReviewOnionRequiresCurrentRecordAndMatchingPinAndSlot(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 113, true))
	remote, _ := opened(t, onionTestConfig(t, 114, true))
	wrong, _ := opened(t, onionTestConfig(t, 115, true))
	close(client.ready)

	// 1. Missing current record -> ErrNotCurrent and zero dials.
	dials := onionPipeWithCert(t, client, remote, remote.self.Cert, remote.server.http.Handler)
	ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
	a := mesh.Address{Binding: "tor", Address: onionTestAddress}
	if _, err := client.askAt(ctx, a, nil, remote.self.ID, question{limit: 1}, false); !errors.Is(err, onion.ErrNotCurrent) {
		t.Fatalf("missing record error = %v, want ErrNotCurrent", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("missing record still dialed %d times", dials.Load())
	}

	// 2. Current record exists with different onion address -> ErrNotCurrent, zero dials.
	otherRec := onionTestRecord(t, remote, reviewOtherOnion, remote.self.Pin)
	onionTestOffer(t, client, remote, otherRec)
	if _, err := client.askAt(ctx, a, nil, remote.self.ID, question{limit: 1}, false); !errors.Is(err, onion.ErrNotCurrent) {
		t.Fatalf("mismatched onion error = %v, want ErrNotCurrent", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("mismatched onion still dialed %d times", dials.Load())
	}

	// 3. Current record matches with remote.self.Pin, but server presents wrong TLS cert -> fails!
	curRec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	client.clock.offset.Add(5000)
	onionTestOffer(t, client, remote, curRec)
	onionPipeWithCert(t, client, remote, wrong.self.Cert, remote.server.http.Handler)
	if _, err := client.askAt(ctx, a, nil, remote.self.ID, question{limit: 1}, false); err == nil {
		t.Fatal("askAt accepted wrong TLS certificate for pinned Tor locator")
	}

	// 4. All 8 attempt places full -> 9th Tor attempt blocks until ctx cancels (zero dials).
	for range mesh.AttemptsAtOnce {
		client.client.places <- struct{}{}
	}
	defer func() {
		for range mesh.AttemptsAtOnce {
			<-client.client.places
		}
	}()
	dialsFull := onionPipeWithCert(t, client, remote, remote.self.Cert, remote.server.http.Handler)
	shortCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	if _, err := client.askAt(shortCtx, a, nil, remote.self.ID, question{limit: 1}, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("9th attempt error = %v, want DeadlineExceeded", err)
	}
	if dialsFull.Load() != 0 {
		t.Fatalf("9th attempt bypassed 8-place limit and dialed %d times", dialsFull.Load())
	}
	client.client.close()
}

// TestReviewOnionActionLimitCountsRequestAndResumesNextTurn strengthens JOIN.md row 7
// by checking request-body accounting and proving a subsequent turn succeeds with the
// retained signed record after hitting errLimit mid-answer.
func TestReviewOnionActionLimitCountsRequestAndResumesNextTurn(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 116, true))
	remote, _ := opened(t, onionTestConfig(t, 117, true))
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)

	var turn atomic.Int32
	onionTestPipe(t, client, remote, remote.trackHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if turn.Add(1) == 1 {
			_, _ = w.Write(make([]byte, 200000))
			return
		}
		remote.server.http.Handler.ServeHTTP(w, r)
	})))
	close(client.ready)

	a := mesh.Address{Binding: "tor", Address: onionTestAddress}
	// Turn 1: hits mid-answer byte limit.
	load1 := newLoad(65536)
	_, err := client.askAt(withPurpose(t.Context(), purpose{load: load1}), a, nil, remote.self.ID, question{limit: 1, bytes: 60000}, false)
	if !errors.Is(err, errLimit) {
		t.Fatalf("turn 1 error = %v, want errLimit", err)
	}
	// Turn 2: fresh budget succeeds using the retained current record, and counts request bytes too.
	load2 := newLoad(65536)
	ans, err := client.askAt(withPurpose(t.Context(), purpose{load: load2}), a, nil, remote.self.ID, question{limit: 1, bytes: 4096}, false)
	if err != nil || ans == nil {
		t.Fatalf("turn 2 failed: %v", err)
	}
	if got, minWant := load2.bytes.Load(), int64(len(ans.body)+100); got < minWant {
		t.Fatalf("turn 2 load.bytes = %d, want >= %d (outbound request body not counted)", got, minWant)
	}
	client.client.close()
}

// TestReviewOnionCloseWaitsForTrackedDialTask strengthens JOIN.md row 8 by passing a
// non-node context and delaying DialLocal's exit after cancellation, proving Close()
// both cancels via Dialer.Context and waits for the tracked Dialer.StartTask goroutine.
func TestReviewOnionCloseWaitsForTrackedDialTask(t *testing.T) {
	runtime.GC()
	beforeG := runtime.NumGoroutine()

	client, _ := opened(t, onionTestConfig(t, 118, true))
	remote, _ := opened(t, onionTestConfig(t, 119, true))
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)

	started := make(chan struct{})
	var dialReturned atomic.Bool
	client.client.tor.DialLocal = func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		time.Sleep(120 * time.Millisecond)
		dialReturned.Store(true)
		return nil, ctx.Err()
	}
	close(client.ready)

	// Use context.Background() (not client.ctx) so cancellation must come from Dialer.Context.
	askDone := make(chan struct{})
	go func() {
		defer close(askDone)
		_, _ = client.askAt(context.Background(), mesh.Address{Binding: "tor", Address: onionTestAddress}, nil, remote.self.ID, question{limit: 1}, false)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("DialLocal did not start")
	}

	client.Close()
	if !dialReturned.Load() {
		t.Fatal("Close() returned before DialLocal goroutine exited (Dialer.StartTask not wired)")
	}
	select {
	case <-askDone:
	case <-time.After(2 * time.Second):
		t.Fatal("askAt did not return after Close()")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= beforeG+4 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine count grew from %d to %d after Close()", beforeG, runtime.NumGoroutine())
}
