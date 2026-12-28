package node

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
)

// tcpAddrConn wraps net.Pipe() so RemoteAddr reports a real loopback TCP address,
// matching an operator's local SOCKS5 listener.
type tcpAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *tcpAddrConn) RemoteAddr() net.Addr { return c.remote }

// --- Mutation-killing tests (pass on current repo, fail if behavior is removed) ---

// TestReviewOnionListenerIPNotRecorded verifies that Client.do's GotConn hook does not
// record the local loopback SOCKS5 listener IP as the remote Tor contact's IP.
func TestReviewOnionListenerIPNotRecorded(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 221, true))
	remote, _ := opened(t, onionTestConfig(t, 222, true))
	t.Cleanup(client.client.close)

	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)

	socksAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9050}
	client.client.tor.DialLocal = func(ctx context.Context, network, address string) (net.Conn, error) {
		local, peer := net.Pipe()
		ok := remote.startTask(func() {
			defer peer.Close()
			if _, err := onionTestNegotiate(peer); err != nil {
				return
			}
			server := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{remote.self.Cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
			if err := server.Handshake(); err != nil {
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			req.RemoteAddr = "127.0.0.1:12345"
			req.Close = true
			w := httptest.NewRecorder()
			remote.server.http.Handler.ServeHTTP(w, req)
			resp := w.Result()
			resp.Close = true
			_ = resp.Write(server)
		})
		if !ok {
			local.Close()
			peer.Close()
			return nil, errClosing
		}
		return &tcpAddrConn{Conn: local, remote: socksAddr}, nil
	}
	close(client.ready)

	ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}, Region: remote.table.Own()}
	if err := client.prove(ctx, peer, "test"); err != nil {
		t.Fatalf("prove: %v", err)
	}
	client.mu.Lock()
	c := client.table.Get(remote.self.ID)
	client.mu.Unlock()
	if c == nil || c.IP.IsValid() || c.Group != "tor" {
		t.Fatalf("Tor contact recorded listener IP: contact=%+v", c)
	}
}

// TestReviewOnionClientDoSilenceExceeds10s verifies that Client.do uses the 120s Tor
// silence timer rather than the 10s clearnet silence timer.
func TestReviewOnionClientDoSilenceExceeds10s(t *testing.T) {
	t.Parallel()
	client, _ := opened(t, onionTestConfig(t, 223, true))
	remote, _ := opened(t, onionTestConfig(t, 224, true))

	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)

	client.client.tor.DialLocal = func(ctx context.Context, network, address string) (net.Conn, error) {
		local, peer := net.Pipe()
		ok := remote.startTask(func() {
			defer peer.Close()
			if _, err := onionTestNegotiate(peer); err != nil {
				return
			}
			server := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{remote.self.Cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
			if err := server.Handshake(); err != nil {
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			req.RemoteAddr = "127.0.0.1:12345"
			req.Close = true
			// Drain client alerts concurrently so an unbuffered net.Pipe does not
			// deadlock if the client cancels early (e.g. on 10s timeout mutation).
			alertDone := make(chan struct{})
			go func() {
				defer close(alertDone)
				_, _ = io.Copy(io.Discard, server)
			}()
			select {
			case <-time.After(silence + 300*time.Millisecond):
			case <-alertDone:
				return
			}
			w := httptest.NewRecorder()
			remote.server.http.Handler.ServeHTTP(w, req)
			resp := w.Result()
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
	close(client.ready)

	a := mesh.Address{Binding: "tor", Address: onionTestAddress}
	_, err := client.askAt(withPurpose(t.Context(), purpose{load: newLoad(65536)}), a, nil, remote.self.ID, question{limit: 1}, false)
	client.Close()
	if err != nil {
		t.Fatalf("Tor request failed after 10.3s (Client.do still using 10s clearnet silence): %v", err)
	}
}

// TestReviewOnionHostKeyPerOnionService verifies that MSH-028 host-attempt accounting
// keys each onion service by its own onion host rather than collapsing them onto "".
func TestReviewOnionHostKeyPerOnionService(t *testing.T) {
	n, log := opened(t, onionTestConfig(t, 225, true))
	close(n.ready)

	a1 := mesh.Address{Binding: "tor", Address: onionTestAddress}
	a2 := mesh.Address{Binding: "tor", Address: reviewOtherOnion}
	// Exhaust the 5-attempt per-host 24h limit on a1 (different paths/identities at host1).
	for i := range 5 {
		addr := mesh.Address{Binding: "tor", Address: onionTestAddress + "/p" + string(rune('0'+i))}
		ctx, att, ok := n.mayTry(t.Context(), addr, "id-1-"+string(rune('0'+i)), false)
		if !ok {
			t.Fatalf("attempt %d to host1 refused unexpectedly", i)
		}
		if att.host != torHost(a1) {
			t.Fatalf("att.host = %q, want %q", att.host, torHost(a1))
		}
		if i == 0 {
			end := n.opening(ctx, netip.Addr{}, 0)
			end()
		}
		n.tried(att)
	}
	// A 6th attempt to host1 must be refused, while host2 must remain unaffected.
	if _, _, ok := n.mayTry(t.Context(), mesh.Address{Binding: "tor", Address: onionTestAddress + "/p9"}, "id-1-9", false); ok {
		t.Fatal("6th attempt to exhausted onion host1 was allowed")
	}
	_, att2, ok := n.mayTry(t.Context(), a2, "id-2", false)
	if !ok {
		t.Fatal("exhausting onion host1 blocked distinct onion host2 (missing per-onion host key)")
	}
	if att2.host != torHost(a2) {
		t.Fatalf("host2 att.host = %q, want %q", att2.host, torHost(a2))
	}
	n.cancelAttempt(att2)
	evs := events(log, "attempt")
	if len(evs) == 0 || evs[0]["host"] != torHost(a1) {
		t.Fatalf("attempt event host = %v, want %q", evs, torHost(a1))
	}
}

// TestReviewOnionSignedRecordAndLinkUpUseTorBinding verifies that sign.go publishes
// configured onion locators with binding "tor" and node.go logs link_up with transport "tor".
func TestReviewOnionSignedRecordAndLinkUpUseTorBinding(t *testing.T) {
	cfg := onionTestConfig(t, 226, true)
	cfg.Real = true
	cfg.Events = true
	cfg.MaxRecords, cfg.MaxBytes = DefaultMaxRecords, DefaultMaxBytes
	cfg.Addresses = []string{"https://198.51.100.1:8443", onionTestAddress}
	n, log := opened(t, cfg)
	t.Cleanup(n.client.close)

	at := n.ownLocators()
	if len(at) != 2 {
		t.Fatalf("ownLocators len = %d, want 2", len(at))
	}
	if at[0].(obj)["binding"] != "https" || at[1].(obj)["binding"] != "tor" {
		t.Fatalf("ownLocators bindings = %+v, want [https, tor]", at)
	}

	remote, _ := opened(t, onionTestConfig(t, 227, true))
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, n, remote, rec)
	onionTestPipe(t, n, remote, remote.server.http.Handler)
	close(n.ready)

	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}, Region: remote.table.Own()}
	if err := n.prove(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, "test"); err != nil {
		t.Fatalf("prove: %v", err)
	}
	evs := events(log, "link_up")
	if len(evs) != 1 || evs[0]["transport"] != "tor" {
		t.Fatalf("link_up events = %+v, want transport \"tor\"", evs)
	}
}

// TestReviewOnionOffIgnoresTorPurposeInClient verifies that when TorSOCKS is empty,
// Client.http and Client.do keep legacy clearnet behavior even if purpose.tor is set.
func TestReviewOnionOffIgnoresTorPurposeInClient(t *testing.T) {
	n, _ := opened(t, onionTestConfig(t, 228, false))
	t.Cleanup(n.client.close)

	ctx := withPurpose(t.Context(), purpose{tor: true})
	tr := n.client.http(ctx, onionTestAddress, nil).Transport.(*http.Transport)
	if tr.TLSHandshakeTimeout != silence {
		t.Fatalf("Tor off with purpose.tor: TLSHandshakeTimeout = %v, want %v", tr.TLSHandshakeTimeout, silence)
	}
	if _, err := n.client.do(ctx, http.MethodGet, onionTestAddress, "/", nil, nil, 0); errors.Is(err, onion.ErrOff) {
		t.Fatalf("Tor off with purpose.tor routed to dialTor: %v", err)
	}
}

// --- Regression tests for JOINREVIEW.md findings ---

// TestReviewOnionGetSkipsNonCurrentTorLocator covers Fault 1: server.go:get skips
// only the failing Tor locator (MSH-057, SECOND.md).
func TestReviewOnionGetSkipsNonCurrentTorLocator(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 231, true))
	remote, _ := opened(t, onionTestConfig(t, 232, true))
	t.Cleanup(client.client.close)

	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)
	onionTestPipe(t, client, remote, remote.server.http.Handler)
	close(client.ready)

	peer := mesh.Peer{
		ID: remote.self.ID,
		At: []mesh.Address{
			{Binding: "tor", Address: reviewOtherOnion},
			{Binding: "tor", Address: onionTestAddress},
		},
		Region: remote.table.Own(),
	}
	got, err := client.get(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, rec.Digest())
	if err != nil || len(got) == 0 {
		t.Fatalf("get aborted instead of skipping stale Tor locator: len=%d err=%v", len(got), err)
	}
}

// TestReviewOnionAskNowUsesCurrentTorPins covers Fault 2: askNow must use currentTorPins
// rather than stale/empty n.pinsOf, preventing an MSH-028 proof bypass on stale pins and
// an unnecessary ~20 kB signed answer on pinned peers absent from n.info.
func TestReviewOnionAskNowUsesCurrentTorPins(t *testing.T) {
	t.Run("stale info pin does not bypass proof", func(t *testing.T) {
		client, _ := opened(t, onionTestConfig(t, 233, true))
		remote, _ := opened(t, onionTestConfig(t, 234, true))
		t.Cleanup(client.client.close)

		rec := onionTestRecord(t, remote, onionTestAddress, "")
		onionTestOffer(t, client, remote, rec)
		client.mu.Lock()
		client.info[remote.self.ID] = &info{
			Pins:  map[string][]string{onionTestAddress: {remote.self.Pin}},
			Since: client.clock.Now(),
		}
		client.mu.Unlock()

		onionTestPipe(t, client, remote, remote.server.http.Handler)
		close(client.ready)

		peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}, Region: remote.table.Own()}
		ans, err := client.askNow(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, question{limit: 1})
		if err != nil {
			t.Fatalf("askNow: %v", err)
		}
		signed := len(ans.Found.Arr("signatures")) > 0
		client.mu.Lock()
		ok, open := client.table.BeginAttempt(torHost(peer.At[0]), onionTestAddress, remote.self.ID, client.clock.Now())
		client.mu.Unlock()
		if !signed && ok && !open {
			t.Fatal("askNow marked unpinned unsigned Tor reply as proved using stale n.info pin")
		}
	})

	t.Run("pinned current record avoids unnecessary signed answer", func(t *testing.T) {
		client, _ := opened(t, onionTestConfig(t, 235, true))
		remote, _ := opened(t, onionTestConfig(t, 236, true))
		t.Cleanup(client.client.close)

		rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
		onionTestOffer(t, client, remote, rec)

		var sawSign atomic.Bool
		onionTestPipe(t, client, remote, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var m map[string]any
			if json.Unmarshal(body, &m) == nil {
				if q, ok := m["record"].(map[string]any); ok && q["sign"] == true {
					sawSign.Store(true)
				}
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			remote.server.http.Handler.ServeHTTP(w, r)
		}))
		close(client.ready)

		peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}, Region: remote.table.Own()}
		ans, err := client.askNow(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, question{limit: 1})
		if err != nil {
			t.Fatalf("askNow: %v", err)
		}
		if sawSign.Load() {
			t.Fatalf("askNow requested sign=true (%d bytes) despite current TLS pin in wwap.node", len(ans.body))
		}
	})
}

// TestReviewOnionNotCurrentDoesNotBurnHostLimit covers Fault 3: rejecting a non-current
// Tor locator without dialing must not burn the 600s MSH-028 spacing and block a valid
// proof once the current signed wwap.node arrives.
func TestReviewOnionNotCurrentDoesNotBurnHostLimit(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 237, true))
	remote, _ := opened(t, onionTestConfig(t, 238, true))
	t.Cleanup(client.client.close)

	onionTestPipe(t, client, remote, remote.server.http.Handler)
	close(client.ready)

	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}, Region: remote.table.Own()}
	if err := client.prove(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, "near"); !errors.Is(err, onion.ErrNotCurrent) {
		t.Fatalf("first prove = %v, want ErrNotCurrent", err)
	}
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)

	if err := client.prove(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, "near"); err != nil {
		t.Fatalf("non-current rejection burned MSH-028 attempt limit with 0 dials: %v", err)
	}
}

type reviewFakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []struct {
		at time.Time
		ch chan time.Time
	}
}

func (c *reviewFakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	c.timers = append(c.timers, struct {
		at time.Time
		ch chan time.Time
	}{at: c.now.Add(d), ch: ch})
	return ch
}

func (c *reviewFakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var fire []chan time.Time
	kept := c.timers[:0]
	for _, tm := range c.timers {
		if !tm.at.After(c.now) {
			fire = append(fire, tm.ch)
		} else {
			kept = append(kept, tm)
		}
	}
	c.timers = kept
	now := c.now
	c.mu.Unlock()
	for _, ch := range fire {
		ch <- now
	}
}

// TestReviewOnionDialerHonorsQuestionWait covers Fault 4: onion.attempt.watch
// must add question wait to IdleTimeout (MSH-028: 120s beyond wait).
func TestReviewOnionDialerHonorsQuestionWait(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 239, true))
	remote, _ := opened(t, onionTestConfig(t, 240, true))
	t.Cleanup(client.client.close)

	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)
	clk := &reviewFakeClock{now: time.Unix(0, 0)}
	client.client.tor.Clock = clk

	reqSeen := make(chan struct{})
	release := make(chan struct{})
	onionTestPipe(t, client, remote, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(reqSeen)
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	close(client.ready)

	done := make(chan error, 1)
	go func() {
		ctx := withPurpose(t.Context(), purpose{
			node: remote.self.ID,
			host: torHost(mesh.Address{Binding: "tor", Address: onionTestAddress}),
			tor:  true,
		})
		_, err := client.client.do(ctx, http.MethodGet, onionTestAddress, "/test", []string{remote.self.Pin}, nil, 50*time.Second)
		done <- err
	}()
	<-reqSeen
	clk.Advance(125 * time.Second)
	select {
	case err := <-done:
		close(release)
		t.Fatalf("Tor request with wait=50s cut off at 125s (< 170s): %v", err)
	case <-time.After(150 * time.Millisecond):
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("Tor request failed after release: %v", err)
		}
	}
}

// TestReviewOnionHTTPSBindingRejectsOnionDNS covers Fault 5: a remote locator
// naming a .onion host under binding "https" must not trigger local DNS lookup.
func TestReviewOnionHTTPSBindingRejectsOnionDNS(t *testing.T) {
	n, _ := opened(t, onionTestConfig(t, 241, true))
	var lookups atomic.Int32
	n.names = &names{
		n:     n,
		known: map[string]*nameEntry{},
		look: func(ctx context.Context, name string) (netip.Addr, error) {
			lookups.Add(1)
			return netip.MustParseAddr("198.51.100.2"), nil
		},
	}
	a := mesh.Address{Binding: "https", Address: onionTestAddress + ":443"}
	ip, open := n.locate(a)
	n.Close()
	if ip.IsValid() || open != nil || lookups.Load() > 0 {
		t.Fatalf("https-bound .onion locator triggered local DNS (ip=%v open=%v lookups=%d)", ip, open != nil, lookups.Load())
	}
}
