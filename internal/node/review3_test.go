package node

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func review3Record(t *testing.T, n *Node, addresses ...mesh.Address) *wwap.Record {
	t.Helper()
	return review3NodeRecord(t, n, true, addresses...)
}

func review3NodeRecord(t *testing.T, n *Node, listed bool, addresses ...mesh.Address) *wwap.Record {
	t.Helper()
	at := make([]any, 0, len(addresses))
	for _, a := range addresses {
		at = append(at, obj{"binding": a.Binding, "address": a.Address, "pins": []any{n.self.Pin}})
	}
	r, err := n.self.Slot(obj{"type": "wwap.node", "mesh": n.cfg.Mesh, "at": at,
		"region": nil, "listed": listed, "roles": []any{}, "profiles": []any{},
		"log_days": int64(0), "place": nil, "withdrawn": false}, n.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := n.keepOwn(r, true); err != nil {
		t.Fatal(err)
	}
	return r
}

func review3HTTPS(t *testing.T, client, remote *Node, hits *atomic.Int32) mesh.Address {
	t.Helper()
	return review3HTTPSAt(t, client, remote, hits, "https://198.51.100.10:443")
}

func review3HTTPSAt(t *testing.T, client, remote *Node, hits *atomic.Int32, address string) mesh.Address {
	t.Helper()
	a := mesh.Address{Binding: "https", Address: address}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			local, peer := net.Pipe()
			ok := remote.startTask(func() {
				defer peer.Close()
				server := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{remote.self.Cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
				if err := server.Handshake(); err != nil {
					return
				}
				req, err := http.ReadRequest(bufio.NewReader(server))
				if err != nil {
					return
				}
				req.RemoteAddr = "198.51.100.10:12345"
				req.Close = true
				hits.Add(1)
				recorder := httptest.NewRecorder()
				remote.server.http.Handler.ServeHTTP(recorder, req)
				response := recorder.Result()
				response.Close = true
				_ = response.Write(server)
			})
			if !ok {
				local.Close()
				peer.Close()
				return nil, errClosing
			}
			return local, nil
		},
	}
	client.client.pool[a.Address+" "] = &pooled{c: &http.Client{Transport: transport}, used: time.Now()}
	return a
}

func TestReview3SilentTorLeavesTimeForHTTPS(t *testing.T) {
	for _, operation := range []string{"prove", "ask", "put", "get"} {
		t.Run(operation, func(t *testing.T) {
			client, _ := opened(t, onionTestConfig(t, 300, true))
			remote, _ := opened(t, onionTestConfig(t, 301, true))
			t.Cleanup(client.client.close)
			var httpsHits atomic.Int32
			https := review3HTTPS(t, client, remote, &httpsHits)
			tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
			rec := review3Record(t, remote, tor, https)
			onionTestOffer(t, client, remote, rec)
			client.client.tor.DialLocal = func(ctx context.Context, _, _ string) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			close(client.ready)
			peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{tor, https}, Region: remote.table.Own()}
			ctx, cancel := context.WithTimeout(withPurpose(t.Context(), purpose{load: newLoad(65536)}), 400*time.Millisecond)
			defer cancel()
			var err error
			switch operation {
			case "prove":
				err = client.proveNow(ctx, peer, "test")
			case "ask":
				_, err = client.askNow(ctx, peer, question{limit: 1})
			case "put":
				ownRec := onionTestRecord(t, client, reviewOtherOnion, client.self.Pin)
				_, kept := client.put(ctx, peer, &offer{records: []*own{{rec: ownRec}}, one: 1024, size: 2048})
				if !kept {
					err = errors.New("https offer was not kept")
				}
			case "get":
				var got []byte
				got, err = client.get(ctx, peer, rec.Digest())
				if err == nil && len(got) == 0 {
					err = errors.New("https returned an empty object")
				}
			}
			if err != nil || httpsHits.Load() == 0 {
				t.Fatalf("operation did not reach https after silent Tor: err=%v https=%d", err, httpsHits.Load())
			}
		})
	}
}

func TestReview3EndedActionCountsNoAttempt(t *testing.T) {
	n, _ := opened(t, onionTestConfig(t, 302, true))
	close(n.ready)
	ctx, cancel := context.WithCancel(withPurpose(t.Context(), purpose{load: newLoad(65536)}))
	cancel()
	for i := range 32 {
		a := mesh.Address{Binding: "https", Address: "https://198.51.100.1:443"}
		if _, _, ok := n.mayTry(ctx, a, "ended-action", false); ok {
			t.Fatalf("ended action allowed attempt %d", i)
		}
	}
	a := mesh.Address{Binding: "https", Address: "https://198.51.100.1:443"}
	n.mu.Lock()
	may := n.table.MayAttemptAt(mesh.HostSpan(netip.MustParseAddr("198.51.100.1")), a.Address, "ended-action", n.clock.Now())
	n.mu.Unlock()
	if !may {
		t.Fatal("ended action consumed a failed-attempt allowance")
	}
}

func TestReview3StaleTorDoesNotHideHTTPSName(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 303, true))
	remote, _ := opened(t, onionTestConfig(t, 304, true))
	t.Cleanup(client.client.close)
	var httpsHits atomic.Int32
	https := review3HTTPSAt(t, client, remote, &httpsHits, "https://peer.example:8443")
	tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
	review3Record(t, remote, tor, https)
	lookupStarted := make(chan struct{})
	releaseLookup := make(chan struct{})
	client.names = &names{n: client, known: map[string]*nameEntry{}, look: func(context.Context, string) (netip.Addr, error) {
		close(lookupStarted)
		<-releaseLookup
		return netip.MustParseAddr("198.51.100.10"), nil
	}}
	close(client.ready)
	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{https, tor}, Region: remote.table.Own()}
	ctx, cancel := context.WithTimeout(withPurpose(t.Context(), purpose{load: newLoad(65536)}), 2*time.Second)
	defer cancel()
	if err := client.prove(ctx, peer, "near"); err != nil {
		t.Fatalf("stale Tor prevented the HTTPS proof: %v", err)
	}
	select {
	case <-lookupStarted:
	case <-ctx.Done():
		t.Fatal("HTTPS name lookup did not start")
	}
	close(releaseLookup)
	proven := false
	for !proven && ctx.Err() == nil {
		client.mu.Lock()
		proven = client.table.Get(remote.self.ID) != nil
		client.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	if httpsHits.Load() == 0 {
		t.Fatal("HTTPS name was never tried")
	}
	if !proven {
		t.Fatal("HTTPS proof did not finish after the name lookup")
	}
}

func TestReview3OnionNamesNeverResolveOrPublish(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		n, _ := opened(t, onionTestConfig(t, 305, enabled))
		var lookups atomic.Int32
		n.names = &names{n: n, known: map[string]*nameEntry{}, look: func(context.Context, string) (netip.Addr, error) {
			lookups.Add(1)
			return netip.MustParseAddr("198.51.100.10"), nil
		}}
		host := strings.ToUpper("service." + strings.TrimPrefix(onionTestAddress, "https://") + "..")
		if ip, open := n.names.find(host); ip.IsValid() || open != nil {
			t.Fatalf("onion name lookup started with Tor enabled=%v", enabled)
		}
		a := mesh.Address{Binding: "https", Address: "https://" + host + ":443"}
		if ip, open := n.locate(a); ip.IsValid() || open != nil {
			t.Fatalf("onion locator was resolved with Tor enabled=%v", enabled)
		}
		if lookups.Load() != 0 {
			t.Fatalf("onion names caused %d lookups", lookups.Load())
		}
		n.Close()
	}
	for _, address := range []string{onionTestAddress + ".:443", strings.ToUpper(onionTestAddress) + ":443", "https://service." + strings.TrimPrefix(onionTestAddress, "https://") + ":443"} {
		if err := checkConfiguredAddresses([]string{"https://198.51.100.1:443", address}, true); err == nil {
			t.Errorf("configuration accepted non-canonical onion address %q", address)
		}
	}
	if err := checkConfiguredAddresses([]string{"https://198.51.100.1:443", onionTestAddress + ":443"}, false); err == nil {
		t.Fatal("configuration accepted an onion address with tor_socks empty")
	}
	n, _ := opened(t, onionTestConfig(t, 306, false))
	if got := n.addressBinding(onionTestAddress + ":443"); got == "https" {
		t.Fatal("onion address would be published with binding https")
	}
}

func TestReview3LocalTorDoesNotCountPeerFailure(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 307, true))
	remote, _ := opened(t, onionTestConfig(t, 308, true))
	t.Cleanup(client.client.close)
	tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)
	client.client.tor.DialLocal = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("local proxy is off")
	}
	close(client.ready)
	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{tor}, Region: remote.table.Own()}
	_, err := client.ask(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, question{limit: 1})
	if !errors.Is(err, errNoAddress) {
		t.Fatalf("local Tor failure escaped as a peer error: %v", err)
	}
	if client.waits(remote.self.ID) {
		t.Fatal("local Tor failure started a retry wait for the peer")
	}
	client.mu.Lock()
	may := client.table.MayAttemptAt(torHost(tor), tor.Address, remote.self.ID, client.clock.Now())
	client.mu.Unlock()
	if !may {
		t.Fatal("local Tor failure consumed the peer's attempt allowance")
	}
}

func TestReview3OnionLoopbackVisitorsHaveOwnBuckets(t *testing.T) {
	cfg := onionTestConfig(t, 309, true)
	cfg.Rate = 1
	cfg.Addresses = []string{"https://198.51.100.1:443", onionTestAddress}
	n, _ := opened(t, cfg)
	requests := []*http.Request{{RemoteAddr: "127.0.0.1:10001"}, {RemoteAddr: "127.0.0.1:10002"}}
	for _, r := range requests {
		address, group := n.server.remote(r)
		for i := range 10 {
			if err := n.server.take("find", address, group, 1); err != nil {
				t.Fatalf("visitor %s was refused at question %d: %v", r.RemoteAddr, i+1, err)
			}
		}
		if err := n.server.take("find", address, group, 1); err == nil {
			t.Fatalf("visitor %s exceeded its own allowance", r.RemoteAddr)
		}
	}
	plainCfg := onionTestConfig(t, 310, false)
	plainCfg.Rate = 1
	plainCfg.Addresses = []string{"https://198.51.100.1:443"}
	plain, _ := opened(t, plainCfg)
	address, group := plain.server.remote(requests[0])
	for range 10 {
		if err := plain.server.take("find", address, group, 1); err != nil {
			t.Fatal(err)
		}
	}
	otherAddress, otherGroup := plain.server.remote(requests[1])
	if err := plain.server.take("find", otherAddress, otherGroup, 1); err == nil {
		t.Fatal("loopback visitors without an onion address no longer share a bucket")
	}
}

func TestReview3CardKeepsHTTPSAddress(t *testing.T) {
	cfg := onionTestConfig(t, 311, true)
	cfg.Real = true
	cfg.MaxRecords, cfg.MaxBytes = DefaultMaxRecords, DefaultMaxBytes
	cfg.Addresses = []string{
		onionTestAddress,
		"https://sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion",
		"https://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
		"https://vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion",
		"https://198.51.100.1:443",
	}
	n, _ := opened(t, cfg)
	card := n.card(n.clock.Now())
	peers := card["peers"].([]any)
	at := peers[0].(obj)["at"].([]any)
	if len(at) != 4 || at[0].(obj)["binding"] != "https" || at[0].(obj)["address"] != cfg.Addresses[4] {
		t.Fatalf("card does not take the required https address first: %v", at)
	}
}

func TestReview3EveryOperationSkipsFailedTor(t *testing.T) {
	for _, mode := range []string{"stale", "local"} {
		for _, operation := range []string{"prove", "ask", "put", "get"} {
			t.Run(mode+"/"+operation, func(t *testing.T) {
				client, _ := opened(t, onionTestConfig(t, 312, true))
				remote, _ := opened(t, onionTestConfig(t, 313, true))
				t.Cleanup(client.client.close)
				var httpsHits atomic.Int32
				https := review3HTTPS(t, client, remote, &httpsHits)
				tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
				rec := review3Record(t, remote, tor, https)
				if mode == "local" {
					onionTestOffer(t, client, remote, rec)
					client.client.tor.DialLocal = func(context.Context, string, string) (net.Conn, error) {
						return nil, errors.New("local proxy is off")
					}
				}
				close(client.ready)
				peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{tor, https}, Region: remote.table.Own()}
				ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
				var err error
				switch operation {
				case "prove":
					err = client.proveNow(ctx, peer, "test")
				case "ask":
					_, err = client.askNow(ctx, peer, question{limit: 1})
				case "put":
					ownRec := onionTestRecord(t, client, reviewOtherOnion, client.self.Pin)
					_, kept := client.put(ctx, peer, &offer{records: []*own{{rec: ownRec}}, one: 1024, size: 2048})
					if !kept {
						err = errors.New("https offer was not kept")
					}
				case "get":
					var got []byte
					got, err = client.get(ctx, peer, rec.Digest())
					if err == nil && len(got) == 0 {
						err = errors.New("https returned an empty object")
					}
				}
				if err != nil || httpsHits.Load() == 0 {
					t.Fatalf("HTTPS fallback failed: err=%v https=%d", err, httpsHits.Load())
				}
				client.mu.Lock()
				may := client.table.MayAttemptAt(torHost(tor), tor.Address, remote.self.ID, client.clock.Now())
				client.mu.Unlock()
				if !may {
					t.Fatal("skipped Tor locator consumed the peer's attempt allowance")
				}
			})
		}
	}
}

func TestReview3ProvenTorContactDoesNotNeedStoredRecord(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 314, true))
	remote, _ := opened(t, onionTestConfig(t, 315, true))
	t.Cleanup(client.client.close)
	var httpsHits atomic.Int32
	https := review3HTTPS(t, client, remote, &httpsHits)
	tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
	review3NodeRecord(t, remote, false, tor, https)
	close(client.ready)
	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{https, tor}, Region: remote.table.Own()}
	if err := client.proveNow(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, "test"); err != nil {
		t.Fatalf("HTTPS proof: %v", err)
	}
	if current := client.hold.Current(remote.self.ID, "wwap.node", client.clock.Now()); current != nil {
		t.Fatal("test setup stored an unlisted node record")
	}
	if _, current := client.currentTorPins(remote.self.ID, tor.Address); !current {
		t.Fatal("proof state did not retain the verified Tor locator")
	}
	onionTestPipe(t, client, remote, remote.server.http.Handler)
	peer.At = []mesh.Address{tor}
	if _, err := client.askNow(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, question{limit: 1}); err != nil {
		t.Fatalf("Tor question after unlisted HTTPS proof: %v", err)
	}
	client.mu.Lock()
	client.info[remote.self.ID].Expires = client.clock.Now().Add(-time.Second)
	client.mu.Unlock()
	if _, current := client.currentTorPins(remote.self.ID, tor.Address); current {
		t.Fatal("expired retained record still authorized Tor")
	}
}

func TestReview3SkippedTorIsNoFailedQuestion(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 316, true))
	close(client.ready)
	tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
	peer := mesh.Peer{ID: "missing-record", At: []mesh.Address{tor}}
	_, err := client.ask(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, question{limit: 1})
	if !errors.Is(err, errNoAddress) {
		t.Fatalf("skipped Tor error = %v, want errNoAddress", err)
	}
	if client.waits(peer.ID) {
		t.Fatal("skipped Tor locator started a contact retry wait")
	}
}

func TestReview3SkippedTorPreservesHTTPSFailure(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 317, true))
	t.Cleanup(client.client.close)
	close(client.ready)
	https := mesh.Address{Binding: "https", Address: "https://198.51.100.10:443"}
	httpsErr := errors.New("real HTTPS failure")
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, httpsErr
	}}
	client.client.pool[https.Address+" "] = &pooled{c: &http.Client{Transport: transport}, used: time.Now()}
	tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
	peer := mesh.Peer{ID: "https-failed", At: []mesh.Address{https, tor}}
	_, err := client.askNow(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, question{limit: 1})
	if !errors.Is(err, httpsErr) {
		t.Fatalf("skipped Tor replaced the HTTPS error: %v", err)
	}
}

func TestReview3StaleTorOnlyCandidateUsesNoTurn(t *testing.T) {
	n, _ := opened(t, onionTestConfig(t, 318, true))
	peer := mesh.Peer{ID: "stale-tor-only", At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}}
	n.mu.Lock()
	n.table.Introduce(peer, "near", n.clock.Now())
	n.mu.Unlock()
	ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
	if n.tryCandidate(ctx) {
		t.Fatal("stale Tor-only candidate consumed the candidate turn")
	}
	n.mu.Lock()
	_, ok := n.table.NextCandidate(n.clock.Now())
	n.mu.Unlock()
	if ok {
		t.Fatal("stale Tor-only candidate was left for another turn")
	}
}

func TestReview3PublishEvidenceDoesNotWaitForTorFirst(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 319, true))
	torPeer, _ := opened(t, onionTestConfig(t, 320, true))
	httpsPeer, _ := opened(t, onionTestConfig(t, 321, true))
	t.Cleanup(client.client.close)
	tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
	torRec := onionTestRecord(t, torPeer, onionTestAddress, torPeer.self.Pin)
	onionTestOffer(t, client, torPeer, torRec)
	var httpsHits atomic.Int32
	https := review3HTTPS(t, client, httpsPeer, &httpsHits)
	client.client.tor.DialLocal = func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	onionTestRecord(t, client, reviewOtherOnion, client.self.Pin)
	client.mu.Lock()
	now := client.clock.Now()
	client.table.Proven(mesh.Contact{ID: torPeer.self.ID, At: []mesh.Address{tor}, Used: tor, Region: client.table.Own(), Group: "tor", PinMatched: true}, now)
	client.table.Proven(mesh.Contact{ID: httpsPeer.self.ID, At: []mesh.Address{https}, Used: https, Region: client.table.Own(), Group: "https", PinMatched: true}, now)
	client.mu.Unlock()
	close(client.ready)
	done := make(chan struct{})
	if !client.startTask(func() {
		client.publishEvidence()
		close(done)
	}) {
		t.Fatal("publish task did not start")
	}
	deadline := time.After(time.Second)
	for httpsHits.Load() == 0 {
		select {
		case <-deadline:
			client.stop()
			<-done
			t.Fatal("silent Tor contact starved the HTTPS contact")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	client.stop()
	<-done
}

func TestReview3TorResponseSilenceStartsAtGotConn(t *testing.T) {
	b, err := os.ReadFile("client.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "if tor {\n\t\t\tquiet.Reset(lineSilence + wait)") {
		t.Fatal("GotConn does not restart the Tor response-silence timer")
	}
}

func TestReview3BeginDoesNotWaitForSilentTor(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 322, true))
	remote, _ := opened(t, onionTestConfig(t, 323, true))
	tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)
	client.client.tor.DialLocal = func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	client.mu.Lock()
	client.table.Proven(mesh.Contact{ID: remote.self.ID, At: []mesh.Address{tor}, Used: tor, Region: client.table.Own(), Group: "tor", PinMatched: true}, client.clock.Now())
	client.mu.Unlock()
	done := make(chan struct{})
	if !client.startTask(func() { client.begin(); close(done) }) {
		t.Fatal("begin task did not start")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		client.stop()
		<-done
		t.Fatal("begin waited for a silent Tor contact")
	}
	client.stop()
}

func TestReview3ReachCancelsNonCurrentAttempt(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 324, true))
	remote, _ := opened(t, onionTestConfig(t, 325, true))
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	close(client.ready)
	hit := client.reach(withPurpose(t.Context(), purpose{load: newLoad(65536)}), rec, "test")
	if hit.ok || !strings.Contains(hit.err, onion.ErrNotCurrent.Error()) {
		t.Fatalf("reach result = %+v", hit)
	}
	a := mesh.Address{Binding: "tor", Address: onionTestAddress}
	client.mu.Lock()
	may := client.table.MayAttemptAt(torHost(a), a.Address, remote.self.ID, client.clock.Now())
	client.mu.Unlock()
	if !may {
		t.Fatal("reach left the non-current Tor attempt open")
	}
}

func TestReview3LoadConfigChecksTorListener(t *testing.T) {
	dir := folder(t)
	cfg := FileConfig{Mesh: "onion-test", Listen: "127.0.0.1:1", Addresses: []string{"https://198.51.100.1:443"}, TorSOCKS: "192.0.2.1:9050",
		MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate}
	if err := SaveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("LoadConfig accepted a non-loopback tor_socks listener")
	}
}

func TestReview3AfterTokenDoesNotCrossBindings(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 326, true))
	remote, _ := opened(t, onionTestConfig(t, 327, true))
	t.Cleanup(client.client.close)
	rec := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, rec)
	seen := make(chan any, 1)
	onionTestPipe(t, client, remote, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read question: %v", err)
			http.Error(w, "bad question", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		var message map[string]any
		if err := json.Unmarshal(body, &message); err != nil {
			t.Errorf("parse question: %v", err)
			http.Error(w, "bad question", http.StatusBadRequest)
			return
		}
		q := message["record"].(map[string]any)
		seen <- q["after"]
		remote.server.http.Handler.ServeHTTP(w, r)
	}))
	close(client.ready)
	tor := mesh.Address{Binding: "tor", Address: onionTestAddress}
	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{tor}, Region: remote.table.Own()}
	q := question{after: "https-token", afterBinding: "https", limit: 1}
	if _, err := client.askNow(withPurpose(t.Context(), purpose{load: newLoad(65536)}), peer, q); err != nil {
		t.Fatal(err)
	}
	if after := <-seen; after != nil {
		t.Fatalf("HTTPS after token was sent over Tor: %v", after)
	}
}
