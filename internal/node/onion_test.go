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
	"os"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const onionTestAddress = "https://pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"

// folder makes a folder with a short path. t.TempDir has the name of the test in it, which can be too long for macOS.
func folder(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "wn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func onionTestConfig(t *testing.T, number int, enabled bool) Config {
	t.Helper()
	cfg := Config{Name: fmt.Sprintf("onion-%d", number), Mesh: "onion-test", Dir: folder(t), Listen: "127.0.0.1:1",
		Suite: "ml-dsa-65", Seed: []byte(fmt.Sprintf("onion-test-seed-%32d", number)), Speed: 1, Rate: 1000, Hedge: 200, Final: true}
	if enabled {
		cfg.TorSOCKS = "127.0.0.1:9050"
	}
	return cfg
}

func onionTestRecord(t *testing.T, n *Node, address, pin string) *wwap.Record {
	t.Helper()
	pins := []any{}
	if pin != "" {
		pins = append(pins, pin)
	}
	r, err := n.self.Slot(obj{"type": "wwap.node", "mesh": n.cfg.Mesh,
		"at":     []any{obj{"binding": "tor", "address": address, "pins": pins}},
		"region": nil, "listed": true, "roles": []any{}, "profiles": []any{},
		"log_days": int64(0), "place": nil, "withdrawn": false}, n.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := n.keepOwn(r, true); err != nil {
		t.Fatal(err)
	}
	return r
}

func onionTestOffer(t *testing.T, to, from *Node, r *wwap.Record) {
	t.Helper()
	results := to.hold.Offer(mesh.Put{Evidence: from.self.EvidenceSnapshot(), Records: []obj{r.Obj}}, "test", to.clock.Now())
	if len(results) != 1 || results[0].Status == "refused" {
		t.Fatalf("record offer: %+v", results)
	}
}

func onionTestNegotiate(conn net.Conn) (string, error) {
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return "", err
	}
	if greeting[0] != 5 || greeting[1] != 1 || greeting[2] != 2 {
		return "", fmt.Errorf("SOCKS greeting %v", greeting)
	}
	if _, err := conn.Write([]byte{5, 2}); err != nil {
		return "", err
	}
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", err
	}
	auth := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, auth); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(conn, header[:1]); err != nil {
		return "", err
	}
	password := make([]byte, int(header[0]))
	if _, err := io.ReadFull(conn, password); err != nil {
		return "", err
	}
	if _, err := conn.Write([]byte{1, 0}); err != nil {
		return "", err
	}
	request := make([]byte, 5)
	if _, err := io.ReadFull(conn, request); err != nil {
		return "", err
	}
	if request[0] != 5 || request[1] != 1 || request[2] != 0 || request[3] != 3 {
		return "", fmt.Errorf("SOCKS request %v", request)
	}
	host := make([]byte, int(request[4]))
	if _, err := io.ReadFull(conn, host); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", err
	}
	_, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
	return string(host), err
}

func onionTestPipe(t *testing.T, client, remote *Node, handler http.Handler) <-chan string {
	t.Helper()
	hosts := make(chan string, 8)
	client.client.tor.DialLocal = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "127.0.0.1:9050" {
			return nil, fmt.Errorf("local dial %s %s", network, address)
		}
		local, peer := net.Pipe()
		ok := remote.startTask(func() {
			defer peer.Close()
			host, err := onionTestNegotiate(peer)
			if err == nil {
				hosts <- host
				server := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{remote.self.Cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
				if err = server.Handshake(); err == nil {
					var request *http.Request
					request, err = http.ReadRequest(bufio.NewReader(server))
					if err == nil {
						request.RemoteAddr = "127.0.0.1:12345"
						request.Close = true
						recorder := httptest.NewRecorder()
						handler.ServeHTTP(recorder, request)
						response := recorder.Result()
						response.Close = true
						err = response.Write(server)
					}
				}
			}
			if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("in-memory Tor server: %v", err)
			}
		})
		if !ok {
			local.Close()
			peer.Close()
			return nil, errClosing
		}
		return local, nil
	}
	return hosts
}

func TestOnionOffSkipsLocator(t *testing.T) {
	n, _ := opened(t, onionTestConfig(t, 1, false))
	a := mesh.Address{Binding: "tor", Address: onionTestAddress}
	if n.usable(a) || n.client.tor != nil {
		t.Fatal("Tor is on without tor_socks")
	}
	if ip, open := n.locate(a); ip.IsValid() || open != nil {
		t.Fatal("a disabled Tor locator caused resolution")
	}
	if got := n.addressBinding(onionTestAddress); got != "tor" {
		t.Fatalf("onion binding = %q", got)
	}
	if err := checkConfiguredAddresses([]string{onionTestAddress}, false); err == nil {
		t.Fatal("off configuration changed legacy port validation")
	}
}

func TestOnionProofUsesCurrentRecordAndPin(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 2, true))
	remote, _ := opened(t, onionTestConfig(t, 3, true))
	record := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	if record.Obj["region"] != nil {
		t.Fatal("test record must have a null region")
	}
	onionTestOffer(t, client, remote, record)
	hosts := onionTestPipe(t, client, remote, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if held := len(client.client.places); held != 1 {
			t.Errorf("attempt places held during proof = %d", held)
		}
		remote.server.http.Handler.ServeHTTP(w, r)
	}))
	close(client.ready)
	ctx := withPurpose(t.Context(), purpose{load: newLoad(65536)})
	peer := mesh.Peer{ID: remote.self.ID, At: []mesh.Address{{Binding: "tor", Address: onionTestAddress}}, Region: remote.table.Own()}
	if err := client.prove(ctx, peer, "test"); err != nil {
		t.Fatal(err)
	}
	select {
	case host := <-hosts:
		if host != "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion" {
			t.Fatalf("SOCKS host = %q", host)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no SOCKS request")
	}
	client.mu.Lock()
	contact := client.table.Get(remote.self.ID)
	client.mu.Unlock()
	if contact == nil || !contact.PinMatched || contact.Group != "tor" || contact.IP.IsValid() || contact.Used.Binding != "tor" {
		t.Fatalf("contact = %+v", contact)
	}
	if held := len(client.client.places); held != 0 {
		t.Fatalf("attempt places held after proof = %d", held)
	}
	client.client.close()
}

func TestOnionActionLimitStopsAnswer(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 4, true))
	remote, _ := opened(t, onionTestConfig(t, 5, true))
	record := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, record)
	handler := remote.trackHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 300000))
	}))
	onionTestPipe(t, client, remote, handler)
	close(client.ready)
	load := newLoad(65536)
	ctx := withPurpose(t.Context(), purpose{load: load})
	_, err := client.askAt(ctx, mesh.Address{Binding: "tor", Address: onionTestAddress}, nil, remote.self.ID, question{limit: 1, bytes: 60000}, false)
	if !errors.Is(err, errLimit) {
		t.Fatalf("error = %v, want errLimit", err)
	}
	moved := load.bytes.Load()
	if moved <= 65536 || moved > 73728 {
		t.Fatalf("action moved %d bytes after the mid-answer limit", moved)
	}
	if _, current := client.currentTorPins(remote.self.ID, onionTestAddress); !current {
		t.Fatal("the byte limit discarded the current signed record")
	}
	client.client.close()
}

func TestOnionCloseStopsBlockedDial(t *testing.T) {
	client, _ := opened(t, onionTestConfig(t, 6, true))
	remote, _ := opened(t, onionTestConfig(t, 7, true))
	record := onionTestRecord(t, remote, onionTestAddress, remote.self.Pin)
	onionTestOffer(t, client, remote, record)
	started := make(chan struct{})
	client.client.tor.DialLocal = func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	close(client.ready)
	attemptDone := make(chan struct{})
	if !client.startTask(func() {
		defer close(attemptDone)
		_, _ = client.askAt(client.ctx, mesh.Address{Binding: "tor", Address: onionTestAddress}, nil, remote.self.ID, question{limit: 1}, false)
	}) {
		t.Fatal("attempt did not start")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("dial did not start")
	}
	closed := make(chan struct{})
	go func() { client.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not stop the dial")
	}
	<-attemptDone
	client.tasks.Wait()
}

func TestOnionPublicRequiresPin(t *testing.T) {
	clientConfig, remoteConfig := onionTestConfig(t, 8, true), onionTestConfig(t, 9, true)
	clientConfig.Mesh, remoteConfig.Mesh = "public", "public"
	client, _ := opened(t, clientConfig)
	remote, _ := opened(t, remoteConfig)
	record := onionTestRecord(t, remote, onionTestAddress, "")
	onionTestOffer(t, client, remote, record)
	dialed := make(chan struct{}, 1)
	client.client.tor.DialLocal = func(context.Context, string, string) (net.Conn, error) {
		dialed <- struct{}{}
		return nil, errors.New("unexpected local dial")
	}
	_, err := client.askAt(t.Context(), mesh.Address{Binding: "tor", Address: onionTestAddress}, nil, remote.self.ID, question{limit: 1}, false)
	if !errors.Is(err, onion.ErrPinRequired) {
		t.Fatalf("error = %v, want ErrPinRequired", err)
	}
	if len(dialed) != 0 {
		t.Fatal("public no-pin locator reached the SOCKS listener")
	}
}

func TestOnionConfigurationAndSingleGroup(t *testing.T) {
	if err := onion.CheckListener("127.0.0.1:9050"); err != nil {
		t.Fatal(err)
	}
	if err := onion.CheckListener("192.0.2.1:9050"); err == nil {
		t.Fatal("non-loopback listener accepted")
	}
	if err := checkConfiguredAddresses([]string{"https://198.51.100.1:8443", onionTestAddress}, true); err != nil {
		t.Fatal(err)
	}
	other := "https://sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion"
	used := netip.MustParseAddr("127.0.0.1")
	if mesh.Group("tor", onionTestAddress, used) != "tor" || mesh.Group("tor", other, used) != "tor" {
		t.Fatal("onion locators do not share one group")
	}
	dir := folder(t)
	fileConfig := FileConfig{Mesh: "onion-test", Listen: "127.0.0.1:1", Addresses: []string{"https://198.51.100.1:8443", onionTestAddress}, TorSOCKS: "127.0.0.1:9050",
		MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate}
	if err := SaveConfig(dir, fileConfig); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(dir)
	if err != nil || loaded.NodeConfig(dir, false, io.Discard).TorSOCKS != "127.0.0.1:9050" {
		t.Fatalf("saved Tor setting: %+v, %v", loaded, err)
	}
	n, _ := opened(t, onionTestConfig(t, 8, true))
	if got := n.addressBinding(onionTestAddress); got != "tor" {
		t.Fatalf("enabled binding = %q", got)
	}
}
