package node

import (
	"bytes"
	"context"
	"crypto/sha3"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/dirset"
	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// loopbackBlocked reports whether this sandbox denies local TCP connect().
var loopbackBlocked = func() bool {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return true
	}
	defer l.Close()
	c, err := net.DialTimeout("tcp4", l.Addr().String(), 500*time.Millisecond)
	if err != nil {
		return true
	}
	_ = c.Close()
	return false
}()

// pipeAddr provides a valid TCPAddr string for net.Pipe() connections so remote(r)
// and httptrace.GotConn parse 127.0.0.1:<port> identically to real TCP loopback.
type pipeConn struct {
	net.Conn
	local, remote net.Addr
}

func (c pipeConn) LocalAddr() net.Addr  { return c.local }
func (c pipeConn) RemoteAddr() net.Addr { return c.remote }

type pipeListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(hostport string) *pipeListener {
	h, p, _ := net.SplitHostPort(hostport)
	port, _ := strconv.Atoi(p)
	ip := net.ParseIP(h)
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1)
	}
	return &pipeListener{
		addr:   &net.TCPAddr{IP: ip, Port: port},
		ch:     make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

func (l *pipeListener) dial(ctx context.Context) (net.Conn, error) {
	c1, c2 := net.Pipe()
	clientAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41000}
	sc := pipeConn{Conn: c2, local: l.addr, remote: clientAddr}
	cc := pipeConn{Conn: c1, local: clientAddr, remote: l.addr}
	select {
	case l.ch <- sc:
		return cc, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	}
}

type pipeRegistry struct {
	mu        sync.Mutex
	listeners map[string]*pipeListener
}

func newPipeRegistry() *pipeRegistry {
	return &pipeRegistry{listeners: map[string]*pipeListener{}}
}

// attach registers a node's server on an in-memory TLS pipe listener when the sandbox
// blocks local TCP connect(). When loopback TCP is allowed, attach is a no-op and tests
// run over real TCP/TLS sockets.
func (pr *pipeRegistry) attach(r *running) {
	if !loopbackBlocked {
		return
	}
	pl := newPipeListener(r.cfg.Listen)
	pr.mu.Lock()
	pr.listeners[r.cfg.Listen] = pl
	pr.mu.Unlock()

	r.server.mu.Lock()
	r.server.at["pipe:"+r.cfg.Listen] = pl
	r.server.mu.Unlock()
	r.tasks.Add(1)
	go func() {
		defer r.tasks.Done()
		_ = r.server.http.ServeTLS(&limited{
			Listener: pl,
			n:        &r.count,
			peaks:    r.peaks,
			places:   make(chan struct{}, 128),
			done:     r.ctx.Done(),
		}, "", "")
	}()
}

// wireClient pre-populates client.pool for target (both pinned and unpinned) using the
// in-memory TLS 1.3 pipe listener while preserving dialSlot acquisition, pin verification,
// and Client.do byte counting. No-op when real loopback TCP works.
func (pr *pipeRegistry) wireClient(clientNode, targetNode *running) {
	if !loopbackBlocked {
		return
	}
	base := httpsAddress(targetNode.cfg.Listen)
	for _, pins := range [][]string{nil, {targetNode.self.Pin}} {
		key := base + " " + strings.Join(pins, " ")
		pinsCopy := slices.Clone(pins)
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				slot := slotOf(ctx)
				owned := false
				if slot == nil {
					slot = &dialSlot{places: clientNode.client.places, over: make(chan struct{})}
					owned = true
				}
				if err := slot.acquire(ctx); err != nil {
					return nil, err
				}
				pr.mu.Lock()
				pl := pr.listeners[addr]
				pr.mu.Unlock()
				if pl == nil {
					slot.release()
					return nil, fmt.Errorf("no pipe listener for %s", addr)
				}
				clientNode.count.Dials.Add(1)
				conn, err := pl.dial(ctx)
				if err != nil {
					slot.release()
					clientNode.count.DialErrors.Add(1)
					return nil, err
				}
				return clientNode.client.lineTo(ctx, conn, slot, owned), nil
			},
			TLSHandshakeTimeout: silence,
			DisableCompression:  true,
			ForceAttemptHTTP2:   true,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				VerifyConnection: func(s tls.ConnectionState) error {
					if len(pinsCopy) == 0 {
						return nil
					}
					if len(s.PeerCertificates) == 0 {
						return errPin
					}
					if p, err := pinOf(s.PeerCertificates[0].PublicKey); err != nil || !slices.Contains(pinsCopy, p) {
						return errPin
					}
					return nil
				},
			},
		}
		clientNode.client.mu.Lock()
		clientNode.client.pool[key] = &pooled{
			c:    &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
			used: time.Now(),
		}
		clientNode.client.mu.Unlock()
	}
}

// folder makes a short-path temp folder so CheckFolder accepts its control socket on macOS.
func folder(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "wn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func dirConfig(t *testing.T, i int, directory bool, peers ...string) Config {
	t.Helper()
	seed := sha3.SumSHAKE256(fmt.Appendf(nil, "%s %d", t.Name(), i), 32)
	return Config{
		Name: fmt.Sprintf("n%03d", i), Mesh: "wwapmesh-test", Dir: folder(t),
		Listen: freePort(t), Suite: "ml-dsa-65", Seed: seed, Peers: peers,
		Speed: 1, Rate: 1000, Hedge: 200, Intake: "near", Final: true, Directory: directory,
	}
}

// testListingIssuer creates a standalone WWAP identity + delegation with "offer" purpose for test listings.
type testListingIssuer struct {
	id   string
	work *signer
	ev   obj
}

func newTestListingIssuer(t *testing.T, label string, now time.Time) *testListingIssuer {
	t.Helper()
	seed := sha3.SumSHAKE256([]byte("dir-test-issuer-"+label), 32)
	root, err := newSigner("ml-dsa-65", seed, "identity")
	if err != nil {
		t.Fatal(err)
	}
	work, err := newSigner("ml-dsa-65", seed, "work")
	if err != nil {
		t.Fatal(err)
	}
	idr, err := root.signed(obj{
		"type": "wwap.identity", "version": int64(1), "sequence": "0",
		"identity": nil, "previous": nil, "keys": []any{root.key()},
		"threshold": int64(1), "next": nil, "nonce": "00112233445566778899aabbccddeeff",
		"issued_at": wwap.FormatInstant(now.Add(-time.Hour)),
	})
	if err != nil {
		t.Fatal(err)
	}
	del, err := root.signed(obj{
		"type": "wwap.delegation", "version": int64(1), "delegation_id": "del-" + label,
		"identity": idr.Digest(), "identity_sequence": "0", "key": work.key(),
		"purposes": []any{"ask", "mesh", "offer"}, "limits": []any{},
		"not_before": wwap.FormatInstant(now.Add(-time.Hour)),
		"expires_at": wwap.FormatInstant(now.Add(180 * 24 * time.Hour)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &testListingIssuer{
		id:   idr.Digest(),
		work: work,
		ev:   obj{"identity_records": []any{idr.Obj}, "delegations": []any{del.Obj}, "revocations": []any{}},
	}
}

func (li *testListingIssuer) signListing(t *testing.T, listingID, topic string, now time.Time, revOffset int64, withdrawn bool) (obj, *wwap.Record) {
	t.Helper()
	at := now.UTC().Truncate(time.Second).Add(time.Duration(revOffset) * time.Second)
	period := 30 * 24 * time.Hour
	if withdrawn {
		period = wwap.SlotLife
	}
	o := obj{
		"type": "wwap.listing", "version": int64(1), "issuer": li.id,
		"listing_id": listingID, "revision": strconv.FormatInt(at.Unix(), 10),
		"topics": []any{topic}, "kind": "answer", "title": "Item " + listingID,
		"summary": "", "nodes": []any{li.id}, "manifest": nil, "price": nil,
		"payment": []any{}, "availability": "open", "languages": []any{},
		"places": []any{}, "evidence": []any{}, "facts": obj{},
		"withdrawn": withdrawn, "issued_at": wwap.FormatInstant(at),
		"expires_at": wwap.FormatInstant(at.Add(period)),
	}
	rec, err := li.work.signed(o)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Obj, rec
}

func TestDirectoryOffByDefault(t *testing.T) {
	pr := newPipeRegistry()
	n := start(t, dirConfig(t, 1, false))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	pr.attach(n)
	pr.wireClient(n, n)

	if n.dir != nil || n.hold.Directory {
		t.Fatal("directory must be off by default")
	}

	st := n.Status()
	unavail, _ := st["unavailable_roles"].([]string)
	if !slices.Contains(unavail, "directory") {
		t.Fatalf("unavailable_roles should include directory when off: %v", unavail)
	}

	n.mu.Lock()
	w := n.work(n.clock.Now())
	n.mu.Unlock()
	if w[mesh.TaskDirectory] {
		t.Fatal("TaskDirectory must not be scheduled when directory is off")
	}

	// Own node record must not advertise role "directory".
	cur := n.hold.Current(n.self.ID, "wwap.node", n.clock.Now())
	if cur != nil && slices.Contains(cur.Arr("roles"), any("directory")) {
		t.Fatal("wwap.node must not advertise directory role when off")
	}

	// MSH-039 16-per-issuer cap must still apply under a topic key when directory is off.
	li := newTestListingIssuer(t, "cap-off", n.clock.Now())
	for i := range 20 {
		recObj, _ := li.signListing(t, fmt.Sprintf("item-%02d", i), "/example/test", n.clock.Now(), int64(i), false)
		n.mu.Lock()
		n.hold.Offer(mesh.Put{Records: []obj{recObj}, Evidence: li.ev}, "group-a", n.clock.Now())
		n.mu.Unlock()
	}
	topicListed, _ := n.localAnswer(mesh.KeyOf("topic", "/example/test"), []string{"wwap.listing"})
	if len(topicListed) != 16 {
		t.Fatalf("with directory off, MSH-039 cap should list 16 listings per issuer under one topic, got %d", len(topicListed))
	}

	// Over HTTPS: /wwap/v1/mesh/directory/head returns 404, reconcile/1 returns UNSUPPORTED_CRITICAL,
	// and put with receipt=true returns held=null.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	base := httpsAddress(n.cfg.Listen)
	pins := []string{n.self.Pin}

	rep, err := n.client.do(ctx, http.MethodGet, base, "/wwap/v1/mesh/directory/head", pins, nil, 0)
	if err != nil {
		t.Fatalf("GET directory/head failed: %v", err)
	}
	if rep.status != http.StatusNotFound {
		t.Fatalf("directory/head when off: status=%d, want 404", rep.status)
	}

	findRec := obj{
		"type": "wwap.find", "version": int64(1), "issuer": nil, "audience": nil,
		"mesh": n.cfg.Mesh, "region": "/0", "types": []any{"wwap.listing"},
		"after": nil, "limit": int64(16), "bytes": int64(0), "wait": int64(0),
		"sign": false, "nonce": hexRandom(16), "issued_at": wwap.FormatInstant(n.clock.Now()),
		"extensions":          obj{extReconcile: obj{"region": "/0", "cursor": "0"}},
		"critical_extensions": []any{extReconcile},
	}
	_, _, err = n.client.call(ctx, base, "/wwap/v1/mesh/find", pins, obj{"record": findRec, "evidence": emptyEvidence()}, 0)
	if wwap.CodeOf(err) != wwap.UnsupportedCritical {
		t.Fatalf("reconcile/1 when off: got code %q (%v), want UNSUPPORTED_CRITICAL", wwap.CodeOf(err), err)
	}

	recObj, _ := li.signListing(t, "receipt-off", "/other/topic", n.clock.Now(), 100, false)
	putReply, _, err := n.client.call(ctx, base, "/wwap/v1/mesh/put", pins, obj{
		"evidence": li.ev, "records": []any{recObj}, "objects": []any{}, "receipt": true,
	}, 0)
	if err != nil {
		t.Fatalf("put when off failed: %v", err)
	}
	if putReply["held"] != nil {
		t.Fatalf("put with receipt=true when off must return held=null, got %v", putReply["held"])
	}
}

func TestDirectoryNoGoroutineLeakAfterClose(t *testing.T) {
	pr := newPipeRegistry()
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	before := runtime.NumGoroutine()

	a := start(t, dirConfig(t, 1, true))
	b := start(t, dirConfig(t, 2, true))
	<-a.ready
	<-b.ready
	pr.attach(a)
	pr.attach(b)
	pr.wireClient(b, a)

	li := newTestListingIssuer(t, "leak", a.clock.Now())
	recObj, _ := li.signListing(t, "g1", "/leak/test", a.clock.Now(), 0, false)
	a.mu.Lock()
	a.hold.Offer(mesh.Put{Records: []obj{recObj}, Evidence: li.ev}, "group-a", a.clock.Now())
	a.mu.Unlock()

	if _, _, err := a.DirectoryHead(nil); err != nil {
		t.Fatalf("DirectoryHead: %v", err)
	}

	peerA := mesh.Peer{ID: a.self.ID, At: []mesh.Address{{Binding: "https", Address: httpsAddress(a.cfg.Listen)}}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := b.DirectoryExchangeHeads(ctx, peerA); err != nil {
		cancel()
		t.Fatalf("DirectoryExchangeHeads: %v", err)
	}
	cancel()

	b.Close()
	a.Close()
	<-b.end
	<-a.end

	eventually(t, "goroutines return to baseline after Close", 3*time.Second, func() bool {
		runtime.GC()
		return runtime.NumGoroutine() <= before+2
	})
}

func TestDirectoryByteLimitMidActionUnknownNodes(t *testing.T) {
	// Local directory with 1 known pinned peer and 5 unknown/unpinned peers.
	// With ML-DSA-65, each unpinned signed answer + evidence is ~15-20 KiB.
	// ActionLimit(live < 4) = 65,536 bytes -> at most 3 unknown peers fit in one turn.
	pr := newPipeRegistry()
	local := start(t, dirConfig(t, 10, true))
	defer func() { local.Close(); <-local.end }()
	<-local.ready
	pr.attach(local)

	pinnedDir := start(t, dirConfig(t, 11, true))
	defer func() { pinnedDir.Close(); <-pinnedDir.end }()
	<-pinnedDir.ready
	pr.attach(pinnedDir)
	pr.wireClient(local, pinnedDir)

	// Register pinnedDir as a known pinned contact in local.
	pinnedAddr := mesh.Address{Binding: "https", Address: httpsAddress(pinnedDir.cfg.Listen)}
	local.mu.Lock()
	local.info[pinnedDir.self.ID] = &info{
		Name: "pinned",
		Pins: map[string][]string{pinnedAddr.Address: {pinnedDir.self.Pin}},
	}
	local.table.Proven(mesh.Contact{
		ID:         pinnedDir.self.ID,
		At:         []mesh.Address{pinnedAddr},
		Used:       pinnedAddr,
		PinMatched: true,
	}, local.clock.Now())
	local.mu.Unlock()

	var unknownDirs []*running
	var extraPeers []mesh.Peer
	// Deliberately pass unknown peers BEFORE pinnedDir in extraPeers to prove
	// dirOrderedPeersLocked still asks the known pinned peer FIRST.
	for i := range 5 {
		u := start(t, dirConfig(t, 20+i, true))
		defer func(r *running) { r.Close(); <-r.end }(u)
		<-u.ready
		pr.attach(u)
		pr.wireClient(local, u)
		unknownDirs = append(unknownDirs, u)
		extraPeers = append(extraPeers, mesh.Peer{
			ID: u.self.ID,
			At: []mesh.Address{{Binding: "https", Address: httpsAddress(u.cfg.Listen)}},
		})
	}
	extraPeers = append(extraPeers, mesh.Peer{ID: pinnedDir.self.ID, At: []mesh.Address{pinnedAddr}})
	local.SetDirectoryPeers(extraPeers)

	// Verify peer ordering puts pinned known contact first.
	local.mu.Lock()
	ranked := local.dirOrderedPeersLocked(local.clock.Now())
	local.mu.Unlock()
	if len(ranked) != 6 || ranked[0].peer.ID != pinnedDir.self.ID || !ranked[0].pinned {
		t.Fatalf("known pinned peer must be ordered first, got %+v", ranked)
	}

	// Turn 1: run actDirectory under the 65,536-byte limit (ActionLimit for live < 4).
	limit := mesh.ActionLimit(0) // 65,536
	load1 := newLoad(limit)
	ctx1, cancel1 := context.WithTimeout(withPurpose(local.working, purpose{load: load1}), 10*time.Second)
	local.actDirectory(ctx1)
	cancel1()

	moved1 := load1.bytes.Load()
	if moved1 == 0 || moved1 > limit {
		t.Fatalf("turn 1 bytes=%d, want in (0, %d]", moved1, limit)
	}
	// Known pinned peer must have been asked in turn 1.
	if pinnedDir.count.Finds.Load() == 0 {
		t.Fatal("known pinned peer was not asked first in turn 1")
	}
	// Count how many unknown peers were asked in turn 1 (must stop in the middle: 1..3 of 5!).
	unknownAskedTurn1 := 0
	for _, u := range unknownDirs {
		if u.count.Finds.Load() > 0 {
			unknownAskedTurn1++
		}
	}
	if unknownAskedTurn1 == 0 || unknownAskedTurn1 >= len(unknownDirs) {
		t.Fatalf("expected 65,536-byte limit to stop in the middle of 5 unknown peers, asked %d (bytes=%d)", unknownAskedTurn1, moved1)
	}
	t.Logf("Turn 1 (65,536 B limit, loopbackBlocked=%v): bytes=%d, pinned_finds=%d, unknown_peers_asked=%d/%d",
		loopbackBlocked, moved1, pinnedDir.count.Finds.Load(), unknownAskedTurn1, len(unknownDirs))

	// Turn 2: run another 65,536-byte action -> continues with remaining unknown peers without losing progress!
	pinnedBefore := pinnedDir.count.Finds.Load()
	load2 := newLoad(limit)
	ctx2, cancel2 := context.WithTimeout(withPurpose(local.working, purpose{load: load2}), 10*time.Second)
	local.actDirectory(ctx2)
	cancel2()

	if pinnedDir.count.Finds.Load() != pinnedBefore {
		t.Fatalf("already-completed pinned peer was re-queried in turn 2 (%d -> %d)", pinnedBefore, pinnedDir.count.Finds.Load())
	}
	unknownAskedTotal := 0
	for _, u := range unknownDirs {
		if u.count.Finds.Load() > 0 {
			unknownAskedTotal++
		}
	}
	if unknownAskedTotal <= unknownAskedTurn1 {
		t.Fatalf("turn 2 did not progress to remaining unknown peers: turn1=%d total=%d", unknownAskedTurn1, unknownAskedTotal)
	}
	// Turn 3 finishes any remaining unknown peers.
	if unknownAskedTotal < len(unknownDirs) {
		load3 := newLoad(limit)
		ctx3, cancel3 := context.WithTimeout(withPurpose(local.working, purpose{load: load3}), 10*time.Second)
		local.actDirectory(ctx3)
		cancel3()
		unknownAskedTotal = 0
		for _, u := range unknownDirs {
			if u.count.Finds.Load() > 0 {
				unknownAskedTotal++
			}
		}
	}
	if unknownAskedTotal != len(unknownDirs) {
		t.Fatalf("expected all %d unknown peers reconciled across turns, got %d", len(unknownDirs), unknownAskedTotal)
	}
}

func TestDirectoryReconcileReceiptHeadProofsAndGuards(t *testing.T) {
	pr := newPipeRegistry()
	dirA := start(t, dirConfig(t, 30, true))
	defer func() { dirA.Close(); <-dirA.end }()
	dirB := start(t, dirConfig(t, 31, true))
	defer func() { dirB.Close(); <-dirB.end }()
	<-dirA.ready
	<-dirB.ready
	pr.attach(dirA)
	pr.attach(dirB)
	pr.wireClient(dirB, dirA)
	pr.wireClient(dirA, dirB)

	// Verify status omits "directory" from unavailable_roles when enabled.
	unavail, _ := dirA.Status()["unavailable_roles"].([]string)
	if slices.Contains(unavail, "directory") {
		t.Fatalf("directory should not be in unavailable_roles when enabled: %v", unavail)
	}

	// 1. MSH-039: >16 listings across multiple issuers under one topic are accepted & listed
	// (retaining the 16-per-issuer cap while lifting the 1,024-per-key cap).
	li := newTestListingIssuer(t, "many-1", dirA.clock.Now())
	li2 := newTestListingIssuer(t, "many-2", dirA.clock.Now())
	var firstObj obj
	var firstRec *wwap.Record
	var wantNames []dirset.Digest
	for i := range 20 {
		issuer := li
		if i >= 10 {
			issuer = li2
		}
		recObj, rec := issuer.signListing(t, fmt.Sprintf("slot-%02d", i), "/market/widgets", dirA.clock.Now(), -int64(20-i), false)
		if i == 0 {
			firstObj, firstRec = recObj, rec
		}
		if d, err := dirset.ParseDigest(rec.Digest()); err == nil {
			wantNames = append(wantNames, d)
		}
		dirA.mu.Lock()
		res := dirA.hold.Offer(mesh.Put{Records: []obj{recObj}, Evidence: issuer.ev}, "group-a", dirA.clock.Now())
		dirA.mu.Unlock()
		if res[0].Status != "kept" {
			t.Fatalf("directory refused listing %d: %+v", i, res[0])
		}
	}
	topicListed, _ := dirA.localAnswer(mesh.KeyOf("topic", "/market/widgets"), []string{"wwap.listing"})
	if len(topicListed) != 20 {
		t.Fatalf("directory must list all 20 listings across 2 issuers under topic, got %d", len(topicListed))
	}

	// 2. Put with receipt=true over HTTPS returns a verified WWAP wwap.held promise.
	addrA := mesh.Address{Binding: "https", Address: httpsAddress(dirA.cfg.Listen)}
	peerA := mesh.Peer{ID: dirA.self.ID, At: []mesh.Address{addrA}}
	// Register dirA as a proven pinned contact of dirB (as after MSH-026 proof) for multi-round reconcile/1.
	dirB.mu.Lock()
	dirB.info[dirA.self.ID] = &info{
		Name: "dirA",
		Pins: map[string][]string{addrA.Address: {dirA.self.Pin}},
	}
	dirB.table.Proven(mesh.Contact{
		ID:         dirA.self.ID,
		At:         []mesh.Address{addrA},
		Used:       addrA,
		PinMatched: true,
	}, dirB.clock.Now())
	dirB.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, held, err := dirB.DirectoryPutWithReceipt(ctx, peerA, []obj{firstObj}, li.ev)
	if err != nil || held == nil {
		t.Fatalf("DirectoryPutWithReceipt failed: held=%v err=%v", held, err)
	}
	if held.Issuer != dirA.self.ID || held.Count != 1 || held.State != "held" {
		t.Fatalf("unexpected held receipt: %+v", held)
	}

	// 3. Reconcile dirB from dirA over HTTPS (reconcile/1): dirB fetches & verifies all 20 listings as from a stranger!
	dirB.SetDirectoryPeers([]mesh.Peer{peerA})
	for range 6 {
		load := newLoad(262144)
		rctx, rcancel := context.WithTimeout(withPurpose(dirB.working, purpose{load: load}), 10*time.Second)
		dirB.actDirectory(rctx)
		rcancel()
	}
	dirB.mu.Lock()
	dirB.dirSyncLocked(dirB.clock.Now())
	dirB.mu.Unlock()
	namesA, _ := dirA.dir.set.CurrentNames()
	namesB, _ := dirB.dir.set.CurrentNames()
	if len(namesA) < 20 {
		t.Fatalf("dirA expected >=20 current names, got %d", len(namesA))
	}
	for _, nm := range wantNames {
		if !slices.Contains(namesB, nm) {
			t.Fatalf("dirB missing reconciled listing %s (dirA=%d dirB=%d)", nm, len(namesA), len(namesB))
		}
	}

	// 4. Signed head + inclusion proof (over HTTPS) + absence proof + broken_promise audit.
	headA, evA, err := dirA.DirectoryHead(nil)
	if err != nil || headA.Count != uint64(len(namesA)) {
		t.Fatalf("DirectoryHead: count=%d want=%d err=%v", headA.Count, len(namesA), err)
	}
	proofReply, _, err := dirB.dirCallPeer(ctx, peerA, "/wwap/v1/mesh/directory/proof", obj{
		"issuer":     li.id,
		"listing_id": "slot-00",
	}, false, nil)
	if err != nil || proofReply["included"] != true {
		t.Fatalf("HTTPS directory/proof failed: reply=%+v err=%v", proofReply, err)
	}
	proofHTTPBytes, err := base64.RawURLEncoding.DecodeString(proofReply["proof"].(string))
	if err != nil {
		t.Fatalf("decode HTTP proof: %v", err)
	}
	firstDig, _ := dirset.ParseDigest(firstRec.Digest())
	if err := dirset.VerifyInclusion(headA, dirset.Slot{Issuer: li.id, ListingID: "slot-00"}, firstDig, proofHTTPBytes); err != nil {
		t.Fatalf("VerifyInclusion on HTTP proof failed: %v", err)
	}

	proofAbs, inc, err := dirA.DirectoryProve(headA, li.id, "missing-slot")
	if err != nil || inc {
		t.Fatalf("DirectoryProve absence: inc=%v err=%v", inc, err)
	}
	absRes := dirset.AuditAbsence(headA, dirset.Slot{Issuer: li.id, ListingID: "missing-slot"}, proofAbs, func(issuer string, msg, sig []byte) error {
		return dirB.dirVerifyWithEvidence(issuer, msg, sig, evA)
	})
	if absRes.Outcome != dirset.OutcomeInconclusive || absRes.AbsentAtTime == nil {
		t.Fatalf("AuditAbsence expected inconclusive with AbsentAtTime, got %+v", absRes)
	}

	// Simulate an omitted promised listing in a later head signed by dirA (>=1200 s after promise).
	rawFirst, _ := wwap.Canonical(firstObj)
	drecFirst, err := wwapToDirRecord(firstRec, rawFirst)
	if err != nil {
		t.Fatal(err)
	}
	omittedAt := held.IssuedAt.Add(dirset.PromiseGrace + 60*time.Second)
	omittedHead := dirset.DirectoryHead{
		Type:      dirset.DirectoryHeadType,
		Version:   1,
		Issuer:    dirA.self.ID,
		Revision:  uint64(omittedAt.Unix()),
		IssuedAt:  omittedAt,
		ExpiresAt: omittedAt.Add(dirset.HeadLifetime),
		Count:     0,
		Root:      dirset.EmptyRoot,
	}
	omsg, _ := omittedHead.SignedBytes()
	omittedHead.Signature, err = dirA.dirSignBytes(omsg)
	if err != nil {
		t.Fatal(err)
	}
	emptyProof, _, _ := dirset.ProveFromEntries(nil, drecFirst.Slot)
	auditRes := dirB.DirectoryAuditBrokenPromise(dirset.BrokenPromiseInput{
		Held:         *held,
		Promised:     drecFirst,
		Head:         omittedHead,
		AbsenceProof: emptyProof,
	}, mergeEvidenceMaps(evA, li.ev))
	if auditRes.Outcome != dirset.OutcomeBrokenPromise {
		t.Fatalf("expected broken_promise, got %s (%s)", auditRes.Outcome, auditRes.Reason)
	}

	// 5. Independent head exchange catches equivocation & single-writer guard blocks dirA.
	conflictHead := headA
	conflictHead.Count = 0
	conflictHead.Root = dirset.EmptyRoot
	cmsg, _ := conflictHead.SignedBytes()
	conflictHead.Signature, err = dirA.dirSignBytes(cmsg)
	if err != nil {
		t.Fatal(err)
	}
	verifyA := func(issuer string, msg, sig []byte) error {
		return dirB.dirVerifyWithEvidence(issuer, msg, sig, evA)
	}
	if _, err := dirB.DirectoryHeadStore().Add(headA, verifyA); err != nil {
		t.Fatalf("Add headA: %v", err)
	}
	eqRes, err := dirB.DirectoryHeadStore().Add(conflictHead, verifyA)
	if err != nil || eqRes.Outcome != dirset.OutcomeEquivocation {
		t.Fatalf("expected equivocation on conflicting head, got %+v err=%v", eqRes, err)
	}

	// Exchange heads from dirB -> dirA: dirA observes conflicting same-revision own head -> single-writer guard blocks dirA!
	if _, err := dirB.DirectoryExchangeHeads(ctx, peerA); err != nil {
		t.Fatalf("DirectoryExchangeHeads failed: %v", err)
	}
	topic := "/market/widgets"
	if _, _, err := dirA.DirectoryHead(&topic); !errors.Is(err, dirset.ErrSecondWriter) && !errors.Is(err, dirset.ErrHeadBlocked) {
		t.Fatalf("single-writer guard must block head signing after observing conflicting own head, got %v", err)
	}

	// 6. Restoration guard: open a directory whose dirset.json has an active promise missing from records.jsonl.
	restoreDir := folder(t)
	cfgR := dirConfig(t, 40, true)
	cfgR.Dir = restoreDir
	cfgR.Out = &sink{}
	nR1, err := Open(cfgR)
	if err != nil {
		t.Fatal(err)
	}
	dur := dirset.DurableState{
		Promises: map[string]dirset.PromiseRecord{
			firstRec.Digest(): {
				Slot:       drecFirst.Slot,
				RecordName: firstRec.Digest(),
				HeldRoot:   held.Root.String(),
				IssuedAt:   nR1.clock.Now(),
				ExpiresAt:  nR1.clock.Now().Add(24 * time.Hour),
			},
		},
	}
	nR1.dir.set.RestoreDurable(dur)
	nR1.Close()

	// Reopen: records.jsonl does NOT contain the promised listing -> head signing must be blocked!
	if _, err := os.Stat(filepath.Join(restoreDir, "dirset.json")); err != nil {
		t.Fatalf("dirset.json not persisted: %v", err)
	}
	nR2, err := Open(cfgR)
	if err != nil {
		t.Fatal(err)
	}
	defer nR2.Close()
	if _, _, err := nR2.DirectoryHead(nil); !errors.Is(err, dirset.ErrHeadBlocked) {
		t.Fatalf("restored directory with unrecovered promise must block DirectoryHead, got %v", err)
	}
}

func TestDirectoryReviewFixes(t *testing.T) {
	t.Run("DurableSignedReceiptAndNoRegression", func(t *testing.T) {
		pr := newPipeRegistry()
		dirA := start(t, dirConfig(t, 70, true))
		defer func() { dirA.Close(); <-dirA.end }()
		<-dirA.ready
		pr.attach(dirA)
		pr.wireClient(dirA, dirA)

		// Sign a head first so dirset.json has a persisted head revision.
		head1, _, err := dirA.DirectoryHead(nil)
		if err != nil {
			t.Fatalf("DirectoryHead: %v", err)
		}

		// Concurrent DirectoryPutWithReceipt and dirTickLocked must not invert locks
		// and must persist the signed wwap.held receipt without regressing head1.Revision.
		li := newTestListingIssuer(t, "dur-receipt", dirA.clock.Now())
		recObj, rec := li.signListing(t, "item-0", "/dur/test", dirA.clock.Now(), 0, false)
		peerA := mesh.Peer{ID: dirA.self.ID, At: []mesh.Address{{Binding: "https", Address: httpsAddress(dirA.cfg.Listen)}}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				dirA.mu.Lock()
				dirA.dirTickLocked(dirA.clock.Now())
				dirA.mu.Unlock()
			}
		}()
		_, held, err := dirA.DirectoryPutWithReceipt(ctx, peerA, []obj{recObj}, li.ev)
		wg.Wait()
		if err != nil || held == nil {
			t.Fatalf("DirectoryPutWithReceipt failed: held=%v err=%v", held, err)
		}

		// Verify dirset.json on disk retains BOTH head1.Revision AND the verified signed wwap.held receipt!
		raw, err := os.ReadFile(dirA.dirFile())
		if err != nil {
			t.Fatalf("read dirset.json: %v", err)
		}
		var st dirFileState
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatalf("unmarshal dirset.json: %v", err)
		}
		if st.Durable.TopicHeads[""].LastRevision < head1.Revision {
			t.Fatalf("head revision regressed in dirset.json: got %d, want >= %d", st.Durable.TopicHeads[""].LastRevision, head1.Revision)
		}
		prRec, ok := st.Durable.Promises[rec.Digest()]
		if !ok || prRec.HeldDigest == "" {
			t.Fatalf("promise missing held_digest in dirset.json: %+v", st.Durable.Promises)
		}
		persistedHeld, ok := st.Durable.Receipts[prRec.HeldDigest]
		if !ok {
			t.Fatalf("signed wwap.held receipt missing from dirset.json")
		}
		if err := dirset.VerifyHeld(persistedHeld, dirA.dirVerifyBytes); err != nil {
			t.Fatalf("persisted wwap.held signature invalid: %v", err)
		}
	})

	t.Run("SyncRetainsErrorAndRetriesWithoutStoreChange", func(t *testing.T) {
		cfg := dirConfig(t, 71, true)
		cfg.MaxRecords = 1 // cap dirset.Directory at 1 slot while Holder can hold more via direct config
		n := start(t, cfg)
		defer func() { n.Close(); <-n.end }()
		<-n.ready

		// Give Holder room for 2 records while dir.set stays capped at 1 slot.
		n.mu.Lock()
		n.hold.Limits.Records = 100
		n.mu.Unlock()

		li := newTestListingIssuer(t, "mirror-err", n.clock.Now())
		r1, _ := li.signListing(t, "s1", "/sync/test", n.clock.Now(), -2, false)
		r2, p2 := li.signListing(t, "s2", "/sync/test", n.clock.Now(), -1, false)
		n.mu.Lock()
		n.hold.Offer(mesh.Put{Records: []obj{r1, r2}, Evidence: li.ev}, "group-a", n.clock.Now())
		prevChanged := n.dir.lastHoldChanged
		err := n.dirSyncLocked(n.clock.Now())
		afterChanged := n.dir.lastHoldChanged
		syncErr := n.dir.lastSyncErr
		n.mu.Unlock()
		if err == nil || syncErr == nil {
			t.Fatalf("expected mirror error when dirset MaxNames=1 exceeded, got err=%v lastSyncErr=%v", err, syncErr)
		}
		if afterChanged != prevChanged {
			t.Fatalf("lastHoldChanged advanced despite mirror failure: %d -> %d", prevChanged, afterChanged)
		}
		// Head signing must be blocked while mirror is incomplete.
		if _, _, herr := n.DirectoryHead(nil); !errors.Is(herr, dirset.ErrHeadBlocked) {
			t.Fatalf("DirectoryHead must fail while mirror incomplete, got %v", herr)
		}

		// Now replace dir.set with higher capacity and retry dirSyncLocked WITHOUT any new store change.
		freshDir, err := dirset.NewDirectory(dirset.Config{
			Issuer:       n.self.ID,
			Mesh:         n.cfg.Mesh,
			Clock:        n.clock.Now,
			Sign:         n.dirSignBytes,
			Verify:       n.dirVerifyBytes,
			PersistState: n.dirPersistDurable,
			MaxNames:     100,
		})
		if err != nil {
			t.Fatal(err)
		}
		freshDir.Enable()
		n.mu.Lock()
		n.dir.set = freshDir
		err = n.dirSyncLocked(n.clock.Now())
		afterRetry := n.dir.lastHoldChanged
		n.mu.Unlock()
		if err != nil {
			t.Fatalf("retry dirSyncLocked failed: %v", err)
		}
		if afterRetry == prevChanged {
			t.Fatal("lastHoldChanged did not advance after successful retry")
		}
		d2, _ := dirset.ParseDigest(p2.Digest())
		if _, ok := n.dir.set.Get(d2); !ok {
			t.Fatal("second listing was not mirrored on retry")
		}
	})

	t.Run("HTTPFetchDoesNotForgetRejectedOrMissingNames", func(t *testing.T) {
		n := start(t, dirConfig(t, 72, true))
		defer func() { n.Close(); <-n.end }()
		<-n.ready
		now := n.clock.Now().UTC().Truncate(time.Second)

		rec, err := dirset.NewReconciler(n.dir.set, false)
		if err != nil {
			t.Fatal(err)
		}
		missingName := dirset.RawDigest([]byte("missing-record"))
		snap := dirset.RawDigest([]byte("snap-fetch"))
		if err := rec.ApplyOpenSnapshot(snap, now.Add(dirset.HeadLifetime), 1, dirset.TreeRoot([]dirset.Digest{missingName}), []dirset.Digest{missingName}); err != nil {
			t.Fatal(err)
		}
		step, err := rec.NextStep(now, 16)
		if err != nil || step.Kind != dirset.StepFetchMissing {
			t.Fatalf("expected StepFetchMissing, got %v err=%v", step.Kind, err)
		}
		// Peer responds with empty `with` and more=false -> must fail and NOT advance fetchQueue!
		ext := obj{
			"snapshot": snap.String(), "region": "/0", "count": "1",
			"root":   dirset.TreeRoot([]dirset.Digest{missingName}).String(),
			"cursor": "0", "expires_at": wwap.FormatInstant(now.Add(dirset.HeadLifetime)),
		}
		resp := obj{
			"record":   obj{"issuer": "peer", "items": []any{}, "more": false, "extensions": obj{extReconcile: ext}},
			"with":     []any{},
			"evidence": emptyEvidence(),
		}
		base := httpsAddress(n.cfg.Listen)
		n.client.mu.Lock()
		n.client.pool[base+" "] = &pooled{c: &http.Client{Transport: reviewHTTPJSON(resp)}}
		n.client.mu.Unlock()
		peer := mesh.Peer{ID: "peer", At: []mesh.Address{{Binding: "https", Address: base}}}
		ctx, cancel := context.WithTimeout(withPurpose(context.Background(), purpose{load: newLoad(65536)}), time.Second)
		defer cancel()
		err = n.execReconcileStep(ctx, rankedDirPeer{peer: peer, pinned: true, known: true}, &dirPeerSession{peer: peer, reconciler: rec}, step, dirPinnedReserve)
		if err == nil {
			t.Fatal("expected error when peer withheld requested fetch record")
		}
		if pending := rec.PendingFetch(); len(pending) != 1 || pending[0] != missingName {
			t.Fatalf("unfetched name was forgotten: pending=%v", pending)
		}
	})

	t.Run("BoundedStateFileAndExchangeMap", func(t *testing.T) {
		// 1. Oversized topic count in dirset.json is rejected on Open.
		badDir := folder(t)
		cfg := dirConfig(t, 73, true)
		cfg.Dir = badDir
		cfg.Out = &sink{}
		n1, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		n1.Close()

		badState := dirFileState{Durable: dirset.DurableState{TopicHeads: make(map[string]dirset.TopicHeadState)}}
		for i := range dirset.MaxTrackedTopics + 1 {
			badState.Durable.TopicHeads[fmt.Sprintf("/topic/%d", i)] = dirset.TopicHeadState{}
		}
		b, _ := json.Marshal(badState)
		if err := os.WriteFile(filepath.Join(badDir, "dirset.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if n2, err := Open(cfg); err == nil {
			n2.Close()
			t.Fatal("Open accepted dirset.json exceeding MaxTrackedTopics")
		}

		// 2. lastExchangeAt stays bounded at dirMaxPeerSess.
		n := start(t, dirConfig(t, 74, true))
		defer func() { n.Close(); <-n.end }()
		<-n.ready
		now := n.clock.Now()
		n.mu.Lock()
		for i := range dirMaxPeerSess + 25 {
			n.recordDirExchangeLocked(fmt.Sprintf("peer-%d", i), now.Add(time.Duration(i)*time.Second))
		}
		gotLen := len(n.dir.lastExchangeAt)
		n.mu.Unlock()
		if gotLen > dirMaxPeerSess {
			t.Fatalf("lastExchangeAt exceeded cap: got %d, want <= %d", gotLen, dirMaxPeerSess)
		}
	})

	t.Run("TimeBasedHolderDropWithoutExpire", func(t *testing.T) {
		n := start(t, dirConfig(t, 75, true))
		defer func() { n.Close(); <-n.end }()
		<-n.ready
		now := n.clock.Now().UTC().Truncate(time.Second)
		li := newReviewSecondIdentity(t, now, time.Hour, "mesh", "offer")
		rec, err := li.work.signed(obj{
			"type": "wwap.listing", "version": int64(1), "issuer": li.id,
			"listing_id": "time-drop", "revision": strconv.FormatInt(now.Unix(), 10),
			"topics": []any{"/example/test"}, "kind": "answer", "title": "time drop",
			"summary": "", "nodes": []any{li.id}, "manifest": nil, "price": nil,
			"payment": []any{}, "availability": "open", "languages": []any{},
			"places": []any{}, "evidence": []any{}, "facts": obj{},
			"withdrawn": false, "issued_at": wwap.FormatInstant(now),
			"expires_at": wwap.FormatInstant(now.Add(30 * 24 * time.Hour)),
		})
		if err != nil {
			t.Fatal(err)
		}
		n.mu.Lock()
		res := n.hold.Offer(mesh.Put{Records: []obj{rec.Obj}, Evidence: li.ev}, "group-a", now)
		_ = n.dirSyncLocked(now)
		n.mu.Unlock()
		if len(res) != 1 || res[0].Status != "kept" {
			t.Fatalf("setup offer: %+v", res)
		}
		nm, _ := dirset.ParseDigest(rec.Digest())
		if _, ok := n.dir.set.Get(nm); !ok {
			t.Fatal("listing not mirrored initially")
		}
		// Advance past delegation expiry WITHOUT calling n.hold.Expire.
		n.clock.offset.Add(int64(2 * time.Hour / time.Millisecond))
		later := n.clock.Now()
		n.mu.Lock()
		_ = n.dirSyncLocked(later)
		n.mu.Unlock()
		if _, ok := n.dir.set.Get(nm); ok {
			t.Fatal("directory still returns listing after time-based right end without Expire")
		}
	})

	t.Run("PromisedListingReservedAgainstCrowding", func(t *testing.T) {
		n := start(t, dirConfig(t, 76, true))
		defer func() { n.Close(); <-n.end }()
		<-n.ready
		now := n.clock.Now().UTC().Truncate(time.Second)

		// Put 17 listings from distinct issuers sharing one node/network group under one topic;
		// mark the newest (17th) listing promised via receipt before its node record arrives,
		// so crowding over the 16-per-network-group cap must NOT evict the promised listing.
		var promisedDigest string
		var sharedNodeObj obj
		var sharedNodeEv obj
		var sharedNodeID string
		for i := range 17 {
			li := newTestListingIssuer(t, fmt.Sprintf("crowd-%d", i), now)
			if i == 0 {
				sharedNodeID = li.id
				nodeRec, err := li.work.signed(obj{
					"type": "wwap.node", "version": int64(1), "issuer": li.id,
					"revision": strconv.FormatInt(now.Unix(), 10), "mesh": n.cfg.Mesh,
					"at":     []any{obj{"binding": "https", "address": "https://198.51.100.10:8443", "pins": []any{}}},
					"region": "/0", "listed": true, "roles": []any{}, "profiles": []any{},
					"log_days": int64(0), "place": nil, "withdrawn": false,
					"issued_at":  wwap.FormatInstant(now),
					"expires_at": wwap.FormatInstant(now.Add(30 * 24 * time.Hour)),
				})
				if err != nil {
					t.Fatal(err)
				}
				sharedNodeObj, sharedNodeEv = nodeRec.Obj, li.ev
			}
			at := now.Add(time.Duration(i) * time.Second)
			rec, err := li.work.signed(obj{
				"type": "wwap.listing", "version": int64(1), "issuer": li.id,
				"listing_id": fmt.Sprintf("c-%d", i), "revision": strconv.FormatInt(at.Unix(), 10),
				"topics": []any{"/crowd/test"}, "kind": "answer", "title": "crowd",
				"summary": "", "nodes": []any{sharedNodeID}, "manifest": nil, "price": nil,
				"payment": []any{}, "availability": "open", "languages": []any{},
				"places": []any{}, "evidence": []any{}, "facts": obj{},
				"withdrawn": false, "issued_at": wwap.FormatInstant(at),
				"expires_at": wwap.FormatInstant(at.Add(30 * 24 * time.Hour)),
			})
			if err != nil {
				t.Fatal(err)
			}
			p := mesh.Put{Records: []obj{rec.Obj}, Evidence: li.ev}
			n.mu.Lock()
			res := n.hold.Offer(p, "group-a", at)
			n.mu.Unlock()
			if len(res) != 1 || res[0].Status != "kept" {
				t.Fatalf("setup listing %d: %+v", i, res)
			}
			if i == 16 {
				promisedDigest = rec.Digest()
				held, _, err := n.server.answerDirectoryPutReceipt(p, res, at)
				if err != nil || held == nil {
					t.Fatalf("receipt for listing 16: held=%v err=%v", held, err)
				}
			}
		}
		// Now add the node record (assigning all 17 listings to the same network group)
		// and offer an 18th listing to trigger crowded eviction under /crowd/test.
		extra := newTestListingIssuer(t, "crowd-17", now)
		extraObj, _ := extra.signListing(t, "c-17", "/crowd/test", now.Add(20*time.Second), 0, false)
		n.mu.Lock()
		n.hold.Offer(mesh.Put{Records: []obj{sharedNodeObj}, Evidence: sharedNodeEv}, "group-a", now.Add(20*time.Second))
		n.hold.Offer(mesh.Put{Records: []obj{extraObj}, Evidence: extra.ev}, "group-b", now.Add(20*time.Second))
		_, stillHeld := n.hold.Get(promisedDigest)
		n.mu.Unlock()
		if !stillHeld {
			t.Fatal("promised listing was evicted during topic crowding before promise end")
		}
	})

	t.Run("SignedFindAllowsAskPurpose", func(t *testing.T) {
		n := start(t, dirConfig(t, 77, true))
		defer func() { n.Close(); <-n.end }()
		<-n.ready
		now := n.clock.Now().UTC().Truncate(time.Second)
		li := newReviewSecondIdentity(t, now, 24*time.Hour, "ask")
		question := obj{
			"type": "wwap.find", "version": int64(1), "issuer": li.id, "audience": n.self.ID,
			"mesh": n.cfg.Mesh, "region": "/0", "types": []any{"wwap.listing"},
			"after": nil, "limit": int64(1), "bytes": int64(0), "wait": int64(0), "sign": false,
			"nonce": hexRandom(16), "issued_at": wwap.FormatInstant(now),
			"extensions": obj{extReconcile: obj{"region": "/0", "cursor": "0"}}, "critical_extensions": []any{extReconcile},
		}
		msg, err := wwap.SignedBytes("wwap.find/1", question)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := li.work.sign(msg)
		if err != nil {
			t.Fatal(err)
		}
		sigJSON, err := wwap.Canonical([]any{obj{"suite": li.work.suite, "key_id": li.work.keyID, "value": base64.RawURLEncoding.EncodeToString(sig)}})
		if err != nil {
			t.Fatal(err)
		}
		if err := n.dirVerifyWithEvidence(li.id, msg, sigJSON, li.ev); err != nil {
			t.Fatalf("ask delegation was rejected for wwap.find: %v", err)
		}
	})

	t.Run("ReconcileListPartialBytesEnclosure", func(t *testing.T) {
		n := start(t, dirConfig(t, 78, true))
		defer func() { n.Close(); <-n.end }()
		<-n.ready
		reviewPutOneListing(t, n, "partial-1")
		reviewPutOneListing(t, n, "partial-2")
		allNames, err := n.dir.set.CurrentNames()
		if err != nil || len(allNames) < 2 {
			t.Fatalf("expected >=2 listings, got %d err=%v", len(allNames), err)
		}
		emptyEv, _ := wwap.Canonical(emptyEvidence())
		var firstSize, secondSize int64
		n.mu.Lock()
		for i, nm := range allNames[:2] {
			raw, ok := n.hold.Get(nm.String())
			if !ok {
				n.mu.Unlock()
				t.Fatalf("missing listing %s in holder", nm)
			}
			rec, err := wwap.ParseRecord(raw, dirset.ListingRecordType)
			if err != nil {
				n.mu.Unlock()
				t.Fatal(err)
			}
			evBytes, _ := wwap.Canonical(n.hold.EvidenceFor(rec.Str("issuer")))
			sz := int64(len(raw) + len(evBytes) - len(emptyEv))
			if i == 0 {
				firstSize = sz
			} else {
				secondSize = sz
			}
		}
		n.mu.Unlock()
		budget := firstSize + secondSize/2 // fits canonical first record + evidence, not second
		body := reviewReconcileRequest(t, n, budget, nil)
		req := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(body))
		req.RemoteAddr = "127.0.0.1:40000"
		reply, err := n.server.answerReconcileFind(req, body, "127.0.0.1", "group-a")
		if err != nil {
			t.Fatal(err)
		}
		found := reply["record"].(obj)
		if len(found["items"].([]any)) != len(allNames) || found["more"] != false {
			t.Fatalf("expected %d items and more=false, got items=%d more=%v", len(allNames), len(found["items"].([]any)), found["more"])
		}
		with := reply["with"].([]any)
		if len(with) != 1 {
			t.Fatalf("expected 1 enclosed record under partial budget %d, got %d", budget, len(with))
		}
		gotName, _ := wwap.RecordDigest(with[0].(obj))
		if gotName != allNames[0].String() {
			t.Fatalf("enclosed record=%q, want canonical first %q", gotName, allNames[0].String())
		}
	})
}

func TestDirectoryNullRegion(t *testing.T) {
	pr := newPipeRegistry()
	dirA := start(t, dirConfig(t, 80, true))
	defer func() { dirA.Close(); <-dirA.end }()
	dirB := start(t, dirConfig(t, 81, true))
	defer func() { dirB.Close(); <-dirB.end }()
	<-dirA.ready
	<-dirB.ready
	pr.attach(dirA)
	pr.attach(dirB)
	pr.wireClient(dirB, dirA)

	// New Final node has not chosen a region yet: own wwap.node has region=null and roles=["directory"].
	if err := CheckFolder(dirA.cfg.Dir); err != nil {
		t.Fatalf("folder(t) failed CheckFolder: %v", err)
	}
	dirA.mu.Lock()
	nodeA := dirA.hold.Current(dirA.self.ID, "wwap.node", dirA.clock.Now())
	dirA.mu.Unlock()
	if nodeA == nil {
		t.Fatal("dirA missing own wwap.node record")
	}
	if nodeA.Obj["region"] != nil {
		t.Fatalf("new directory node record region=%v, want nil", nodeA.Obj["region"])
	}
	if !slices.Contains(nodeA.Arr("roles"), any("directory")) {
		t.Fatalf("directory node record missing directory role: %v", nodeA.Arr("roles"))
	}

	// Put one listing on dirA.
	li := newTestListingIssuer(t, "null-region", dirA.clock.Now())
	recObj, rec := li.signListing(t, "nr-1", "/null/region", dirA.clock.Now(), 0, false)
	dirA.mu.Lock()
	res := dirA.hold.Offer(mesh.Put{Records: []obj{recObj}, Evidence: li.ev}, "group-a", dirA.clock.Now())
	dirA.mu.Unlock()
	if len(res) != 1 || res[0].Status != "kept" {
		t.Fatalf("dirA refused listing: %+v", res)
	}

	// Offer dirA's null-region wwap.node to dirB and record dirA as a proven contact with Region == nil.
	addrA := mesh.Address{Binding: "https", Address: httpsAddress(dirA.cfg.Listen)}
	dirB.mu.Lock()
	dirB.hold.Offer(mesh.Put{Records: []obj{nodeA.Obj}, Evidence: dirA.self.EvidenceSnapshot()}, "group-a", dirB.clock.Now())
	dirB.info[dirA.self.ID] = &info{Name: "dirA", Pins: map[string][]string{addrA.Address: {dirA.self.Pin}}}
	dirB.table.Proven(mesh.Contact{ID: dirA.self.ID, At: []mesh.Address{addrA}, Used: addrA, PinMatched: true, Region: nil}, dirB.clock.Now())
	ranked := dirB.dirOrderedPeersLocked(dirB.clock.Now())
	dirB.mu.Unlock()
	if len(ranked) != 1 || ranked[0].peer.ID != dirA.self.ID || ranked[0].peer.Region != nil {
		t.Fatalf("dirOrderedPeersLocked with null-region peer: got %+v", ranked)
	}

	// Verify reconcile/1 answer from dirA carries region=null matching its own wwap.node record.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	findRec := obj{
		"type": "wwap.find", "version": int64(1), "issuer": nil, "audience": nil,
		"mesh": dirA.cfg.Mesh, "region": "/0", "types": []any{"wwap.listing"},
		"after": nil, "limit": int64(16), "bytes": int64(0), "wait": int64(0),
		"sign": false, "nonce": hexRandom(16), "issued_at": wwap.FormatInstant(dirB.clock.Now()),
		"extensions": obj{extReconcile: obj{"region": "/0", "cursor": "0"}}, "critical_extensions": []any{extReconcile},
	}
	reply, _, err := dirB.dirCallPeer(ctx, ranked[0].peer, "/wwap/v1/mesh/find", obj{"record": findRec, "evidence": emptyEvidence()}, false, nil)
	if err != nil {
		t.Fatalf("reconcile/1 find to null-region directory failed: %v", err)
	}
	if gotReg := reply["record"].(obj)["region"]; gotReg != nil {
		t.Fatalf("reconcile/1 found.region while choosing=%v, want nil", gotReg)
	}

	// Reconcile dirB from null-region dirA via actDirectory without error.
	for range 3 {
		load := newLoad(262144)
		rctx, rcancel := context.WithTimeout(withPurpose(dirB.working, purpose{load: load}), 5*time.Second)
		dirB.actDirectory(rctx)
		rcancel()
	}
	wantDig, _ := dirset.ParseDigest(rec.Digest())
	if _, ok := dirB.dir.set.Get(wantDig); !ok {
		t.Fatalf("dirB failed to reconcile listing from null-region directory dirA")
	}
}
