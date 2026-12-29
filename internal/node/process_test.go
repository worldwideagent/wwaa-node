package node

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func testRealNode(t *testing.T) *Node {
	t.Helper()
	dir := t.TempDir()
	cfg := FileConfig{Mesh: "test-mesh", Listen: "127.0.0.1:0", MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate}
	if _, err := InitDir(dir, "slh-dsa-shake-128s", time.Now().UTC(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	n, err := OpenReal(dir, false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	return n
}

func testOtherNode(t *testing.T, meshName string) *Node {
	t.Helper()
	n, err := Open(Config{Name: "other", Mesh: meshName, Dir: t.TempDir(), Listen: "127.0.0.1:8443", Suite: "ml-dsa-65", Seed: []byte("other-node-" + t.Name()), Speed: 1, Rate: 20, Out: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	return n
}

func readIdentitySecret(t *testing.T, dir string) []byte {
	t.Helper()
	secretText, err := os.ReadFile(filepath.Join(dir, "identity.key"))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := hex.DecodeString(strings.TrimSpace(string(secretText)))
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// Finding 1: opening succeeds when clock is in doubt, second copy was detected, or delegation ended.

func TestOpenRealAllowsClockRecovery(t *testing.T) {
	n := testRealNode(t)
	dir := n.cfg.Dir
	n.Close()
	name := filepath.Join(dir, "node.json")
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(b, &state); err != nil {
		t.Fatal(err)
	}
	state["guard"].(map[string]any)["stored"] = time.Now().UTC().Add(-25 * time.Hour).Format(time.RFC3339Nano)
	b, err = json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := OpenReal(dir, false, io.Discard)
	if err != nil {
		t.Fatalf("the node cannot start to accept clock confirmation: %v", err)
	}
	defer recovered.Close()
	if recovered.Status()["clock"] != mesh.ClockAhead {
		t.Fatalf("clock status = %v, want %s", recovered.Status()["clock"], mesh.ClockAhead)
	}
	if err := recovered.ConfirmClock(); err != nil {
		t.Fatalf("ConfirmClock failed offline: %v", err)
	}
	if recovered.Status()["clock"] != "" {
		t.Fatalf("clock remained blocked after ConfirmClock: %v", recovered.Status()["clock"])
	}
}

func TestOpenRealAllowsSecondCopyRecovery(t *testing.T) {
	n := testRealNode(t)
	dir := n.cfg.Dir
	n.mu.Lock()
	n.second.Seen(9999999999, 1, n.covers, n.clock.Now())
	n.mu.Unlock()
	n.Close()

	recovered, err := OpenReal(dir, false, io.Discard)
	if err != nil {
		t.Fatalf("OpenReal failed with second-copy block: %v", err)
	}
	defer recovered.Close()
	if recovered.Status()["clock"] != ownNewer {
		t.Fatalf("status clock = %v, want %s", recovered.Status()["clock"], ownNewer)
	}
	if err := recovered.ConfirmSingle(); err != nil {
		t.Fatalf("ConfirmSingle failed offline: %v", err)
	}
	if recovered.Status()["clock"] != "" {
		t.Fatalf("second-copy block remained after ConfirmSingle: %v", recovered.Status()["clock"])
	}
}

func TestExpiredDelegationCanBeRenewed(t *testing.T) {
	dir := t.TempDir()
	cfg := FileConfig{Mesh: "test-mesh", Listen: "127.0.0.1:0", MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate}
	if _, err := InitDir(dir, "slh-dsa-shake-128s", time.Now().UTC().Add(-400*24*time.Hour), cfg, nil); err != nil {
		t.Fatal(err)
	}
	n, err := OpenReal(dir, false, io.Discard)
	if err != nil {
		t.Fatalf("the node cannot open to run renew with its offline identity key: %v", err)
	}
	defer n.Close()
	warnings, _ := n.Status()["warnings"].([]string)
	foundRenew := false
	for _, w := range warnings {
		if strings.Contains(w, "ended") && strings.Contains(w, "renew") {
			foundRenew = true
		}
	}
	if !foundRenew {
		t.Fatalf("status warnings missing ended-delegation renew notice: %v", warnings)
	}
	if err := n.signRecords(); err == nil {
		t.Fatal("signRecords succeeded with an expired delegation")
	}
	if _, err := n.Renew(readIdentitySecret(t, dir)); err != nil {
		t.Fatalf("offline Renew failed on expired delegation: %v", err)
	}
	if n.self.delegationEnded(n.clock.Now()) {
		t.Fatal("delegation still ended after Renew")
	}
}

// Finding 2: Close waits for handlers, leaving, publishing, and startup before closing store and releasing lock.

func TestRenewAndCloseHaveNoDataRace(t *testing.T) {
	for range 3 {
		n := testRealNode(t)
		secret := readIdentitySecret(t, n.cfg.Dir)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _ = n.Renew(secret)
		}()
		go func() {
			defer wg.Done()
			<-start
			n.Close()
		}()
		close(start)
		wg.Wait()
	}
}

func TestCloseWaitsForActiveTaskBeforeUnlocking(t *testing.T) {
	n := testRealNode(t)
	dir := n.cfg.Dir
	done, ok := n.enterTask()
	if !ok {
		t.Fatal("enterTask failed before Close")
	}
	closed := make(chan struct{})
	go func() {
		n.Close()
		close(closed)
	}()
	time.Sleep(80 * time.Millisecond)
	select {
	case <-closed:
		t.Fatal("Close returned while an active task had not finished")
	default:
	}
	if held, err := lock(dir); err == nil {
		_ = held.Close()
		t.Fatal("folder lock was released before active task finished")
	}
	done()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return after active task ended")
	}
	held, err := lock(dir)
	if err != nil {
		t.Fatalf("folder lock was not released after Close finished: %v", err)
	}
	_ = held.Close()
}

// Finding 3: Accepted foreign records stay in the publication timetable, persist across restarts,
// respect the 4,096 cap with BUSY, are not withdrawn by leave, and are counted apart in status.

func TestForeignRecordStaysInPublicationSchedule(t *testing.T) {
	n := testRealNode(t)
	dir := n.cfg.Dir
	other := testOtherNode(t, n.cfg.Mesh)
	var foreign *own
	for _, o := range other.records {
		if o.rec.Type == "wwap.listing" {
			foreign = o
		}
	}
	if foreign == nil {
		t.Fatal("no foreign listing")
	}
	body, err := wwap.Canonical(obj{"record": foreign.rec.Obj, "evidence": other.self.EvidenceSnapshot()})
	if err != nil {
		t.Fatal(err)
	}
	results, err := n.PutBytes(body)
	if err != nil || len(results) != 1 {
		t.Fatalf("put: %v, %v", results, err)
	}
	hasForeign := func(node *Node, digest string) bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		for _, o := range node.records {
			if o.foreign && o.rec.Digest() == digest {
				return true
			}
		}
		return false
	}
	if !hasForeign(n, foreign.rec.Digest()) {
		t.Fatal("a foreign record accepted while offline is absent from the persistent read-back schedule")
	}
	st := n.Status()
	ownList, _ := st["own"].([]obj)
	foreignList, _ := st["foreign"].([]obj)
	if len(ownList) != 0 || len(foreignList) != 1 {
		t.Fatalf("status should count foreign apart from own: own=%d foreign=%d", len(ownList), len(foreignList))
	}

	// Survives restart via node.json and records.jsonl.
	n.Close()
	reopened, err := OpenReal(dir, false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if !hasForeign(reopened, foreign.rec.Digest()) {
		t.Fatal("foreign record was lost from the publication schedule after restart")
	}

	// LeaveOffline must not withdraw foreign records.
	if err := reopened.LeaveOffline(); err != nil {
		t.Fatalf("LeaveOffline: %v", err)
	}
	reopened.mu.Lock()
	b, ok := reopened.hold.Get(foreign.rec.Digest())
	reopened.mu.Unlock()
	if !ok {
		t.Fatal("foreign record disappeared after LeaveOffline")
	}
	gotRec, err := wwap.ParseRecord(b, "wwap.listing")
	if err != nil || gotRec.Obj["withdrawn"] == true {
		t.Fatalf("LeaveOffline altered foreign record: %v", err)
	}

	// Superseded by a newer revision drops the old revision from the schedule.
	rev2, err := other.signSlot(other.listing(labListing, "/lab/updated", "updated"), true)
	if err != nil {
		t.Fatal(err)
	}
	reopened.offerLocked([]*wwap.Record{rev2}, other.self.EvidenceSnapshot(), "peer", nil, reopened.clock.Now())
	reopened.mu.Lock()
	reopened.pruneForeignLocked(reopened.clock.Now()) // as before each turn, and every 10 seconds
	reopened.mu.Unlock()
	if hasForeign(reopened, foreign.rec.Digest()) {
		t.Fatal("superseded foreign record remained in the publication schedule")
	}
}

func TestForeignScheduleLimitRefusesWithBusy(t *testing.T) {
	n := testRealNode(t)
	other := testOtherNode(t, n.cfg.Mesh)
	var base *wwap.Record
	for _, o := range other.records {
		if o.rec.Type == "wwap.listing" {
			base = o.rec
		}
	}
	if base == nil {
		t.Fatal("missing listing")
	}
	body, err := wwap.Canonical(obj{"record": base.Obj, "evidence": other.self.EvidenceSnapshot()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.PutBytes(body); err != nil {
		t.Fatal(err)
	}
	extra, err := other.signSlot(other.listing("extra-4097", "/lab/extra", "extra"), true)
	if err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	// All entries stand for the one record that the store has, so that the check finds each of them.
	for i := 1; i < maxForeign; i++ {
		o := &own{rec: base, foreign: true, kept: map[string]time.Time{}, over: map[string]bool{}}
		n.records = append(n.records, o)
	}
	n.mu.Unlock()
	extraBody, err := wwap.Canonical(obj{"record": extra.Obj, "evidence": other.self.EvidenceSnapshot()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = n.PutBytes(extraBody)
	if wwap.CodeOf(err) != wwap.Busy {
		t.Fatalf("4097th foreign record returned %v (code %q), want BUSY", err, wwap.CodeOf(err))
	}
}

// Finding 4: save returns errors and commands/stop log report them honestly.

func TestJoinAndCloseReportStateSaveFailure(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	cfg := FileConfig{Mesh: "test-mesh", Listen: "127.0.0.1:0", MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate}
	if _, err := InitDir(dir, "slh-dsa-shake-128s", time.Now().UTC(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	n, err := OpenReal(dir, false, &out)
	if err != nil {
		t.Fatal(err)
	}
	other := testOtherNode(t, n.cfg.Mesh)
	card, err := other.Card()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(n.cfg.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(n.cfg.Dir, 0o700)
	if err := n.Join(card); err == nil {
		t.Fatal("Join reported success although node.json could not be replaced")
	}
	if err := n.Take(card); err == nil {
		t.Fatal("Take reported success although node.json could not be replaced")
	}
	if err := n.ConfirmClock(); err == nil {
		t.Fatal("ConfirmClock reported success although node.json could not be replaced")
	}
	if err := n.ConfirmSingle(); err == nil {
		t.Fatal("ConfirmSingle reported success although node.json could not be replaced")
	}
	n.Close()
	if strings.Contains(out.String(), "State was stored") || !strings.Contains(out.String(), "State could not be stored") {
		t.Fatalf("stop message misreported state save: %q", out.String())
	}
}

// Finding 5: Damaged node.json fails closed; missing node.json with own records in records.jsonl doubts clock.

func TestDamagedNodeStateFailsClosed(t *testing.T) {
	n := testRealNode(t)
	dir := n.cfg.Dir
	n.Close()
	for _, bad := range []string{"{", "{}"} {
		if err := os.WriteFile(filepath.Join(dir, "node.json"), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		recovered, err := OpenReal(dir, false, io.Discard)
		if err == nil {
			recovered.Close()
			t.Fatalf("damaged node.json (%q) was silently replaced with empty state", bad)
		}
		if !strings.Contains(err.Error(), "node.json") || !strings.Contains(err.Error(), "restore it from a backup, or move it away and join again with a card") {
			t.Fatalf("unexpected error for damaged node.json: %v", err)
		}
	}
}

func TestMissingNodeStateWithOwnRecordsDoubtsClock(t *testing.T) {
	n := testRealNode(t)
	dir := n.cfg.Dir
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	n.Close()
	if err := os.Remove(filepath.Join(dir, "node.json")); err != nil {
		t.Fatal(err)
	}
	recovered, err := OpenReal(dir, false, io.Discard)
	if err != nil {
		t.Fatalf("OpenReal failed after node.json was moved away: %v", err)
	}
	defer recovered.Close()
	if recovered.Status()["clock"] == "" {
		t.Fatal("clock must be in doubt when node.json is missing while records.jsonl holds own records")
	}
	if err := recovered.signRecords(); err == nil {
		t.Fatal("node signed while clock was in doubt after missing node.json")
	}
	if err := recovered.ConfirmClock(); err != nil {
		t.Fatalf("ConfirmClock failed: %v", err)
	}
	if recovered.Status()["clock"] != "" {
		t.Fatalf("clock stayed blocked after ConfirmClock: %v", recovered.Status()["clock"])
	}
}

// Finding 6: Directory sync helper and renew crash-image matrix.

func TestRenewCrashRecoveryImages(t *testing.T) {
	dir := t.TempDir()
	cfg := FileConfig{Mesh: "test-mesh", Listen: "127.0.0.1:0", MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate}
	s, err := InitDir(dir, "slh-dsa-shake-128s", time.Now().UTC(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldWork, err := os.ReadFile(filepath.Join(dir, "working.key"))
	if err != nil {
		t.Fatal(err)
	}
	oldSelf, err := os.ReadFile(filepath.Join(dir, "self.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.renew(readIdentitySecret(t, dir), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	newWork, err := os.ReadFile(filepath.Join(dir, "working.key"))
	if err != nil {
		t.Fatal(err)
	}
	newSelf, err := os.ReadFile(filepath.Join(dir, "self.json"))
	if err != nil {
		t.Fatal(err)
	}

	writeImage := func(selfB, workB, nextB []byte) string {
		d := t.TempDir()
		tlsB, err := os.ReadFile(filepath.Join(dir, "tls.key"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "tls.key"), tlsB, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "self.json"), selfB, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "working.key"), workB, 0o600); err != nil {
			t.Fatal(err)
		}
		if nextB != nil {
			if err := os.WriteFile(filepath.Join(d, nextWorkingKey), nextB, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}

	// 1. Old self + old working + staged next key: opens cleanly and keeps old working key.
	d1 := writeImage(oldSelf, oldWork, newWork)
	if _, err := openRealSelf(d1, "slh-dsa-shake-128s"); err != nil {
		t.Fatalf("old self + next key failed: %v", err)
	}
	// 2. New self + old working + matching next key: promotes next key and syncs directory.
	d2 := writeImage(newSelf, oldWork, newWork)
	if _, err := openRealSelf(d2, "slh-dsa-shake-128s"); err != nil {
		t.Fatalf("new self + matching next key failed: %v", err)
	}
	gotWork, _ := os.ReadFile(filepath.Join(d2, "working.key"))
	if !bytes.Equal(gotWork, newWork) {
		t.Fatal("next working key was not promoted")
	}
	// 3. New self + new working + leftover next key: opens cleanly.
	d3 := writeImage(newSelf, newWork, newWork)
	if _, err := openRealSelf(d3, "slh-dsa-shake-128s"); err != nil {
		t.Fatalf("new self + new working failed: %v", err)
	}
	// 4. New self + old working + no next key: fails closed.
	d4 := writeImage(newSelf, oldWork, nil)
	if _, err := openRealSelf(d4, "slh-dsa-shake-128s"); err == nil {
		t.Fatal("mismatched working key without recovery file was accepted")
	}
}

// Finding 7: Self.EvidenceSnapshot prevents races between renew and concurrent readers.

func TestRenewAndStatusHaveNoDataRace(t *testing.T) {
	n := testRealNode(t)
	secret := readIdentitySecret(t, n.cfg.Dir)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = n.Status()
				_ = n.delegationWarning(time.Now().UTC())
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = n.withOwn(emptyEvidence())
				_ = n.self.EvidenceSnapshot()
			}
		}
	}()
	if _, err := n.Renew(secret); err != nil {
		close(stop)
		wg.Wait()
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()
}

// Finding 8: The 8-attempt limit stays held past TCP connect and yields after 1 second without bytes.

func TestEightAttemptLimitHoldsPastTCPConnect(t *testing.T) {
	// Start 9 TCP listeners that accept TCP and never send TLS ServerHello bytes.
	var listeners []net.Listener
	var accepted atomic.Int64
	holdConns := make(chan net.Conn, 32)
	for range mesh.AttemptsAtOnce + 1 {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, l)
		t.Cleanup(func() { _ = l.Close() })
		go func(ln net.Listener) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted.Add(1)
				holdConns <- c
			}
		}(l)
	}
	t.Cleanup(func() {
		for {
			select {
			case c := <-holdConns:
				_ = c.Close()
			default:
				return
			}
		}
	})

	c := NewClient(netip.MustParseAddr("127.0.0.1"), "test-mesh", &Counters{}, newPeaks(func(string, obj) {}))
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()

	// Start 8 silent attempts first. They accept TCP and stall TLS with 0 bytes.
	var wg sync.WaitGroup
	for i := range mesh.AttemptsAtOnce {
		addr := "https://" + listeners[i].Addr().String()
		wg.Go(func() {
			_, _ = c.do(ctx, http.MethodGet, addr, "/wwap/v1/mesh/objects/a/b", nil, nil, 0)
		})
	}
	eventually(t, "8 TCP connections accepted", 2*time.Second, func() bool { return accepted.Load() == mesh.AttemptsAtOnce })

	// Launch a 9th attempt right away; it must wait because all 8 places are still held past TCP dial.
	ninth := make(chan time.Duration, 1)
	beginNinth := time.Now()
	wg.Go(func() {
		addr := "https://" + listeners[mesh.AttemptsAtOnce].Addr().String()
		_, _ = c.do(ctx, http.MethodGet, addr, "/wwap/v1/mesh/objects/a/b", nil, nil, 0)
	})
	go func() {
		for accepted.Load() < mesh.AttemptsAtOnce+1 {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		ninth <- time.Since(beginNinth)
	}()

	// Within 250ms the 9th must NOT have connected yet (proving places did not end at TCP dial).
	select {
	case d := <-ninth:
		t.Fatalf("9th attempt dialed after only %v; the 8 places ended at TCP connect", d)
	case <-time.After(250 * time.Millisecond):
	}
	// After the 1-second silent rule fires, the 9th attempt must proceed.
	select {
	case d := <-ninth:
		if d < 700*time.Millisecond {
			t.Fatalf("9th attempt dialed too early at %v", d)
		}
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("9th attempt never dialed after 1 second of silence from the first 8")
	}
	// Also verify that when 8 peers send a byte right away and then stall, the 1-second
	// silent rule does NOT yield their places, so the 9th attempt waits until one ends.
	var noisyListeners []net.Listener
	var noisyAccepted atomic.Int64
	noisyRelease := make(chan struct{})
	noisyConns := make(chan net.Conn, 32)
	for i := range mesh.AttemptsAtOnce + 1 {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		noisyListeners = append(noisyListeners, l)
		t.Cleanup(func() { _ = l.Close() })
		sendByte := i < mesh.AttemptsAtOnce
		go func(ln net.Listener, send bool) {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				noisyAccepted.Add(1)
				if send {
					// Send 1 byte of a TLS ServerHello record header, then stall until released.
					_, _ = conn.Write([]byte{0x16})
				}
				noisyConns <- conn
			}
		}(l, sendByte)
	}
	t.Cleanup(func() {
		for {
			select {
			case conn := <-noisyConns:
				_ = conn.Close()
			default:
				return
			}
		}
	})
	c2 := NewClient(netip.MustParseAddr("127.0.0.1"), "test-mesh", &Counters{}, newPeaks(func(string, obj) {}))
	ctx2, cancel2 := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel2()
	var wg2 sync.WaitGroup
	for i := range mesh.AttemptsAtOnce {
		addr := "https://" + noisyListeners[i].Addr().String()
		wg2.Go(func() {
			_, _ = c2.do(ctx2, http.MethodGet, addr, "/wwap/v1/mesh/objects/a/b", nil, nil, 0)
		})
	}
	eventually(t, "8 noisy TCP connections accepted", 2*time.Second, func() bool { return noisyAccepted.Load() == mesh.AttemptsAtOnce })
	wg2.Go(func() {
		addr := "https://" + noisyListeners[mesh.AttemptsAtOnce].Addr().String()
		_, _ = c2.do(ctx2, http.MethodGet, addr, "/wwap/v1/mesh/objects/a/b", nil, nil, 0)
	})
	// Wait past 1 second: because bytes arrived from all 8, the 9th must STILL be waiting.
	time.Sleep(1250 * time.Millisecond)
	if noisyAccepted.Load() != mesh.AttemptsAtOnce {
		t.Fatalf("9th attempt dialed although all 8 attempts received a byte within 1 second (accepted=%d)", noisyAccepted.Load())
	}
	// Closing one stalled connection ends that attempt and frees its place for the 9th.
	close(noisyRelease)
	_ = (<-noisyConns).Close()
	eventually(t, "9th attempt dials once one of the 8 ends", 2*time.Second, func() bool { return noisyAccepted.Load() == mesh.AttemptsAtOnce+1 })
	cancel2()
	wg2.Wait()
}

// Finding 9: MSH-023 order checks rate before encoding/structure.

func TestRateLimitPrecedesMalformedInput(t *testing.T) {
	n := testOtherNode(t, "rate-test")
	n.cfg.Rate = 0.0001
	for _, operation := range []string{"find", "put"} {
		t.Run(operation, func(t *testing.T) {
			for attempt := 1; attempt <= 2; attempt++ {
				r := httptest.NewRequest("POST", "/wwap/v1/mesh/"+operation, nil)
				r.RemoteAddr = "192.0.2.1:12345"
				r.Body = io.NopCloser(&oneByteReader{})
				w := httptest.NewRecorder()
				var err error
				if operation == "find" {
					_, err = n.server.answerFind(w, r)
				} else {
					_, err = n.server.answerPut(w, r)
				}
				if attempt == 2 && wwap.CodeOf(err) != wwap.Busy {
					t.Fatalf("second malformed request returned %s; rate limiting never ran", wwap.CodeOf(err))
				}
			}
		})
	}
}

type oneByteReader struct{ sent bool }

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.sent {
		return 0, io.EOF
	}
	r.sent = true
	p[0] = '{'
	return 1, nil
}

// Finding 10: Real boot wait depends on machine uptime (<10m or unknown), skips first start with card,
// and applies once after network return.

func TestRealNodeBootAndNetworkReturnDelay(t *testing.T) {
	cfg := (FileConfig{}).NodeConfig(t.TempDir(), false, io.Discard)
	if !cfg.BootWait {
		t.Fatal("real configuration leaves BootWait false")
	}
	if up, ok := machineUptime(); ok && up < 0 {
		t.Fatalf("negative machine uptime: %v", up)
	}

	n := testRealNode(t)
	// First start without remembered contacts (e.g. with a card from a person) does not wait.
	n.uptime = func() (time.Duration, bool) { return time.Minute, true }
	if n.shouldBootWait() {
		t.Fatal("first start with no remembered contacts should not wait")
	}

	// With a remembered contact: wait iff machine uptime < 10 minutes or unknown.
	syntheticLiveContact(n, "peer-1")
	n.uptime = func() (time.Duration, bool) { return 30 * time.Minute, true }
	if n.shouldBootWait() {
		t.Fatal("node should not wait when machine has been up for 30 minutes")
	}
	n.uptime = func() (time.Duration, bool) { return 2 * time.Minute, true }
	if !n.shouldBootWait() {
		t.Fatal("node should wait when machine started less than 10 minutes ago")
	}
	n.uptime = func() (time.Duration, bool) { return 0, false }
	if !n.shouldBootWait() {
		t.Fatal("node should wait when machine uptime cannot be found out")
	}

	// Network return with a live contact sets no gate.
	n.networkReturned()
	n.mu.Lock()
	gateWhileLive := n.attemptAfter
	n.mu.Unlock()
	if gateWhileLive != 0 {
		t.Fatalf("attemptAfter set while a contact was live: %v", gateWhileLive)
	}

	// Network return with no live contacts sets a gate in [0, 60s] and holds mayTry until it passes.
	n.mu.Lock()
	c := n.table.Get("peer-1")
	c.Answered = n.clock.Now().Add(-time.Hour)
	c.Fails = []time.Time{n.clock.Now()}
	c.Retry = n.clock.Now().Add(time.Hour)
	n.mu.Unlock()
	before := n.clock.Forward()
	n.networkReturned()
	n.mu.Lock()
	gate := n.attemptAfter
	cleared := c.Retry.IsZero()
	n.mu.Unlock()
	if !cleared {
		t.Fatal("networkReturned did not clear contact retry wait")
	}
	if delta := gate - before; delta < 0 || delta > 60*time.Second+time.Second {
		t.Fatalf("networkReturned gate delta = %v, want in [0, 60s]", delta)
	}

	// waitAttemptGate honors the gate once, then does not wait again.
	close(n.ready)
	n.mu.Lock()
	n.attemptAfter = n.clock.Forward() + 120*time.Millisecond
	n.mu.Unlock()
	t0 := time.Now()
	if err := n.waitAttemptGate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(t0); waited < 80*time.Millisecond {
		t.Fatalf("waitAttemptGate returned too early: %v", waited)
	}
	t1 := time.Now()
	if err := n.waitAttemptGate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(t1); waited > 50*time.Millisecond {
		t.Fatalf("waitAttemptGate waited a second time: %v", waited)
	}
}

// Finding 11: Per-group open-wait limit is a quarter of all places.

func TestOneGroupCannotTakeEveryOpenWait(t *testing.T) {
	n := testOtherNode(t, "waits-test")
	addresses := []string{}
	for i := 0; i < openWaits/waitsEach; i++ {
		address := fmt.Sprintf("192.0.2.%d", i)
		for j := 0; j < waitsEach; j++ {
			if n.server.enter(address) {
				addresses = append(addresses, address)
			}
		}
	}
	defer func() {
		for _, address := range addresses {
			n.server.leave(address)
		}
	}()
	if len(addresses) != waitsGroup {
		t.Fatalf("one address group took %d open waits, want %d (a quarter of %d)", len(addresses), waitsGroup, openWaits)
	}
	if !n.server.enter("203.0.113.1") {
		t.Fatal("an unrelated address group was blocked by another group's waits")
	}
	n.server.leave("203.0.113.1")

	// Releasing one wait from the saturated group lets that group take one again.
	n.server.leave(addresses[0])
	addresses = addresses[1:]
	if !n.server.enter("192.0.2.99") {
		t.Fatal("group wait slot was not freed by leave")
	}
	addresses = append(addresses, "192.0.2.99")
}

// Finding 12: Atomic init in sibling dir and clean failure recovery on existing empty dir.

func TestInitAtomicAndRecoverableAfterFailure(t *testing.T) {
	cfg := FileConfig{Mesh: "init-mesh", Listen: "127.0.0.1:0", MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate}

	// New folder (does not exist yet): staged beside target and renamed atomically.
	fresh := filepath.Join(t.TempDir(), "new-node")
	if _, err := InitDir(fresh, "slh-dsa-shake-128s", time.Now().UTC(), cfg, nil); err != nil {
		t.Fatalf("InitDir on new path: %v", err)
	}
	for _, f := range []string{"identity.key", "identity-next.key", "working.key", "tls.key", "self.json", "config.json"} {
		if _, err := os.Stat(filepath.Join(fresh, f)); err != nil {
			t.Fatalf("missing %s after InitDir: %v", f, err)
		}
	}

	// New folder in a read-only parent fails cleanly without creating the folder, then succeeds once writable.
	roParent := filepath.Join(t.TempDir(), "ro-parent")
	if err := os.Mkdir(roParent, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(roParent, 0o700)
	target := filepath.Join(roParent, "node")
	if _, err := InitDir(target, "slh-dsa-shake-128s", time.Now().UTC(), cfg, nil); err == nil {
		t.Fatal("InitDir succeeded inside a read-only parent")
	}
	if err := os.Chmod(roParent, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("failed InitDir created target folder: %v", err)
	}
	if _, err := InitDir(target, "slh-dsa-shake-128s", time.Now().UTC(), cfg, nil); err != nil {
		t.Fatalf("second InitDir after parent failure did not work: %v", err)
	}

	// Existing folder where installing config.json fails after identity files were moved in:
	// all files created by this invocation must be removed so a second InitDir succeeds.
	obstructed := filepath.Join(t.TempDir(), "obstructed")
	if err := os.Mkdir(obstructed, 0o700); err != nil {
		t.Fatal(err)
	}
	obstacle := filepath.Join(obstructed, "config.json")
	if err := os.Mkdir(obstacle, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InitDir(obstructed, "slh-dsa-shake-128s", time.Now().UTC(), cfg, nil); err == nil {
		t.Fatal("InitDir succeeded despite config.json being an existing directory")
	}
	// None of the identity or temp files may remain behind.
	for _, f := range []string{"identity.key", "identity-next.key", "working.key", "tls.key", "self.json"} {
		if _, err := os.Stat(filepath.Join(obstructed, f)); !os.IsNotExist(err) {
			t.Fatalf("failed InitDir left %s behind", f)
		}
	}
	if err := os.Remove(obstacle); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(obstructed)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed InitDir left entries behind: %v %v", entries, err)
	}
	if _, err := InitDir(obstructed, "slh-dsa-shake-128s", time.Now().UTC(), cfg, nil); err != nil {
		t.Fatalf("second InitDir on existing empty folder after failure did not work: %v", err)
	}
}

// Finding 13: HTTPS whole-message limit is 4,194,304 bytes (WIR-047) while put record limits stay 1 MiB.

func TestHTTPSMessageLimitFourMiB(t *testing.T) {
	n := testOtherNode(t, "limit-test")
	rec := n.records[0].rec.Obj
	ev := n.self.EvidenceSnapshot()

	// Build a valid JSON put body between 2 MiB and 4 MiB using whitespace padding
	// (records stay well below 1 MiB, total HTTPS message is ~2.5 MiB).
	small, err := wwap.Canonical(obj{"evidence": ev, "records": []any{rec}, "objects": []any{}, "receipt": false})
	if err != nil {
		t.Fatal(err)
	}
	medium := append(bytes.Repeat([]byte(" "), 2500000), small...)
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/put", bytes.NewReader(medium))
	r.RemoteAddr = "192.0.2.5:12345"
	w := httptest.NewRecorder()
	if _, err := n.server.answerPut(w, r); err != nil {
		t.Fatalf("valid 2.5 MiB HTTPS put was rejected: %v", err)
	}

	// Over 4 MiB must be refused with TOO_LARGE.
	tooBig := append(bytes.Repeat([]byte(" "), wwap.MaxMessageBytes+100), small...)
	r2 := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/put", bytes.NewReader(tooBig))
	r2.RemoteAddr = "192.0.2.6:12345"
	w2 := httptest.NewRecorder()
	if _, err := n.server.answerPut(w2, r2); wwap.CodeOf(err) != wwap.TooLarge {
		t.Fatalf(">4 MiB HTTPS put returned %v (code %q), want TOO_LARGE", err, wwap.CodeOf(err))
	}

	// Records inside put remain capped at 1 MiB (MSH-021): 5 records of ~250 KiB each > 1 MiB.
	bigRec := obj{"type": "wwap.listing", "version": int64(1), "pad": strings.Repeat("a", 250000)}
	overRecords, err := json.Marshal(obj{"evidence": emptyEvidence(), "records": []any{bigRec, bigRec, bigRec, bigRec, bigRec}, "objects": []any{}, "receipt": false})
	if err != nil {
		t.Fatal(err)
	}
	r3 := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/put", bytes.NewReader(overRecords))
	r3.RemoteAddr = "192.0.2.7:12345"
	w3 := httptest.NewRecorder()
	if _, err := n.server.answerPut(w3, r3); wwap.CodeOf(err) != wwap.TooLarge {
		t.Fatalf(">1 MiB records in put returned %v (code %q), want TOO_LARGE", err, wwap.CodeOf(err))
	}

	// Client reads a >2 MiB and <=4 MiB HTTPS response without TOO_LARGE, and refuses >4 MiB.
	payload := append(bytes.Repeat([]byte(" "), 2500000), []byte(`{"ok":true}`)...)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/big" {
			_, _ = w.Write(bytes.Repeat([]byte(" "), wwap.MaxMessageBytes+10))
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	cli := NewClient(netip.MustParseAddr("127.0.0.1"), "limit-test", &Counters{}, newPeaks(func(string, obj) {}))
	// Use TLS 1.3 on the test server to match Client.
	srv.TLS.MinVersion = 0x0304
	if got, err := cli.do(t.Context(), http.MethodGet, srv.URL, "/ok", nil, nil, 0); err != nil || len(got.body) != len(payload) {
		t.Fatalf("client reading 2.5 MiB HTTPS response: err=%v len=%d", err, len(payload))
	}
	if _, err := cli.do(t.Context(), http.MethodGet, srv.URL, "/big", nil, nil, 0); wwap.CodeOf(err) != wwap.TooLarge {
		t.Fatalf("client reading >4 MiB HTTPS response: err=%v code=%q, want TOO_LARGE", err, wwap.CodeOf(err))
	}
}

// A dial that goes on after its attempt has ended takes no place, and one that waits for a place stops waiting.
func TestEndedAttemptTakesNoPlace(t *testing.T) {
	c := NewClient(netip.MustParseAddr("127.0.0.1"), "test-mesh", &Counters{}, newPeaks(func(string, obj) {}))
	late, end := c.withAttempt(t.Context())
	end()
	end() // twice does no harm
	if slotOf(late).acquire(context.WithoutCancel(late)) == nil || len(c.places) != 0 {
		t.Fatal("an attempt that has ended took a place")
	}
	closed := false
	if slotOf(late).setOpenDone(func() { closed = true }); !closed {
		t.Fatal("an attempt that has ended counts as open")
	}
	for range cap(c.places) {
		c.places <- struct{}{}
	}
	waiting, end := c.withAttempt(t.Context())
	got := make(chan error, 1)
	go func() { got <- slotOf(waiting).acquire(context.WithoutCancel(waiting)) }()
	time.Sleep(20 * time.Millisecond)
	end()
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("it took a place after its end")
		}
	case <-time.After(time.Second):
		t.Fatal("it still waits for a place")
	}
	if len(c.places) != cap(c.places) {
		t.Fatal("a place of somebody else was given back")
	}
}

// This node starts its own records first, however many others there are.
// Looking at all of them must be cheap, because every message waits meanwhile.
func TestManyForeignRecordsHoldNothingUp(t *testing.T) {
	n := testRealNode(t)
	other := testOtherNode(t, n.cfg.Mesh)
	listing := other.own("wwap.listing")
	body, _ := wwap.Canonical(obj{"record": listing.Obj, "evidence": other.self.EvidenceSnapshot()})
	if _, err := n.PutBytes(body); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.records = n.records[:0]
	for range maxForeign {
		o := &own{rec: listing, foreign: true, kept: map[string]time.Time{}, over: map[string]bool{}}
		for _, k := range mesh.KeysOf(listing) {
			o.keys = append(o.keys, newKey(k))
		}
		n.records = append(n.records, o)
	}
	mine := &own{rec: other.own("wwap.node"), kept: map[string]time.Time{}, over: map[string]bool{}}
	mine.keys = []*ownKey{newKey(mesh.KeysOf(mine.rec)[0])}
	n.records = append(n.records, mine)
	if o, _ := n.nextKey(false); o != mine {
		t.Fatal("a record of somebody else came before the own one")
	}
	// A listing that was already being offered at the end of the
	// first twelve turns continues on the next publishing turn (MSH-036).
	pending := n.records[maxForeign-1].keys[0]
	pending.round = &round{}
	if _, k := n.nextKey(false); k != pending {
		t.Fatal("a new task overtook an unfinished publication")
	}
	pending.busy = true
	if o, _ := n.nextKey(false); o != mine {
		t.Fatal("a busy key stopped a local publication")
	}
	pending.busy, pending.round = false, nil
	mine.keys[0].busy = true
	if o, _ := n.nextKey(false); o == nil || !o.foreign {
		t.Fatal("the records of others get no turn")
	}
	took, limit := time.Hour, 50*time.Millisecond
	if raceDetector {
		limit *= 10
	}
	for range 10 { // the fastest look counts, because other programs can only make one slower
		begin := time.Now()
		n.pruneForeignLocked(n.clock.Now())
		took = min(took, time.Since(begin))
	}
	if len(n.records) != maxForeign+1 || took > limit {
		t.Fatalf("a look at %d records took %v", len(n.records), took)
	} else {
		t.Logf("a look at %d records takes %v", len(n.records), took)
	}
}

func TestDamagedStateWithNullPeerFailsClosed(t *testing.T) {
	n := testRealNode(t)
	dir := n.cfg.Dir
	n.Close()
	name := filepath.Join(dir, "node.json")
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(b, &state); err != nil {
		t.Fatal(err)
	}
	state["info"] = map[string]any{"broken-peer": nil}
	b, err = json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}

	defer func() {
		if p := recover(); p != nil {
			t.Errorf("OpenReal panicked on damaged node.json instead of returning an error: %v", p)
		}
	}()
	recovered, err := OpenReal(dir, false, io.Discard)
	if err == nil {
		recovered.Close()
		t.Fatal("OpenReal accepted a null per-peer state entry")
	}
}

func TestMeshRevisionInheritsForeignSchedule(t *testing.T) {
	n := testRealNode(t)
	other := testOtherNode(t, n.cfg.Mesh)
	base := other.own("wwap.listing")
	body, err := wwap.Canonical(obj{"record": base.Obj, "evidence": other.self.EvidenceSnapshot()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.PutBytes(body); err != nil {
		t.Fatal(err)
	}
	newer, err := other.signSlot(other.listing(labListing, "/lab/replacement", "replacement"), true)
	if err != nil {
		t.Fatal(err)
	}

	n.offerLocked([]*wwap.Record{newer}, other.self.EvidenceSnapshot(), "peer", nil, n.clock.Now())
	n.mu.Lock()
	n.pruneForeignLocked(n.clock.Now())
	var replacement *own
	for _, o := range n.records {
		if o.foreign && o.rec.Digest() == newer.Digest() {
			replacement = o
		}
	}
	n.mu.Unlock()
	if replacement == nil {
		t.Fatal("a newer revision learned from the mesh removed the old schedule without inheriting it")
	}
	oldKey := mesh.KeysOf(base)[0]
	foundOldKey := false
	for _, k := range replacement.keys {
		if k.ListKey == oldKey {
			foundOldKey = true
		}
	}
	if !foundOldKey {
		t.Fatal("the replacement lost the key that only the earlier revision had")
	}
}

// An init that ended between two files leaves a mark. The next one clears its parts away, and run refuses until then. A key
// file without the mark can be somebody's only copy and stays.
func TestInitAfterAnInterruptedOne(t *testing.T) {
	cfg := FileConfig{Mesh: "init-crash", Listen: "127.0.0.1:0", MaxRecords: DefaultMaxRecords, MaxBytes: DefaultMaxBytes, QuestionsPerSecond: DefaultRate}
	try := func(dir string) error {
		_, err := InitDir(dir, "slh-dsa-shake-128s", time.Now().UTC(), cfg, nil)
		return err
	}
	for parts := range len(initFiles) {
		t.Run(fmt.Sprint(parts, " files"), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for _, name := range append([]string{initUnfinished}, initFiles[:parts]...) {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("part"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Join(dir, ".init-1"), 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenReal(dir, false, io.Discard); err == nil {
				t.Fatal("a half-made folder was opened")
			}
			if err := try(dir); err != nil {
				t.Fatalf("after %d files: %v", parts, err)
			}
			if left, _ := os.ReadDir(dir); len(left) != len(initFiles)-1 { // no join.wwap
				t.Fatalf("after %d files the folder has %v", parts, left)
			}
			n, err := OpenReal(dir, false, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			n.Close()
		})
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "identity.key")
	if err := os.WriteFile(name, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := try(dir); err == nil {
		t.Fatal("init accepted a folder with a key")
	}
	if b, _ := os.ReadFile(name); string(b) != "precious" {
		t.Fatal("a key was overwritten")
	}
}
