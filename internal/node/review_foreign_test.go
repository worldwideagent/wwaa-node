package node

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// TestReviewPackParseAndRecordPanic covers pack/parse and pack/record guards in
// takePack that TestForeignPanicPack does not exercise.
func TestReviewPackParseAndRecordPanic(t *testing.T) {
	n, _ := opened(t, config(t, 110))
	other := testOtherNode(t, n.cfg.Mesh)
	good := other.own("wwap.listing").Obj
	marked, err := other.signSlot(other.listing(labListing, "/lab/review-marked", "marked"), true)
	if err != nil {
		t.Fatal(err)
	}
	markedRaw, _ := wwap.Canonical(marked.Obj)
	puts, err := mesh.FillPuts([]obj{good, marked.Obj}, nil, func([]string) obj { return other.self.EvidenceSnapshot() })
	if err != nil {
		t.Fatal(err)
	}
	var pack bytes.Buffer
	if err := mesh.WritePack(&pack, puts, nil); err != nil {
		t.Fatal(err)
	}

	// 1. pack/parse panic returns MALFORMED and leaves n.mu free.
	foreignTestHook = func(place string, _ []byte) {
		if place == "pack/parse" {
			panic("parse pack")
		}
	}
	err = n.takePack(pack.Bytes())
	foreignTestHook = nil
	if wwap.CodeOf(err) != wwap.Malformed {
		t.Fatalf("pack/parse panic: got %v, want MALFORMED", err)
	}
	assertUnlocked(t, n)

	// 2. pack/record panic on one record skips only that record and keeps the other.
	foreignTestHook = func(place string, raw []byte) {
		if place == "pack/record" && bytes.Equal(raw, markedRaw) {
			panic("check pack record")
		}
	}
	err = n.takePack(pack.Bytes())
	foreignTestHook = nil
	if err != nil {
		t.Fatalf("pack/record panic failed takePack: %v", err)
	}
	goodName, _ := wwap.RecordDigest(good)
	n.mu.Lock()
	_, goodHeld := n.hold.Get(goodName)
	_, markedHeld := n.hold.Get(marked.Digest())
	n.mu.Unlock()
	if !goodHeld || markedHeld {
		t.Fatalf("goodHeld=%v markedHeld=%v, want true/false", goodHeld, markedHeld)
	}
}

// TestReviewPanicPlaceOutcomes checks the actual outcomes (skip/fallback/zero)
// for places whose return values TestForeignPanicPlaces discarded.
func TestReviewPanicPlaceOutcomes(t *testing.T) {
	n, _ := opened(t, config(t, 111))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	other := testOtherNode(t, n.cfg.Mesh)
	listing := other.own("wwap.listing")
	newer, err := other.signSlot(other.listing(labListing, "/lab/review-newer", "newer"), true)
	if err != nil {
		t.Fatal(err)
	}
	n.offerLocked([]*wwap.Record{listing, newer}, other.self.EvidenceSnapshot(), "peer", nil, n.clock.Now())

	packBytes, err := n.pack()
	if err != nil {
		t.Fatal(err)
	}
	packFile := filepath.Join(t.TempDir(), "pack.wwap")
	if err := os.WriteFile(packFile, packBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	withPanic := func(place string, fn func()) {
		t.Helper()
		hit := false
		foreignTestHook = func(got string, _ []byte) {
			if got == place {
				hit = true
				panic("review " + place)
			}
		}
		defer func() { foreignTestHook = nil }()
		fn()
		if !hit {
			t.Fatalf("place %s not reached", place)
		}
		assertUnlocked(t, n)
	}

	withPanic("evidence/store", func() {
		ev := n.evidenceFor(newer)
		if ev == nil || !wwap.Equal(ev, n.self.EvidenceSnapshot()) {
			t.Fatalf("evidence/store did not fall back to own evidence: %v", ev)
		}
	})
	withPanic("local/store", func() {
		recs, ev := n.localAnswer(mesh.KeyOf("topic", "/lab/review-newer"), []string{"wwap.listing"})
		if len(recs) != 0 || ev != nil {
			t.Fatalf("local/store returned recs=%d ev=%v", len(recs), ev)
		}
	})
	withPanic("local/record", func() {
		recs, _ := n.localAnswer(mesh.KeyOf("topic", "/lab/review-newer"), []string{"wwap.listing"})
		if len(recs) != 0 {
			t.Fatalf("local/record did not skip panicking record: %d", len(recs))
		}
	})
	withPanic("held/store", func() {
		if rows := n.held(false); len(rows) != 0 {
			t.Fatalf("held/store did not skip panicking records: %d", len(rows))
		}
	})
	withPanic("successor/store", func() {
		n.mu.Lock()
		got := n.successorLocked(&own{rec: listing, foreign: true}, n.clock.Now())
		n.mu.Unlock()
		if got != nil {
			t.Fatalf("successor/store returned %v on panic", got)
		}
	})
	withPanic("own/store", func() {
		if got := n.current(obj{"type": "wwap.node"}, n.clock.Now()); got != nil {
			t.Fatalf("own/store returned %v on panic", got)
		}
	})
	withPanic("status/card", func() {
		status, err := PackStatus(packBytes)
		if err != nil || status == "card" || status == "" {
			t.Fatalf("status/card did not fall back to pack: status=%q err=%v", status, err)
		}
	})
	withPanic("join/card", func() {
		meshName, _, err := JoinName(packFile)
		if err != nil || meshName != n.cfg.Mesh {
			t.Fatalf("join/card did not fall back to pack: mesh=%q err=%v", meshName, err)
		}
	})

	newerRaw, _ := wwap.Canonical(newer.Obj)
	rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(newerRaw)), Header: http.Header{}}, nil
	})
	close(n.ready)
	base := "https://127.0.0.5:8443"
	n.client.mu.Lock()
	n.client.pool[base+" "] = &pooled{used: time.Now(), c: &http.Client{Transport: rt}}
	n.client.mu.Unlock()
	peer := mesh.Peer{ID: other.self.ID, At: []mesh.Address{{Binding: "https", Address: base}}}
	withPanic("fetch/parse", func() {
		if kept, _ := n.fetch(as(context.Background(), "test", "test"), peer, newer.Digest()); kept != 0 {
			t.Fatalf("fetch/parse returned kept=%d on panic", kept)
		}
	})
}

// TestReviewCloseStopsRunningTasks verifies that Close actually stops tracked
// background goroutines (unlike TestForeignCloseNoGoroutines, which starts none).
func TestReviewCloseStopsRunningTasks(t *testing.T) {
	before := runtime.NumGoroutine()
	n, _ := opened(t, config(t, 112))
	started := make(chan struct{})
	stopped := make(chan struct{})
	if !n.startTask(func() {
		close(started)
		<-n.ctx.Done()
		close(stopped)
	}) {
		t.Fatal("startTask returned false before Close")
	}
	<-started
	n.Close()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("tracked goroutine did not stop after Close")
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines before=%d after Close=%d", before, after)
	}
}

func TestReviewNewBatchPanicRefusesWholePut(t *testing.T) {
	n, _ := opened(t, config(t, 113))
	other := testOtherNode(t, n.cfg.Mesh)
	put := mesh.Put{Evidence: other.self.EvidenceSnapshot(), Records: []obj{other.own("wwap.listing").Obj, other.own("wwap.node").Obj}}
	mesh.OfferTestHook = func(kind string, _ []byte, changing bool) {
		if kind == "newBatch" && !changing {
			panic("evidence")
		}
	}
	defer func() { mesh.OfferTestHook = nil }()
	oldExit := foreignExit
	exited := 0
	foreignExit = func(code int) { exited = code }
	defer func() { foreignExit = oldExit }()
	body, err := n.server.answerPut(httptest.NewRecorder(), foreignPutRequest(t, put))
	if err != nil || exited != 0 {
		t.Fatalf("body=%v err=%v exited=%d", body, err, exited)
	}
	results := body["results"].([]any)
	if len(results) != len(put.Records) {
		t.Fatalf("results=%v", results)
	}
	for i, got := range results {
		name, _ := wwap.RecordDigest(put.Records[i])
		r := got.(obj)
		if r["status"] != "refused" || r["code"] != wwap.NotWanted || r["name"] != name {
			t.Fatalf("result %d: %v", i, r)
		}
	}
	assertUnlocked(t, n)
}

func TestReviewFindCommitPanicIsFatal(t *testing.T) {
	n, log := opened(t, config(t, 114))
	other := testOtherNode(t, n.cfg.Mesh)
	q, err := other.self.signWork(obj{"type": "wwap.find", "version": int64(1), "issuer": other.self.ID,
		"audience": n.self.ID, "mesh": n.cfg.Mesh, "region": nil, "types": []any{}, "after": nil,
		"limit": int64(1), "bytes": int64(0), "wait": int64(0), "sign": false,
		"nonce": hexRandom(16), "issued_at": wwap.FormatInstant(n.clock.Now())})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := wwap.Canonical(obj{"record": q.Obj, "evidence": other.self.EvidenceSnapshot()})
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(body))
	r.RemoteAddr = "192.0.2.114:12345"
	mesh.OfferTestHook = func(kind string, _ []byte, changing bool) {
		if kind == "commit" && changing {
			panic("nonce")
		}
	}
	defer func() { mesh.OfferTestHook = nil }()
	oldExit := foreignExit
	exited, heldAtExit := 0, false
	foreignExit = func(code int) {
		exited = code
		heldAtExit = !n.mu.TryLock()
		if !heldAtExit {
			n.mu.Unlock()
		}
	}
	defer func() { foreignExit = oldExit }()
	_, err = n.server.answerFind(httptest.NewRecorder(), r)
	if wwap.CodeOf(err) != wwap.Malformed || exited != 1 || !heldAtExit {
		t.Fatalf("err=%v exited=%d heldAtExit=%v", err, exited, heldAtExit)
	}
	assertUnlocked(t, n)
	got := events(log, "foreign_panic")
	if len(got) != 1 || got[0]["place"] != "find/store" || got[0]["fatal"] != true {
		t.Fatalf("logs: %v", got)
	}
}

func TestReviewForeignLogSafety(t *testing.T) {
	n, log := opened(t, config(t, 115))
	noteForeign(n, "test/raw-kind", "test", "FOREIGN\nLINE", []byte("secret bytes"), "bad", false)
	if strings.Contains(log.String(), "FOREIGN\nLINE") || strings.Contains(log.String(), "secret bytes") {
		t.Fatalf("foreign text logged: %q", log.String())
	}
	got := events(log, "foreign_panic")
	if len(got) != 1 || got[0]["kind"] != "unknown" {
		t.Fatalf("kind was not allowlisted: %v", got)
	}
	log.mu.Lock()
	log.b.Reset()
	log.mu.Unlock()
	n.cfg.Real, n.cfg.Events = true, false
	noteForeign(n, "test/fatal-message", "test", "wwap.listing", nil, "bad", true)
	text := log.String()
	for _, want := range []string{n.cfg.Dir, "last change was not written", "restarting is safe", "startup fails again", "backup"} {
		if !strings.Contains(text, want) {
			t.Fatalf("fatal message %q lacks %q", text, want)
		}
	}
}

func TestReviewPutBytesErrorText(t *testing.T) {
	n, _ := opened(t, config(t, 116))
	body := []byte(`{"records":[],"objects":[],"receipt":false}`)
	v, err := wwap.ParseStrict(body)
	if err != nil {
		t.Fatal(err)
	}
	_, want := mesh.ParsePut(v)
	if want == nil {
		t.Fatal("test body did not produce a ParsePut error")
	}
	if _, err := n.PutBytes(body); err == nil || err.Error() != want.Error() {
		t.Fatalf("ParsePut error=%v, want %v", err, want)
	}
	if _, err := n.PutBytes([]byte("{")); err == nil || !strings.HasPrefix(err.Error(), "the signed record or put body cannot be read: ") {
		t.Fatalf("JSON error text: %v", err)
	}
}
