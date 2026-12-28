package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"maps"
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

func foreignPutRequest(t *testing.T, p mesh.Put) *http.Request {
	t.Helper()
	records := make([]any, len(p.Records))
	for i, r := range p.Records {
		records[i] = r
	}
	b, err := wwap.Canonical(obj{"evidence": p.Evidence, "records": records, "objects": []any{}, "receipt": false})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/put", bytes.NewReader(b))
	r.RemoteAddr = "192.0.2.9:12345"
	return r
}

func assertUnlocked(t *testing.T, n *Node) {
	t.Helper()
	if !n.mu.TryLock() {
		t.Fatal("n.mu is still held")
	}
	n.mu.Unlock()
}

func TestForeignPanicPut(t *testing.T) {
	n, log := opened(t, config(t, 90))
	other := testOtherNode(t, n.cfg.Mesh)
	third, err := other.signSlot(other.listing(labListing, "/lab/third", "third"), true)
	if err != nil {
		t.Fatal(err)
	}
	// Also cover a node record with null region (MSH-038).
	nullNode := maps.Clone(other.own("wwap.node").Obj)
	nullNode["region"] = nil
	nullRec, err := other.signSlot(nullNode, true)
	if err != nil {
		t.Fatal(err)
	}
	marked := other.own("wwap.listing").Obj
	markedRaw, _ := wwap.Canonical(marked)
	p := mesh.Put{Evidence: other.self.EvidenceSnapshot(), Records: []obj{nullRec.Obj, marked, third.Obj}}
	mesh.OfferTestHook = func(_ string, raw []byte, changing bool) {
		if !changing && bytes.Equal(raw, markedRaw) {
			panic("marked record")
		}
	}
	defer func() { mesh.OfferTestHook = nil }()
	body, err := n.server.answerPut(httptest.NewRecorder(), foreignPutRequest(t, p))
	if err != nil {
		t.Fatal(err)
	}
	results := body["results"].([]any)
	if len(results) != 3 {
		t.Fatalf("got %d results", len(results))
	}
	for i, want := range []string{"kept", "refused", "kept"} {
		got := results[i].(obj)
		wantName, _ := wwap.RecordDigest(p.Records[i])
		if got["status"] != want || got["name"] != wantName {
			t.Fatalf("result %d: %v", i, got)
		}
		if i == 1 && got["code"] != wwap.NotWanted {
			t.Fatalf("panic code: %v", got)
		}
	}
	if _, err := n.server.answerPut(httptest.NewRecorder(), foreignPutRequest(t, p)); err != nil {
		t.Fatal(err)
	}
	if got := events(log, "foreign_panic"); len(got) != 1 {
		t.Fatalf("panic logs in one minute: %d", len(got))
	} else if got[0]["group"] == "" || got[0]["sha256"] != fmt.Sprintf("%x", sha256.Sum256(markedRaw)) {
		t.Fatalf("panic log: %v", got[0])
	}
	if strings.Contains(log.String(), string(markedRaw)) {
		t.Fatal("log contains foreign bytes")
	}
	q, err := n.findRecord(question{limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := wwap.Canonical(obj{"record": q.Obj, "evidence": emptyEvidence()})
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(b))
	r.RemoteAddr = "192.0.2.10:12345"
	if _, err := n.server.answerFind(httptest.NewRecorder(), r); err != nil {
		t.Fatalf("next question after panic: %v", err)
	}
	if n.count.Errors.Load() != 2 {
		t.Fatalf("panic count: %d", n.count.Errors.Load())
	}
}

func TestForeignPanicFindAnswer(t *testing.T) {
	answerer, _ := opened(t, config(t, 91))
	if err := answerer.signRecords(); err != nil {
		t.Fatal(err)
	}
	asker, _ := opened(t, config(t, 92))
	q, err := asker.findRecord(question{limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	request, _ := wwap.Canonical(obj{"record": q.Obj, "evidence": emptyEvidence()})
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(request))
	r.RemoteAddr = "192.0.2.11:12345"
	body, err := answerer.server.answerFind(httptest.NewRecorder(), r)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := wwap.Canonical(body)
	foreignTestHook = func(place string, _ []byte) {
		if place == "find/answer" {
			panic("marked answer")
		}
	}
	_, err = asker.checkForeignAnswer(q, answerer.self.ID, body, raw, "test")
	foreignTestHook = nil
	if wwap.CodeOf(err) != wwap.Malformed {
		t.Fatalf("answer panic: %v", err)
	}
	if _, err := asker.checkForeignAnswer(q, answerer.self.ID, body, raw, "test"); err != nil {
		t.Fatalf("lock remained held or next answer failed: %v", err)
	}
}

func TestForeignPanicPack(t *testing.T) {
	n, log := opened(t, config(t, 93))
	other := testOtherNode(t, n.cfg.Mesh)
	markedRecord, err := other.signSlot(other.listing(labListing, "/lab/marked", "marked"), true)
	if err != nil {
		t.Fatal(err)
	}
	good := other.own("wwap.listing").Obj
	markedRaw, _ := wwap.Canonical(markedRecord.Obj)
	puts, err := mesh.FillPuts([]obj{good, markedRecord.Obj}, nil, func([]string) obj { return other.self.EvidenceSnapshot() })
	if err != nil {
		t.Fatal(err)
	}
	var pack bytes.Buffer
	if err := mesh.WritePack(&pack, puts, nil); err != nil {
		t.Fatal(err)
	}
	mesh.OfferTestHook = func(_ string, raw []byte, changing bool) {
		if !changing && bytes.Equal(raw, markedRaw) {
			panic("marked pack record")
		}
	}
	defer func() { mesh.OfferTestHook = nil }()
	if err := n.takePack(pack.Bytes()); err != nil {
		t.Fatal(err)
	}
	goodName, _ := wwap.RecordDigest(good)
	n.mu.Lock()
	_, goodHeld := n.hold.Get(goodName)
	_, markedHeld := n.hold.Get(markedRecord.Digest())
	n.mu.Unlock()
	if !goodHeld || markedHeld {
		t.Fatalf("good held %v, marked held %v", goodHeld, markedHeld)
	}
	if got := events(log, "foreign_panic"); len(got) != 1 || got[0]["place"] != "offer" || got[0]["kind"] != "wwap.listing" {
		t.Fatalf("pack panic log: %v", got)
	}
}

func TestForeignPanicDuringStore(t *testing.T) {
	n, log := opened(t, config(t, 94))
	other := testOtherNode(t, n.cfg.Mesh)
	raw := other.own("wwap.listing").Obj
	b, _ := wwap.Canonical(raw)
	// First record a non-fatal panic at put/offer to verify the fatal log is never throttled.
	noteForeign(n, "put/offer", "test", "put/offer", nil, "earlier", false)
	mesh.OfferTestHook = func(kind string, got []byte, changing bool) {
		if changing && kind == "commit" && bytes.Equal(got, b) {
			panic("marked change")
		}
	}
	exited, lockHeldAtExit := 0, false
	oldExit := foreignExit
	foreignExit = func(code int) {
		exited = code
		lockHeldAtExit = !n.mu.TryLock()
		if !lockHeldAtExit {
			n.mu.Unlock()
		}
	}
	defer func() { mesh.OfferTestHook, foreignExit = nil, oldExit }()
	p := mesh.Put{Evidence: other.self.EvidenceSnapshot(), Records: []obj{raw}}
	_, _ = n.server.answerPut(httptest.NewRecorder(), foreignPutRequest(t, p))
	assertUnlocked(t, n)
	if exited != 1 || !lockHeldAtExit {
		t.Fatalf("exit=%d lockHeldAtExit=%v", exited, lockHeldAtExit)
	}
	n.mu.Lock()
	_, changed := n.hold.Get(other.own("wwap.listing").Digest())
	n.mu.Unlock()
	if !changed {
		t.Fatal("the test panic did not follow a store change")
	}
	got := events(log, "foreign_panic")
	if len(got) != 2 || got[1]["place"] != "put/offer" || got[1]["kind"] != "wwap.listing" || got[1]["fatal"] != true {
		t.Fatalf("store panic log: %v", got)
	}
}

func TestForeignPanicPlaces(t *testing.T) {
	n, _ := opened(t, config(t, 95))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	other := testOtherNode(t, n.cfg.Mesh)
	listing := other.own("wwap.listing")
	listingBody, _ := wwap.Canonical(obj{"record": listing.Obj, "evidence": other.self.EvidenceSnapshot()})
	putReq := mesh.Put{Evidence: other.self.EvidenceSnapshot(), Records: []obj{listing.Obj}}
	n.offerLocked([]*wwap.Record{listing}, other.self.EvidenceSnapshot(), "peer", nil, n.clock.Now())
	newerListing, err := other.signSlot(other.listing(labListing, "/lab/newer", "newer"), true)
	if err != nil {
		t.Fatal(err)
	}
	n.offerLocked([]*wwap.Record{newerListing}, other.self.EvidenceSnapshot(), "peer", nil, n.clock.Now())

	cardBytes, err := n.Card()
	if err != nil {
		t.Fatal(err)
	}
	packBytes, err := n.pack()
	if err != nil {
		t.Fatal(err)
	}
	cardFile := filepath.Join(t.TempDir(), "card.json")
	packFile := filepath.Join(t.TempDir(), "pack.wwap")
	if err := os.WriteFile(cardFile, cardBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(packFile, packBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	q, err := n.findRecord(question{limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	findBytes, _ := wwap.Canonical(obj{"record": q.Obj, "evidence": emptyEvidence()})
	signedQ, err := other.self.signWork(obj{"type": "wwap.find", "version": int64(1), "issuer": other.self.ID,
		"audience": n.self.ID, "mesh": n.cfg.Mesh, "region": nil, "types": []any{}, "after": nil,
		"limit": int64(1), "bytes": int64(0), "wait": int64(0), "sign": false,
		"nonce": hexRandom(16), "issued_at": wwap.FormatInstant(n.clock.Now())})
	if err != nil {
		t.Fatal(err)
	}
	signedFindBytes, _ := wwap.Canonical(obj{"record": signedQ.Obj, "evidence": other.self.EvidenceSnapshot()})
	findAnsBody, err := n.server.answerFind(httptest.NewRecorder(), func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(findBytes))
		r.RemoteAddr = "192.0.2.12:12345"
		return r
	}())
	if err != nil {
		t.Fatal(err)
	}
	findAnsRaw, _ := wwap.Canonical(findAnsBody)

	oldExit := foreignExit
	exited := 0
	foreignExit = func(code int) { exited = code }
	defer func() { foreignTestHook, foreignExit = nil, oldExit }()

	run := func(place string, fn func(t *testing.T)) {
		t.Run(place, func(t *testing.T) {
			hit := false
			exited = 0
			foreignTestHook = func(got string, _ []byte) {
				if got == place {
					hit = true
					panic("marked " + place)
				}
			}
			defer func() { foreignTestHook = nil }()
			fn(t)
			if !hit {
				t.Fatalf("place %s was not reached", place)
			}
			if exited != 0 {
				t.Fatalf("place %s ended the process: %d", place, exited)
			}
			assertUnlocked(t, n)
		})
	}

	run("open/journal", func(t *testing.T) {
		if _, err := Open(config(t, 96)); err == nil {
			t.Fatal("open/journal panic did not fail Open")
		}
	})
	freshNode, _ := opened(t, config(t, 98))
	freshNode.offerLocked([]*wwap.Record{newerListing}, other.self.EvidenceSnapshot(), "peer", nil, freshNode.clock.Now())
	run("open/store", func(t *testing.T) { freshNode.hasOwnInStore(freshNode.clock.Now()) })
	run("own/store", func(t *testing.T) { n.current(obj{"type": "wwap.node"}, n.clock.Now()) })
	run("find/parse", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(findBytes))
		r.RemoteAddr = "192.0.2.13:12345"
		if _, err := n.server.answerFind(httptest.NewRecorder(), r); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("find/evidence", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(signedFindBytes))
		r.RemoteAddr = "192.0.2.14:12345"
		if _, err := n.server.answerFind(httptest.NewRecorder(), r); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("find/store", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(findBytes))
		r.RemoteAddr = "192.0.2.15:12345"
		if _, err := n.server.answerFind(httptest.NewRecorder(), r); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("get/store", func(t *testing.T) {
		alg, hexDigest, _ := strings.Cut(newerListing.Digest(), ":")
		r := httptest.NewRequest(http.MethodGet, "/wwap/v1/mesh/objects/"+alg+"/"+hexDigest, nil)
		r.SetPathValue("algorithm", alg)
		r.SetPathValue("hex", hexDigest)
		r.RemoteAddr = "192.0.2.16:12345"
		w := httptest.NewRecorder()
		n.server.get(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("get/store panic returned HTTP %d", w.Code)
		}
	})
	newerPutReq := mesh.Put{Evidence: other.self.EvidenceSnapshot(), Records: []obj{newerListing.Obj}}
	run("put/parse", func(t *testing.T) {
		if _, err := n.server.answerPut(httptest.NewRecorder(), foreignPutRequest(t, putReq)); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("put/offer", func(t *testing.T) {
		body, err := n.server.answerPut(httptest.NewRecorder(), foreignPutRequest(t, putReq))
		if err != nil || exited != 0 {
			t.Fatalf("body=%v err=%v exited=%d", body, err, exited)
		}
		results := body["results"].([]any)
		if len(results) != 1 || results[0].(obj)["status"] != "refused" || results[0].(obj)["code"] != wwap.NotWanted {
			t.Fatalf("pre-change offer results: %v", results)
		}
	})
	run("offer/note", func(t *testing.T) {
		if _, err := n.server.answerPut(httptest.NewRecorder(), foreignPutRequest(t, newerPutReq)); err != nil {
			t.Fatalf("got %v", err)
		}
	})
	run("operator/parse", func(t *testing.T) {
		if _, err := n.PutBytes(listingBody); err == nil {
			t.Fatal("operator/parse panic did not fail PutBytes")
		}
	})
	run("operator/record", func(t *testing.T) {
		if res, err := n.PutBytes(listingBody); err != nil || len(res) != 1 {
			t.Fatalf("results=%v err=%v", res, err)
		}
	})
	run("operator/note", func(t *testing.T) {
		if _, err := n.PutBytes(listingBody); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("pack/note", func(t *testing.T) {
		if err := n.takePack(packBytes); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("publish/soon", func(t *testing.T) { n.publishSoon() })
	run("operator/limit", func(t *testing.T) {
		if _, err := n.PutBytes(listingBody); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("operator/offer", func(t *testing.T) {
		results, err := n.PutBytes(listingBody)
		if err != nil || exited != 0 || len(results) != 1 || results[0].(obj)["code"] != wwap.NotWanted {
			t.Fatalf("results=%v err=%v exited=%d", results, err, exited)
		}
	})
	run("join/card", func(t *testing.T) {
		if _, _, err := JoinName(cardFile); err == nil {
			t.Fatal("a card that cannot be read is no pack")
		}
	})
	run("take/card", func(t *testing.T) {
		if n.takePackOrCard(cardBytes) == nil {
			t.Fatal("a card that cannot be read is no pack")
		}
	})
	run("save/state", func(t *testing.T) {
		if n.save() == nil {
			t.Fatal("the panic was not reported")
		}
	})
	run("own/keep", func(t *testing.T) {
		if n.keepOwn(n.own("wwap.listing"), true) == nil {
			t.Fatal("the panic was not reported")
		}
	})
	run("join/pack", func(t *testing.T) {
		if _, _, err := JoinName(packFile); err == nil {
			t.Fatal("join/pack panic did not fail JoinName")
		}
	})
	run("join/record", func(t *testing.T) {
		if _, _, err := JoinName(packFile); err == nil {
			t.Fatal("join/record panic did not fail JoinName")
		}
	})
	run("status/card", func(t *testing.T) { _, _ = PackStatus(cardBytes) })
	run("status/pack", func(t *testing.T) {
		if _, err := PackStatus(packBytes); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("outside/store", func(t *testing.T) { n.rememberOutside(nil, n.clock.Now()) })
	run("find/answer", func(t *testing.T) {
		if _, err := n.checkForeignAnswer(q, n.self.ID, findAnsBody, findAnsRaw, "test"); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("answer/offer", func(t *testing.T) {
		kept := n.offerLocked([]*wwap.Record{listing}, other.self.EvidenceSnapshot(), "peer", nil, n.clock.Now())
		if kept != 0 || exited != 0 {
			t.Fatalf("kept=%d exited=%d", kept, exited)
		}
	})
	run("held/store", func(t *testing.T) {
		hook := foreignTestHook
		foreignTestHook = nil
		before := len(n.held(false))
		foreignTestHook = hook
		if after := len(n.held(false)); before == 0 || after != 0 {
			t.Fatalf("held/store rows before=%d after=%d", before, after)
		}
	})
	run("held/get", func(t *testing.T) {
		hook := foreignTestHook
		foreignTestHook = nil
		before := len(n.held(false))
		foreignTestHook = hook
		if after := len(n.held(false)); before == 0 || after != 0 {
			t.Fatalf("held/get rows before=%d after=%d", before, after)
		}
	})
	run("held/verify", func(t *testing.T) {
		hook := foreignTestHook
		foreignTestHook = nil
		before := len(n.held(true))
		foreignTestHook = hook
		if after := len(n.held(true)); before == 0 || after != 0 {
			t.Fatalf("held/verify rows before=%d after=%d", before, after)
		}
	})
	run("local/store", func(t *testing.T) { _, _ = n.localAnswer(mesh.KeyOf("id", other.self.ID), []string{"wwap.listing"}) })
	run("local/record", func(t *testing.T) { _, _ = n.localAnswer(mesh.KeyOf("topic", "/lab/newer"), []string{"wwap.listing"}) })
	run("successor/store", func(t *testing.T) {
		n.mu.Lock()
		defer n.mu.Unlock()
		_ = n.successorLocked(&own{rec: listing, foreign: true}, n.clock.Now())
	})
	run("foreign/store", func(t *testing.T) { n.loadForeign([]string{newerListing.Digest()}, n.clock.Now()) })
	run("foreign/load", func(t *testing.T) {
		before := len(n.records)
		if n.loadForeign([]string{newerListing.Digest()}, n.clock.Now()); len(n.records) != before {
			t.Fatal("a record whose reader panicked was loaded")
		}
	})
	run("evidence/store", func(t *testing.T) { _ = n.evidenceFor(newerListing) })
	run("status/store", func(t *testing.T) { _ = n.status() })
	run("pack/store", func(t *testing.T) {
		if _, err := n.pack(); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("pack/parse", func(t *testing.T) {
		if err := n.takePack(packBytes); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("pack/limit", func(t *testing.T) {
		if err := n.takePack(packBytes); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("pack/record", func(t *testing.T) { _ = n.takePack(packBytes) })

	// In-process HTTPS client transport (no sockets needed) for get/error, fetch/parse, answer/parse, put/answer.
	newerRaw, _ := wwap.Canonical(newerListing.Obj)
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, []byte(`{"ok":true}`)
		switch {
		case strings.HasPrefix(req.URL.Path, "/wwap/v1/mesh/objects/bad/"):
			status, body = http.StatusNotFound, []byte(`{"code":"NOT_HELD"}`)
		case strings.HasPrefix(req.URL.Path, "/wwap/v1/mesh/objects/"):
			body = newerRaw
		case req.URL.Path == "/wwap/v1/mesh/put":
			body = []byte(`{"results":[{"name":"` + newerListing.Digest() + `","status":"kept","code":null,"known":null}]}`)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
	})
	close(n.ready)
	peerAt := func(base string) mesh.Peer {
		n.client.mu.Lock()
		n.client.pool[base+" "] = &pooled{used: time.Now(), c: &http.Client{Transport: rt}}
		n.client.mu.Unlock()
		// The unreadable GET starts a contact wait. Give each test its own peer.
		return mesh.Peer{ID: wwap.RawDigest([]byte(base)), At: []mesh.Address{{Binding: "https", Address: base}}}
	}
	ctx := as(context.Background(), "test", "test")

	run("get/error", func(t *testing.T) { _, _ = n.get(ctx, peerAt("https://127.0.0.1:8443"), "bad:00") })
	run("fetch/parse", func(t *testing.T) { n.fetch(ctx, peerAt("https://127.0.0.2:8443"), newerListing.Digest()) })
	run("answer/parse", func(t *testing.T) {
		peerAt("https://127.0.0.3:8443")
		if _, _, err := n.client.call(ctx, "https://127.0.0.3:8443", "/wwap/v1/mesh/find", nil, obj{"a": int64(1)}, 0); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("got %v", err)
		}
	})
	run("put/answer", func(t *testing.T) {
		offer := &offer{records: []*own{{rec: newerListing}}, one: 1024, size: 1024}
		if _, ok := n.put(ctx, peerAt("https://127.0.0.4:8443"), offer); ok {
			t.Fatal("put/answer panic returned kept")
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestForeignCloseNoGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	n, _ := opened(t, config(t, 97))
	other := testOtherNode(t, n.cfg.Mesh)
	p := mesh.Put{Evidence: other.self.EvidenceSnapshot(), Records: []obj{other.own("wwap.listing").Obj}}
	mesh.OfferTestHook = func(_ string, _ []byte, changing bool) {
		if !changing {
			panic("marked")
		}
	}
	_, err := n.server.answerPut(httptest.NewRecorder(), foreignPutRequest(t, p))
	mesh.OfferTestHook = nil
	if err != nil {
		t.Fatal(err)
	}
	n.Close()
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines before=%d after Close=%d", before, after)
	}
}
