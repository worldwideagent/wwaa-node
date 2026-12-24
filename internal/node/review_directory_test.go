package node

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/dirset"
	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

type reviewRoundTripFunc func(*http.Request) (*http.Response, error)

func (f reviewRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reviewHTTPJSON(body obj) reviewRoundTripFunc {
	return func(r *http.Request) (*http.Response, error) {
		b, err := wwap.Canonical(body)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(b)),
			Request:    r,
		}, nil
	}
}

func reviewExecWithoutPanic(n *running, ctx context.Context, rp rankedDirPeer, sess *dirPeerSession, step dirset.ReconcileStep) (err error, recovered any) {
	defer func() { recovered = recover() }()
	err = n.execReconcileStep(ctx, rp, sess, step, dirPinnedReserve)
	return err, nil
}

func TestReviewMalformedReconcileReplyReturnsError(t *testing.T) {
	for _, kind := range []string{"open", "children"} {
		t.Run(kind, func(t *testing.T) {
			n := start(t, dirConfig(t, 60, true))
			defer func() { n.Close(); <-n.end }()
			<-n.ready
			now := n.clock.Now().UTC().Truncate(time.Second)
			if kind == "children" {
				for i := range 17 {
					body := fmt.Appendf(nil, `{"issuer":"alice","listing_id":"item-%d","rev":%d,"withdrawn":false}`, i, now.Unix())
					_, _ = n.dir.set.Put(dirset.Record{
						Slot:      dirset.Slot{Issuer: "alice", ListingID: fmt.Sprintf("item-%d", i)},
						Revision:  uint64(now.Unix()),
						Name:      dirset.RawDigest(body),
						Topics:    []string{"/example/test"},
						IssuedAt:  now,
						ExpiresAt: now.Add(time.Hour),
						Body:      body,
					})
				}
			}
			rec, err := dirset.NewReconciler(n.dir.set, false)
			if err != nil {
				t.Fatal(err)
			}
			snap := dirset.RawDigest([]byte("snapshot-" + kind))
			step := dirset.ReconcileStep{Kind: dirset.StepOpenSnapshot, Region: dirset.WholeSpace, Limit: 16}
			items := []any{}
			children := []any(nil)
			if kind == "open" {
				items = []any{obj{"name": int64(1)}}
			} else {
				if err := rec.ApplyOpenSnapshot(snap, now.Add(dirset.HeadLifetime), 17, dirset.RawDigest([]byte("root")), nil); err != nil {
					t.Fatal(err)
				}
				step, err = rec.NextStep(now, 16)
				if err != nil || step.Kind != dirset.StepProbeChildren {
					t.Fatalf("setup step=%v err=%v", step.Kind, err)
				}
				children = make([]any, 16)
				for i := range children {
					children[i] = obj{"region": "/0", "count": "0", "root": dirset.EmptyRoot.String()}
				}
				children[0] = obj{"region": int64(1), "count": "0", "root": dirset.EmptyRoot.String()}
			}
			ext := obj{
				"snapshot": snap.String(), "region": "/0", "count": strconv.Itoa(len(items)),
				"root": dirset.EmptyRoot.String(), "cursor": "0", "expires_at": wwap.FormatInstant(now.Add(dirset.HeadLifetime)),
			}
			if kind == "children" {
				ext["count"] = "17"
				ext["root"] = dirset.RawDigest([]byte("root")).String()
				ext["children"] = children
			}
			response := obj{"record": obj{
				"issuer": "peer", "items": items, "more": false,
				"extensions": obj{extReconcile: ext},
			}, "with": []any{}, "evidence": emptyEvidence()}
			base := httpsAddress(n.cfg.Listen)
			n.client.mu.Lock()
			n.client.pool[base+" "] = &pooled{c: &http.Client{Transport: reviewHTTPJSON(response)}}
			n.client.mu.Unlock()
			peer := mesh.Peer{ID: "peer", At: []mesh.Address{{Binding: "https", Address: base}}}
			ctx, cancel := context.WithTimeout(withPurpose(context.Background(), purpose{load: newLoad(65536)}), time.Second)
			defer cancel()
			err, recovered := reviewExecWithoutPanic(n, ctx, rankedDirPeer{peer: peer, pinned: true, known: true}, &dirPeerSession{peer: peer, reconciler: rec}, step)
			if recovered != nil {
				t.Fatalf("malformed peer reply panicked: %v", recovered)
			}
			if err == nil {
				t.Fatal("malformed peer reply was accepted")
			}
		})
	}
}

func TestReviewCloseWaitsForBlockedHeadExchange(t *testing.T) {
	n := start(t, dirConfig(t, 61, true))
	<-n.ready
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	transport := reviewRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		once.Do(func() { close(started) })
		<-release
		return nil, io.EOF
	})
	base := httpsAddress(n.cfg.Listen)
	n.client.mu.Lock()
	n.client.pool[base+" "] = &pooled{c: &http.Client{Transport: transport}}
	n.client.mu.Unlock()
	peer := mesh.Peer{ID: "peer", At: []mesh.Address{{Binding: "https", Address: base}}}
	callDone := make(chan struct{})
	go func() {
		_, _ = n.DirectoryExchangeHeads(context.Background(), peer)
		close(callDone)
	}()
	<-started
	closeDone := make(chan struct{})
	go func() {
		n.Close()
		close(closeDone)
	}()
	returnedEarly := false
	select {
	case <-closeDone:
		returnedEarly = true
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	<-callDone
	<-closeDone
	<-n.end
	if returnedEarly {
		t.Fatal("Close returned while DirectoryExchangeHeads was still blocked in its handler")
	}
}

func reviewPutOneListing(t *testing.T, n *running, label string) (obj, *wwap.Record, []byte) {
	t.Helper()
	li := newTestListingIssuer(t, label, n.clock.Now())
	recObj, rec := li.signListing(t, "item", "/example/test", n.clock.Now(), 0, false)
	n.mu.Lock()
	results := n.hold.Offer(mesh.Put{Records: []obj{recObj}, Evidence: li.ev}, "group-a", n.clock.Now())
	n.dirSyncLocked(n.clock.Now())
	n.mu.Unlock()
	if len(results) != 1 || results[0].Status != "kept" {
		t.Fatalf("listing setup: %+v", results)
	}
	raw, err := wwap.Canonical(recObj)
	if err != nil {
		t.Fatal(err)
	}
	return recObj, rec, raw
}

func reviewReconcileRequest(t *testing.T, n *running, bytesWanted int64, names []string) []byte {
	t.Helper()
	ext := obj{"region": "/0", "cursor": "0"}
	if names != nil {
		a := make([]any, len(names))
		for i, name := range names {
			a[i] = name
		}
		ext["names"] = a
	}
	rec := obj{
		"type": "wwap.find", "version": int64(1), "issuer": nil, "audience": nil,
		"mesh": n.cfg.Mesh, "region": "/0", "types": []any{"wwap.listing"},
		"after": nil, "limit": int64(16), "bytes": bytesWanted, "wait": int64(0),
		"sign": false, "nonce": hexRandom(16), "issued_at": wwap.FormatInstant(n.clock.Now()),
		"extensions": obj{extReconcile: ext}, "critical_extensions": []any{extReconcile},
	}
	body, err := wwap.Canonical(obj{"record": rec, "evidence": emptyEvidence()})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestReviewReconcileFoundReportsRecordSize(t *testing.T) {
	n := start(t, dirConfig(t, 62, true))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	_, _, raw := reviewPutOneListing(t, n, "size")
	body := reviewReconcileRequest(t, n, 0, nil)
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:40000"
	reply, err := n.server.answerReconcileFind(r, body, "127.0.0.1", "group-a")
	if err != nil {
		t.Fatal(err)
	}
	found := reply["record"].(obj)
	items := found["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items=%v", items)
	}
	size := items[0].(obj)["size"]
	if size != strconv.Itoa(len(raw)) {
		t.Fatalf("MSH-019 item size=%v, want %d canonical bytes", size, len(raw))
	}
}

func TestReviewFetchWithZeroBytesReturnsNoRecords(t *testing.T) {
	n := start(t, dirConfig(t, 63, true))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	_, rec, _ := reviewPutOneListing(t, n, "zero-bytes")
	body := reviewReconcileRequest(t, n, 0, []string{rec.Digest()})
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:40000"
	reply, err := n.server.answerReconcileFind(r, body, "127.0.0.1", "group-a")
	if err != nil {
		t.Fatal(err)
	}
	if with := reply["with"].([]any); len(with) != 0 {
		t.Fatalf("bytes=0 returned %d records; MSH-022 requires none", len(with))
	}
}

func TestReviewDirectoryImplementsFilter(t *testing.T) {
	n := start(t, dirConfig(t, 64, true))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	li := newTestListingIssuer(t, "filter", n.clock.Now())
	answer, _ := li.signListing(t, "answer", "/example/test", n.clock.Now(), 0, false)
	question, _ := li.signListing(t, "question", "/example/test", n.clock.Now(), 1, false)
	question["kind"] = "question"
	delete(question, "signatures")
	questionRecord, err := li.work.signed(question)
	if err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	results := n.hold.Offer(mesh.Put{Records: []obj{answer, questionRecord.Obj}, Evidence: li.ev}, "group-a", n.clock.Now())
	n.mu.Unlock()
	for i, result := range results {
		if result.Status != "kept" {
			t.Fatalf("listing %d setup: %+v", i, result)
		}
	}
	rec := obj{
		"type": "wwap.find", "version": int64(1), "issuer": nil, "audience": nil,
		"mesh": n.cfg.Mesh, "region": "/0", "types": []any{"wwap.listing"},
		"after": nil, "limit": int64(16), "bytes": int64(dirset.MaxBytesPerTurn), "wait": int64(0),
		"sign": false, "nonce": hexRandom(16), "issued_at": wwap.FormatInstant(n.clock.Now()),
		"extensions":          obj{"filter/1": obj{"kinds": []any{"answer"}}},
		"critical_extensions": []any{"filter/1"},
	}
	body, err := wwap.Canonical(obj{"record": rec, "evidence": emptyEvidence()})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:40000"
	w := httptest.NewRecorder()
	reply, err := n.server.answerFind(w, r)
	if err != nil {
		t.Fatalf("directory rejected mandatory MSH-040 filter/1: %v", err)
	}
	with := reply["with"].([]any)
	if len(with) == 0 {
		t.Fatal("filter/1 returned no matching listing")
	}
	for _, item := range with {
		if item.(obj)["kind"] != "answer" {
			t.Fatalf("filter/1 returned a non-matching record: %v", item)
		}
	}
}

func TestReviewDirectoryRetainsPerIssuerCap(t *testing.T) {
	n := start(t, dirConfig(t, 66, true))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	li := newTestListingIssuer(t, "issuer-cap", n.clock.Now())
	var seventeenthDigest string
	for i := range 17 {
		rec, parsed := li.signListing(t, fmt.Sprintf("item-%d", i), "/example/test", n.clock.Now(), int64(i), false)
		n.mu.Lock()
		results := n.hold.Offer(mesh.Put{Records: []obj{rec}, Evidence: li.ev}, "group-a", n.clock.Now())
		n.mu.Unlock()
		if i < 16 && results[0].Status != "kept" {
			t.Fatalf("listing %d within the per-issuer cap: %+v", i, results[0])
		}
		if i == 16 {
			seventeenthDigest = parsed.Digest()
		}
	}
	// Under MSH-039, a listing has both its issuer id key (cap 1,024) and topic key (cap 16/issuer).
	// Offer keeps the 17th under the id key (as on a non-directory node), but the topic key
	// MUST retain the 16-per-issuer cap.
	topicListed, _ := n.localAnswer(mesh.KeyOf("topic", "/example/test"), []string{"wwap.listing"})
	if len(topicListed) != 16 {
		t.Fatalf("directory bypassed MSH-039's 16-per-issuer cap under topic: got %d listed, want 16", len(topicListed))
	}
	for _, r := range topicListed {
		if r.Digest() == seventeenthDigest {
			t.Fatalf("17th same-issuer listing was listed under /example/test")
		}
	}
	// A listing from a second issuer under the same topic MUST be listed (17th topic slot).
	li2 := newTestListingIssuer(t, "issuer-cap-2", n.clock.Now())
	rec2, _ := li2.signListing(t, "other-0", "/example/test", n.clock.Now(), 0, false)
	n.mu.Lock()
	res2 := n.hold.Offer(mesh.Put{Records: []obj{rec2}, Evidence: li2.ev}, "group-b", n.clock.Now())
	n.mu.Unlock()
	if res2[0].Status != "kept" {
		t.Fatalf("second issuer listing refused: %+v", res2[0])
	}
	topicListed, _ = n.localAnswer(mesh.KeyOf("topic", "/example/test"), []string{"wwap.listing"})
	if len(topicListed) != 17 {
		t.Fatalf("expected 17 listings across 2 issuers under topic, got %d", len(topicListed))
	}
}

func TestReviewReconcileNextBindsQuestion(t *testing.T) {
	n := start(t, dirConfig(t, 65, true))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	body := reviewReconcileRequest(t, n, 0, nil)
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", strings.NewReader(string(body)))
	r.RemoteAddr = "127.0.0.1:40000"
	reply, err := n.server.answerReconcileFind(r, body, "127.0.0.1", "group-a")
	if err != nil {
		t.Fatal(err)
	}
	found := reply["record"].(obj)
	canonical, err := wwap.Canonical([]any{n.cfg.Mesh, "/0", []any{"wwap.listing"}, nil})
	if err != nil {
		t.Fatal(err)
	}
	wantSuffix := strings.TrimPrefix(wwap.RawDigest(canonical), wwap.DigestName+":")[:16]
	if next := found["next"]; !strings.HasSuffix(next.(string), "."+wantSuffix) {
		t.Fatalf("next=%v does not bind the question; want suffix .%s", next, wantSuffix)
	}
}
