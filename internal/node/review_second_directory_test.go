package node

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/dirset"
	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

type reviewSecondIdentity struct {
	id   string
	work *signer
	ev   obj
}

func newReviewSecondIdentity(t *testing.T, now time.Time, lifetime time.Duration, purposes ...any) reviewSecondIdentity {
	t.Helper()
	seed := sha3.SumSHAKE256([]byte(t.Name()), 32)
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
		"type": "wwap.delegation", "version": int64(1), "delegation_id": "review-second",
		"identity": idr.Digest(), "identity_sequence": "0", "key": work.key(),
		"purposes": purposes, "limits": []any{},
		"not_before": wwap.FormatInstant(now.Add(-time.Hour)), "expires_at": wwap.FormatInstant(now.Add(lifetime)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return reviewSecondIdentity{id: idr.Digest(), work: work, ev: obj{
		"identity_records": []any{idr.Obj}, "delegations": []any{del.Obj}, "revocations": []any{},
	}}
}

func TestReviewSecondReconcileListEnclosesRecords(t *testing.T) {
	n := start(t, dirConfig(t, 90, true))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	_, rec, _ := reviewPutOneListing(t, n, "enclose")
	body := reviewReconcileRequest(t, n, dirset.MaxBytesPerTurn, nil)
	r := httptest.NewRequest(http.MethodPost, "/wwap/v1/mesh/find", bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:40000"
	reply, err := n.server.answerReconcileFind(r, body, "127.0.0.1", "group-a")
	if err != nil {
		t.Fatal(err)
	}
	with := reply["with"].([]any)
	if len(with) != 1 {
		t.Fatalf("bytes=%d returned %d records, want the listed record", dirset.MaxBytesPerTurn, len(with))
	}
	name, err := wwap.RecordDigest(with[0].(obj))
	if err != nil || name != rec.Digest() {
		t.Fatalf("enclosed record name=%q, want %q (err=%v)", name, rec.Digest(), err)
	}
}

func TestReviewSecondReconcileRejectsWrongQuery(t *testing.T) {
	n := start(t, dirConfig(t, 91, true))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	now := n.clock.Now().UTC().Truncate(time.Second)
	rec, err := dirset.NewReconciler(n.dir.set, false)
	if err != nil {
		t.Fatal(err)
	}
	snap := dirset.RawDigest([]byte("wrong-query-snapshot"))
	ext := obj{
		"snapshot": snap.String(), "region": "/0", "count": "0",
		"root": dirset.EmptyRoot.String(), "cursor": "0", "expires_at": wwap.FormatInstant(now.Add(dirset.HeadLifetime)),
	}
	response := obj{"record": obj{
		"issuer": "peer", "query": dirset.RawDigest([]byte("another question")).String(), "items": []any{}, "more": false,
		"extensions": obj{extReconcile: ext},
	}, "with": []any{}, "evidence": emptyEvidence()}
	base := httpsAddress(n.cfg.Listen)
	n.client.mu.Lock()
	n.client.pool[base+" "] = &pooled{c: &http.Client{Transport: reviewHTTPJSON(response)}}
	n.client.mu.Unlock()
	peer := mesh.Peer{ID: "peer", At: []mesh.Address{{Binding: "https", Address: base}}}
	ctx, cancel := context.WithTimeout(withPurpose(context.Background(), purpose{load: newLoad(65536)}), time.Second)
	defer cancel()
	step, err := rec.NextStep(now, 16)
	if err != nil {
		t.Fatal(err)
	}
	err = n.execReconcileStep(ctx, rankedDirPeer{peer: peer, pinned: true, known: true}, &dirPeerSession{peer: peer, reconciler: rec}, step, dirPinnedReserve)
	if !errors.Is(err, dirset.ErrBindingMismatch) {
		t.Fatalf("response to another question was accepted: %v", err)
	}
}

func TestReviewSecondSignedFindRequiresAskRight(t *testing.T) {
	n := start(t, dirConfig(t, 92, true))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	now := n.clock.Now().UTC().Truncate(time.Second)
	li := newReviewSecondIdentity(t, now, 24*time.Hour, "mesh", "offer")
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
	if err := n.dirVerifyWithEvidence(li.id, msg, sigJSON, li.ev); err == nil {
		t.Fatal("mesh-only delegation was allowed to sign wwap.find; want ask purpose")
	}
}

func TestReviewSecondDirectoryDropsRecordWhenHolderDoes(t *testing.T) {
	n := start(t, dirConfig(t, 93, true))
	defer func() { n.Close(); <-n.end }()
	<-n.ready
	now := n.clock.Now().UTC().Truncate(time.Second)
	li := newReviewSecondIdentity(t, now, time.Hour, "mesh", "offer")
	rec, err := li.work.signed(obj{
		"type": "wwap.listing", "version": int64(1), "issuer": li.id,
		"listing_id": "short-right", "revision": strconv.FormatInt(now.Unix(), 10),
		"topics": []any{"/example/test"}, "kind": "answer", "title": "short right",
		"summary": "", "nodes": []any{li.id}, "manifest": nil, "price": nil,
		"payment": []any{}, "availability": "open", "languages": []any{},
		"places": []any{}, "evidence": []any{}, "facts": obj{},
		"withdrawn": false, "issued_at": wwap.FormatInstant(now),
		"expires_at": wwap.FormatInstant(now.Add(30 * 24 * time.Hour)),
	})
	if err != nil {
		t.Fatal(err)
	}
	p := mesh.Put{Records: []obj{rec.Obj}, Evidence: li.ev}
	n.mu.Lock()
	results := n.hold.Offer(p, "group-a", now)
	n.mu.Unlock()
	if len(results) != 1 || results[0].Status != "kept" {
		t.Fatalf("listing setup: %+v", results)
	}
	held, _, err := n.server.answerDirectoryPutReceipt(p, results, now)
	if err != nil || held == nil {
		t.Fatalf("receipt setup: held=%v err=%v", held, err)
	}
	name, _ := dirset.ParseDigest(rec.Digest())
	n.mu.Lock()
	_ = n.dirSyncLocked(now)
	n.mu.Unlock()
	if _, ok := n.dir.set.Get(name); !ok {
		t.Fatal("directory did not mirror the new listing")
	}

	n.clock.offset.Add(int64(2 * time.Hour / time.Millisecond))
	later := n.clock.Now()
	n.mu.Lock()
	n.hold.Expire(later)
	_ = n.dirSyncLocked(later)
	n.dir.set.Prune()
	_, holderHas := n.hold.Get(rec.Digest())
	n.mu.Unlock()
	if holderHas {
		t.Fatal("test setup: holder still returns the listing after its signer's right ended")
	}
	if _, directoryHas := n.dir.set.Get(name); directoryHas {
		t.Fatal("directory retains and signs a listing the holder no longer returns")
	}
}
