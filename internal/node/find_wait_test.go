package node

import (
	"bytes"
	"crypto/sha3"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func nodeConfig(t *testing.T, name string) Config {
	t.Helper()
	return Config{
		Name:   name,
		Mesh:   "wwapmesh-test",
		Dir:    t.TempDir(),
		Listen: "127.0.0.1:7000",
		Suite:  "ml-dsa-65",
		Seed:   sha3.SumSHAKE256([]byte(t.Name()+" "+name), 32),
		Speed:  20,
		Rate:   1000,
		Hedge:  200,
		Final:  true,
	}
}

func postFind(t *testing.T, s *server, body obj) (int, obj) {
	t.Helper()
	raw, err := wwap.Canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://127.0.0.1/wwap/v1/mesh/find", bytes.NewReader(raw))
	req.RemoteAddr = "192.0.2.1:44321"
	rec := httptest.NewRecorder()
	s.find(rec, req)
	var out obj
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("status %d, body %q: %v", rec.Code, rec.Body.String(), err)
	}
	return rec.Code, out
}

// TestSignedFindWithWaitCountsNonceOnce checks MSH-018 and WIR-038: a signed question
// with wait > 0 wakes up and re-queries without failing NOT_CURRENT on its own nonce,
// while a second request with the same nonce is refused with NOT_CURRENT and provider_time.
func TestSignedFindWithWaitCountsNonceOnce(t *testing.T) {
	t.Parallel()
	holder, _ := opened(t, nodeConfig(t, "holder"))
	asker, _ := opened(t, nodeConfig(t, "asker"))
	if err := asker.signRecords(); err != nil {
		t.Fatal(err)
	}

	makeSignedFind := func(region string, types []any, wait int64, nonce string) obj {
		q, err := asker.self.signWork(obj{
			"type": "wwap.find", "version": int64(1),
			"issuer": asker.self.ID, "audience": holder.self.ID,
			"mesh": holder.cfg.Mesh, "region": region, "types": types,
			"after": nil, "limit": int64(10), "bytes": int64(262144),
			"wait": wait, "sign": false,
			"nonce": nonce, "issued_at": wwap.FormatInstant(holder.clock.Now()),
		})
		if err != nil {
			t.Fatal(err)
		}
		return obj{"record": q.Obj, "evidence": asker.self.Evidence}
	}

	// 1. Wait wakes up when a matching listing arrives.
	topicKey := mesh.OfKey(mesh.KeyOf("topic", "/lab/wait")).String()
	bodyWake := makeSignedFind(topicKey, []any{"wwap.listing"}, 5, "wait-wake-1")

	type reply struct {
		status int
		body   obj
	}
	done := make(chan reply, 1)
	go func() {
		status, out := postFind(t, holder.server, bodyWake)
		done <- reply{status, out}
	}()

	// Wait briefly until the question enters the wait state, then deliver a listing.
	eventually(t, "signed wait enters server.waits", 2*time.Second, func() bool {
		holder.server.mu.Lock()
		defer holder.server.mu.Unlock()
		return holder.server.total > 0
	})
	rec, err := asker.signSlot(asker.listing("one", "/lab/wait", "hello"), true)
	if err != nil {
		t.Fatal(err)
	}
	holder.mu.Lock()
	now := holder.clock.Now()
	res := holder.hold.Offer(mesh.Put{Evidence: asker.self.Evidence, Records: []obj{rec.Obj}}, "192.0.0.0/16", now)
	if len(res) != 1 || res[0].Status != "kept" {
		holder.mu.Unlock()
		t.Fatalf("offer listing: %+v", res)
	}
	holder.arrivedLocked(rec, "192.0.0.0/16", now)
	holder.mu.Unlock()

	got := <-done
	if got.status != http.StatusOK {
		t.Fatalf("signed find with wait after arrival: status %d, body %v", got.status, got.body)
	}
	items, _ := got.body["record"].(obj)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("got %d items after wake-up, want 1", len(items))
	}

	// 2. Replaying the same signed question must fail with NOT_CURRENT and provider_time.
	status, prob := postFind(t, holder.server, bodyWake)
	if status == http.StatusOK || prob["code"] != wwap.NotCurrent {
		t.Fatalf("replayed signed find: status %d, body %v", status, prob)
	}
	if prob["provider_time"] == nil {
		t.Fatalf("replayed signed find lacks provider_time: %v", prob)
	}

	// 3. A signed question with wait > 0 that times out with no arrival still succeeds.
	bodyTimeout := makeSignedFind(mesh.OfKey(mesh.KeyOf("topic", "/lab/empty")).String(), []any{"wwap.listing"}, 1, "wait-timeout-1")
	status, out := postFind(t, holder.server, bodyTimeout)
	if status != http.StatusOK {
		t.Fatalf("signed find with wait timeout: status %d, body %v", status, out)
	}
	if items, _ := out["record"].(obj)["items"].([]any); len(items) != 0 {
		t.Fatalf("timeout returned %d items, want 0", len(items))
	}
}
