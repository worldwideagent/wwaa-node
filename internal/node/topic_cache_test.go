package node

import (
	"context"
	"net/http"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// A local offer can be out of date. If a caller stops while another node
// is answering, report that we could not finish checking the topic.
func TestTopicInterruptedWithLocalCopy(t *testing.T) {
	reader := quietly(t, config(t, 1)).goes()
	peer := quietly(t, config(t, 2)).goes()
	reader.meets(t, peer)
	peer.forget()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	peer.mu.Lock()
	peer.say = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/wwap/v1/mesh/find" {
			return false
		}
		cancel()
		<-release
		return true
	}
	peer.mu.Unlock()
	reader.running.Store(true)
	result, err := reader.FindTopic(ctx, labTopic+reader.cfg.Name)
	reader.running.Store(false)
	if err != nil || len(peer.bodies("find")) != 1 || len(result["items"].([]any)) != 1 {
		t.Fatalf("expected one question and the local copy, got %v, %v", result, err)
	}
	if result["incomplete"] != true {
		t.Fatal("the local copy was returned as a complete search")
	}
}

// A withdrawal learned from a search must outlive that search (MSH-006/007).
// No timer runs. The publisher never joins, and only one cache gets the update.
func TestTopicWithdrawalFromSearchSurvivesOffline(t *testing.T) {
	const topic = "/lab/ride"
	publisher, _ := opened(t, config(t, 1))
	stale := quietly(t, config(t, 2)).goes()
	fresh := quietly(t, config(t, 3)).goes()
	cfg := config(t, 4)
	reader := quietly(t, cfg).goes()
	reader.meets(t, stale, fresh)
	stale.forget()
	fresh.forget()

	sign := func(id string, withdrawn bool) []byte {
		t.Helper()
		o := publisher.listing(id, topic, id)
		o["withdrawn"] = withdrawn
		r, err := publisher.self.Slot(o, publisher.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		body, err := wwap.Canonical(obj{"record": r.Obj, "evidence": publisher.self.EvidenceSnapshot()})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	put := func(n *still, body []byte) string {
		t.Helper()
		results, err := n.PutBytes(body)
		if err != nil || len(results) != 1 || results[0].(obj)["status"] != "kept" {
			t.Fatalf("put: %v, %v", results, err)
		}
		return results[0].(obj)["name"].(string)
	}
	offer := sign("ride", false)
	original := put(reader, offer)
	put(stale, offer)
	other := put(stale, sign("taxi", false))
	withdrawal := put(fresh, sign("ride", true))

	find := func(n *Node) obj {
		t.Helper()
		result, err := n.FindTopic(t.Context(), topic)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	only := func(result obj, digest string) bool {
		items := result["items"].([]any)
		return len(items) == 1 && items[0].(obj)["digest"] == digest
	}
	if got := find(reader.Node); !only(got, original) {
		t.Fatalf("missing original local listing: %v", got)
	}
	reader.running.Store(true) // Enable network lookups without background replication.
	got := find(reader.Node)
	reader.running.Store(false)
	if len(stale.bodies("find")) == 0 || len(fresh.bodies("find")) == 0 ||
		got["incomplete"] == true || !only(got, other) {
		t.Fatalf("lookup through both caches: %v", got)
	}
	if reader.has(other) {
		t.Error("search cached an unrelated listing")
	}
	if got := find(reader.Node); len(got["items"].([]any)) != 0 {
		t.Errorf("old listing returned offline: %v", got)
	}
	reader.Close()
	reopened, _ := opened(t, cfg)
	if got := find(reopened); len(got["items"].([]any)) != 0 {
		t.Errorf("old listing returned after restart: %v", got)
	}
	results, err := reopened.PutBytes(offer)
	if err != nil || len(results) != 1 || results[0].(obj)["code"] != wwap.NotCurrent || results[0].(obj)["known"] != withdrawal {
		t.Errorf("replayed listing did not identify the newer withdrawal: %v, %v", results, err)
	}
}
