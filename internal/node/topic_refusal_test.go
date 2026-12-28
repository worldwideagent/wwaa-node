package node

import (
	"strings"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// A full store can refuse a larger replacement even though the live search
// has verified it. This must be distinguishable from a saved withdrawal.
func TestTopicWithdrawalWhenStoreFull(t *testing.T) {
	const topic = "/lab/ride"
	publisher, _ := opened(t, config(t, 1))
	cache := quietly(t, config(t, 2)).goes()
	cfg := config(t, 3)
	reader := quietly(t, cfg).goes()
	reader.meets(t, cache)
	cache.forget()

	sign := func(title string, gone bool) []byte {
		t.Helper()
		o := publisher.listing("ride", topic, title)
		o["withdrawn"] = gone
		r, err := publisher.self.Slot(o, publisher.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		b, err := wwap.Canonical(obj{"record": r.Obj, "evidence": publisher.self.EvidenceSnapshot()})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	put := func(n *Node, b []byte) obj {
		t.Helper()
		results, err := n.PutBytes(b)
		if err != nil || len(results) != 1 {
			t.Fatalf("put: %v %v", results, err)
		}
		return results[0].(obj)
	}
	first := put(reader.Node, sign("ride", false))
	gone := sign("ride withdrawn by the driver", true)
	withdrawal := put(cache.Node, gone)
	if first["status"] != "kept" || withdrawal["status"] != "kept" {
		t.Fatalf("seeding: %v %v", first, withdrawal)
	}
	// Shrink the reader's budget after seeding. Replacements that grow
	// still need space, including those using the withdrawal reserve.
	reader.Node.mu.Lock()
	reader.hold.Limits.Bytes = 1
	reader.Node.mu.Unlock()
	find := func(n *Node) obj {
		t.Helper()
		got, err := n.FindTopic(t.Context(), topic)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	reader.running.Store(true)
	live := find(reader.Node)
	reader.running.Store(false)
	if len(cache.bodies("find")) == 0 || len(live["items"].([]any)) != 0 ||
		!reader.has(first["name"].(string)) || reader.has(withdrawal["name"].(string)) {
		t.Fatalf("expected an unsaved withdrawal from the cache: %v", live)
	}
	if r := put(reader.Node, gone); r["code"] != wwap.Busy {
		t.Fatalf("expected a real storage refusal: %v", r)
	}
	if live["incomplete"] != true || !strings.Contains(live["report"].(string), "not saved") ||
		!strings.Contains(live["report"].(string), "not found by") {
		t.Errorf("lookup did not disclose the failed update: %v", live)
	}
	checkCached := func(n *Node) {
		t.Helper()
		got := find(n)
		items := got["items"].([]any)
		if len(items) != 1 || items[0].(obj)["digest"] != first["name"] ||
			got["incomplete"] != false || !strings.Contains(got["report"].(string), "stale") {
			t.Errorf("cached offer without a freshness warning: %v", got)
		}
	}
	checkCached(reader.Node)
	reader.Close()
	reopened, _ := opened(t, cfg)
	checkCached(reopened)
	if r := put(reopened, gone); r["status"] != "kept" {
		t.Fatalf("retry with space: %v", r)
	}
	if got := find(reopened); len(got["items"].([]any)) != 0 || got["report"] != "no answer" || got["incomplete"] != false {
		t.Fatalf("after a successful retry: %v", got)
	}
}
