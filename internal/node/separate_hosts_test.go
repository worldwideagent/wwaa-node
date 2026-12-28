package node

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Run only on the isolated test link described in CONTRIBUTING.md. Each
// participant has a different store and an independent network stack.
func TestSeparateHosts(t *testing.T) {
	role := os.Getenv("WWAA_HOST")
	if role == "" {
		t.Skip("requires the separate-host lab")
	}
	dir := os.Getenv("WWAA_FIXTURES")
	if dir == "" {
		t.Fatal("set WWAA_FIXTURES to the fixture directory")
	}
	const topic = "/lab/preview"
	if role == "publish" {
		cfg := config(t, 9)
		cfg.Speed = 1
		n, _ := opened(t, cfg)
		for _, name := range []string{"offer", "withdrawal"} {
			m := n.listing("demo", topic, "Offline preview")
			m["withdrawn"] = name == "withdrawal"
			r, err := n.self.Slot(m, n.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			b, err := wwap.Canonical(obj{"record": r.Obj, "evidence": n.self.EvidenceSnapshot()})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, name+".json"), b, 0600); err != nil {
				t.Fatal(err)
			}
			t.Log(name, r.Digest())
		}
		return
	}
	peers := []string{"192.0.2.1:8443", "192.0.2.2:8443"}
	if role != "1" && role != "2" && role != "3" {
		t.Fatal("unknown lab role")
	}
	cfg := config(t, int(role[0]-'0'))
	cfg.Speed = 1
	cfg.Listen = "192.0.2." + role + ":8443"
	if role == "3" {
		cfg.Peers = peers
	}
	n := quietly(t, cfg).goes()
	name := "offer"
	if role == "2" {
		name = "withdrawal"
	}
	wire, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := n.PutBytes(wire)
	if err != nil || len(res) != 1 || res[0].(obj)["status"] != "kept" {
		t.Fatalf("seed %s: %v %v", name, res, err)
	}
	original := res[0].(obj)["name"]
	t.Log("held", name, original)
	if role != "3" {
		// Proving a contact and asking it for a listing are distinct messages.
		want := 1
		if role == "1" {
			want = 2
		} // the old cache sees both sides of the partition
		eventually(t, "topic queries from the reader", 55*time.Second, func() bool {
			seen := 0
			for _, request := range n.bodies("find") {
				record, _ := request["record"].(obj)
				if wants, ok := record["types"].([]any); ok {
					for _, typ := range wants {
						if typ == "wwap.listing" {
							seen++
							break
						}
					}
				}
			}
			return seen >= want
		})
		time.Sleep(2 * time.Second) // allow the last response to finish
		return
	}
	find := func(reader *Node, online bool) obj {
		reader.running.Store(online)
		defer reader.running.Store(false)
		page, err := reader.FindTopic(t.Context(), topic)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	if err = n.proveHand(t.Context(), peers[0]); err != nil {
		t.Fatal("stale peer:", err)
	}
	first := find(n.Node, true)
	items := first["items"].([]any)
	if len(items) != 1 || items[0].(obj)["digest"] != original || first["nodes_asked"] == 0 {
		t.Fatalf("before healing: %v", first)
	}
	t.Log("partitioned view contained the old offer")
	time.Sleep(400 * time.Millisecond) // let the lab reconnect the second link
	if err = n.proveHand(t.Context(), peers[1]); err != nil {
		t.Fatal("updated peer:", err)
	}
	start := time.Now()
	second := find(n.Node, true)
	t.Log("healed search", time.Since(start), second)
	if len(second["items"].([]any)) != 0 || second["incomplete"] == true || second["nodes_asked"] != 2 {
		t.Fatalf("after healing: %v", second)
	}
	n.Close()
	reopened, _ := opened(t, cfg)
	if view := find(reopened, false); len(view["items"].([]any)) != 0 {
		t.Fatal("reappeared offline after restart", view)
	}
	replay, err := reopened.PutBytes(wire)
	if err != nil || len(replay) != 1 || replay[0].(obj)["code"] != wwap.NotCurrent || replay[0].(obj)["known"] == nil {
		t.Fatal("stale replay", replay, err)
	}
	t.Log("known withdrawal after offline restart", replay[0].(obj)["known"])
}
