package node

import (
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestRelayEntriesInANodeRecord(t *testing.T) {
	a, b, c := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes(), quietly(t, config(t, 3)).goes()
	a.meets(t, b)
	b.clock.offset.Store(60_000)
	build := func(more obj) (*wwap.Record, error) {
		old := b.own("wwap.node").Obj
		o := obj{}
		for _, k := range []string{"type", "mesh", "at", "region", "listed", "roles", "profiles", "log_days", "place", "withdrawn"} {
			o[k] = old[k]
		}
		for k, v := range more {
			o[k] = v
		}
		return b.self.Slot(o, b.clock.Now())
	}
	pin := wwap.RawDigest([]byte("key of a relay"))
	at := append([]any{}, b.own("wwap.node").Obj["at"].([]any)...)
	at = append(at, obj{"binding": "urn:wwap:relay:1", "address": "https://192.0.2.7:8443", "pins": []any{pin}})
	rec, err := build(obj{"at": at, "roles": []any{"urn:wwap:relay:1"}, "critical_extensions": []any{},
		"extensions": obj{"urn:wwap:relay-pins:1": []any{obj{"address": "https://192.0.2.7:8443", "pins": []any{pin}}}}})
	if err != nil {
		t.Fatalf("node record with a relay: %v", err)
	}
	if err := b.keepOwn(rec, true); err != nil {
		t.Fatal(err)
	}
	c.meets(t, b) // the old node still reaches it at its direct address
	a.Node.mu.Lock()
	res := a.hold.Offer(mesh.Put{Evidence: b.self.Evidence, Records: []obj{rec.Obj}}, "192.0.0.0/16", a.clock.Now())
	a.Node.mu.Unlock()
	if len(res) != 1 || res[0].Status != "kept" {
		t.Fatalf("%+v", res)
	}
	key := mesh.OfKey(mesh.KeyOf("id", b.self.ID))
	got, err := c.askAt(t.Context(), a.peer().At[0], nil, a.self.ID, question{region: &key, types: []string{"wwap.node"}, limit: 16, bytes: 262144}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got.Records {
		if r.Digest() == rec.Digest() {
			t.Logf("a third node reads it back from an old one with the same digest: %v", r.Map("extensions"))
			return
		}
	}
	t.Fatalf("not returned: %d records", len(got.Records))
}
