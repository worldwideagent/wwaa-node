package node

import (
	"net/http"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

func copyPeer(t *testing.T, id int) *still {
	t.Helper()
	cfg := config(t, id)
	cfg.Final, cfg.Speed = true, 1 // All participants use the same clock rate.
	return quietly(t, cfg).goes()
}

// Another contact can list records already received from somebody else.
// Start again without cursors, while keeping the verified records.
func TestCopyRecognisesKnownPages(t *testing.T) {
	a, b, c := copyPeer(t, 1), copyPeer(t, 2), copyPeer(t, 3)
	b.meets(t, c)
	a.meets(t, b)
	visit := func() int64 {
		t.Helper()
		b.forget()
		delete(a.copies, b.self.ID)
		ctx, load := limitedTo(262144)
		a.actCopy(ctx, b.self.ID)
		if len(b.bodies("find")) == 0 || !a.copies[b.self.ID].Whole {
			t.Fatalf("copy incomplete after %s", sized(load))
		}
		t.Logf("finds %d gets %d (%s)", len(b.bodies("find")), len(b.bodies("get")), sized(load))
		return load.bytes.Load()
	}
	first := visit()
	if !a.has(c.record("wwap.node").rec.Digest()) {
		t.Fatal("did not learn the third node")
	}
	repeat := visit()
	if repeat >= first || len(b.bodies("get")) != 0 {
		t.Fatalf("fetched known records again: first %d repeat %d", first, repeat)
	}
	for _, q := range b.bodies("find") {
		if q["record"].(obj)["bytes"].(float64) != 0 {
			t.Fatal("asked for bytes on a known page")
		}
	}
	d := copyPeer(t, 4)
	b.meets(t, d)
	visit()
	if !a.has(d.record("wwap.node").rec.Digest()) {
		t.Fatal("skipped the new record among known ones")
	}
}

// A page of names says where the records are. It does not prove we have them.
func TestCopyKeepsCursorUntilRecordsArrive(t *testing.T) {
	a, b := copyPeer(t, 1), copyPeer(t, 2)
	a.meets(t, b)
	copyOnce := func() {
		ctx, _ := limitedTo(262144)
		a.actCopy(ctx, b.self.ID)
	}
	copyOnce()
	before := a.copies[b.self.ID].After
	a.copies[b.self.ID].Waits = mesh.Waits{} // ordinary copy due again
	c := copyPeer(t, 3)
	b.meets(t, c)
	name := c.record("wwap.node").rec.Digest()
	b.forget()
	b.mu.Lock()
	b.say = func(w http.ResponseWriter, r *http.Request) bool {
		queries := b.bodies("find")
		if len(queries) == 0 || queries[len(queries)-1]["record"].(obj)["bytes"] == float64(0) {
			return false
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"busy","status":429,"code":"BUSY","retry_after_seconds":100}`))
		return true
	}
	b.mu.Unlock()
	copyOnce()
	queries := b.bodies("find")
	if len(queries) < 2 || a.has(name) {
		t.Fatalf("expected a page of names followed by a busy reply, %d queries, already held %t", len(queries), a.has(name))
	}
	page, retry := queries[len(queries)-2]["record"].(obj), queries[len(queries)-1]["record"].(obj)
	if page["bytes"] != float64(0) || retry["bytes"] == float64(0) || page["after"] != retry["after"] {
		t.Fatal("did not ask for records at the same cursor")
	}
	if p := a.copies[b.self.ID]; p.After[p.Step] != before[p.Step] {
		t.Fatal("advanced past a page of names without its records")
	}
	b.mu.Lock()
	b.say = nil
	b.mu.Unlock()
	// An incoming connection makes this peer available again under MSH-028.
	if _, code := post(t, b, a, "find", obj{"record": must(b.findRecord(question{limit: 1})).Obj, "evidence": emptyEvidence()}); code != "" {
		t.Fatal(code)
	}
	copyOnce()
	if !a.has(name) {
		t.Fatal("missed a record after retrying a busy peer")
	}
}
