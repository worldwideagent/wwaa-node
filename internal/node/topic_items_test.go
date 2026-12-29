package node

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// A small directory can list more names than fit with their evidence in
// the first response (MSH-022). None of the publishers needs to be online.
func TestTopicListingsBeyondInlineRecords(t *testing.T) {
	const topic = "/lab/directory"
	directory := quietly(t, config(t, 1)).goes()
	reader := quietly(t, config(t, 2)).goes()
	reader.meets(t, directory)
	directory.forget()
	want := map[string]bool{}
	var last string
	var original []byte
	var author *Node
	for i := range 21 {
		author, _ = opened(t, config(t, 3+i))
		id := fmt.Sprintf("ride-%d", i)
		r, err := author.self.Slot(author.listing(id, topic, id), author.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		body, err := wwap.Canonical(obj{"record": r.Obj, "evidence": author.self.EvidenceSnapshot()})
		if err != nil {
			t.Fatal(err)
		}
		result, err := directory.PutBytes(body)
		if err != nil || len(result) != 1 || result[0].(obj)["status"] != "kept" {
			t.Fatalf("listing %d: %v, %v", i, result, err)
		}
		want[r.Digest()] = true
		last, original = r.Digest(), body
	}
	find := func() obj {
		t.Helper()
		reader.running.Store(true)
		got, err := reader.FindTopic(t.Context(), topic)
		reader.running.Store(false)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := find()
	for _, x := range got["items"].([]any) {
		digest := x.(obj)["digest"].(string)
		if !want[digest] || reader.has(digest) {
			t.Errorf("unexpected, repeated or cached listing %s", digest)
		}
		delete(want, digest)
	}
	if len(want) != 0 || got["incomplete"] != false {
		t.Fatalf("missing %d of 21 listings, incomplete %v, report %v", len(want), got["incomplete"], got["report"])
	}
	if directory.count.Gets.Load() == 0 {
		t.Fatal("expected some listings to require get")
	}

	// The directory can lose a copy between the reply and the get.
	path := "/wwap/v1/mesh/objects/" + strings.Replace(last, ":", "/", 1)
	directory.mu.Lock()
	directory.say = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != path {
			return false
		}
		refuse(w, wwap.Refuse(wwap.NotHeld, "no longer here"))
		return true
	}
	directory.mu.Unlock()
	if partial := find(); len(partial["items"].([]any)) != 20 || partial["incomplete"] != true {
		t.Fatalf("after one missed get: %d listings, incomplete %v", len(partial["items"].([]any)), partial["incomplete"])
	}

	// A later get of a withdrawal must also retire the reader's older copy.
	if _, err := reader.PutBytes(original); err != nil || !reader.has(last) {
		t.Fatalf("could not save the last listing: %v", err)
	}
	gone := author.listing("ride-20", topic, "ride-20")
	gone["withdrawn"] = true
	r, err := author.self.Slot(gone, author.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	body, err := wwap.Canonical(obj{"record": r.Obj, "evidence": author.self.EvidenceSnapshot()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.PutBytes(body); err != nil || !directory.has(r.Digest()) {
		t.Fatalf("could not save the withdrawal: %v", err)
	}
	if updated := find(); len(updated["items"].([]any)) != 20 || updated["incomplete"] != false || !reader.has(r.Digest()) {
		t.Fatalf("after a withdrawal: %d listings, incomplete %v, withdrawal stored %v",
			len(updated["items"].([]any)), updated["incomplete"], reader.has(r.Digest()))
	}
	offline, err := reader.FindTopic(t.Context(), topic)
	if err != nil || len(offline["items"].([]any)) != 0 {
		t.Fatalf("offline after a withdrawal: %v, %v", offline, err)
	}
}
