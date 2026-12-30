package mesh

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestReopenOneRefusal(t *testing.T) {
	dir := t.TempDir()
	open := func() *Holder {
		t.Helper()
		h, err := OpenHolder(dir, holdNode, "public", wwap.Policy{}, rand.New(rand.NewPCG(1, 2)))
		if err != nil {
			t.Fatal(err)
		}
		h.Now = true
		h.SetRegion(&Region{})
		return h
	}
	author := newPerson(t, "supplier")
	now := testStart.Add(time.Hour)
	const topic = "/ops/beams"
	issue := func(at time.Time) obj {
		row := plainListing(author.id, "beam", topic, holdNode, at)
		row["title"] = "Storage rack"
		return signWith(t, row, author.work)
	}
	first := issue(testStart)
	id, _ := wwap.RecordDigest(first)
	h := open()
	offer := func(row obj) Result { return putOne(h, row, author.evidence(true), now) }
	wantResult(t, "start", offer(first), "kept", "")
	choice := RefusalSubject{Issuer: author.id, ListingID: "beam"}
	local := Choices{Local: map[RefusalSubject]Decision{choice: {Refuse: true}}}
	if err := h.ApplyChoices(local, now); err != nil {
		t.Fatal(err)
	}
	reopen := func() {
		t.Helper()
		b, err := json.Marshal(h.SaveChoices(now))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("Storage rack")) || bytes.Contains(b, []byte("signatures")) {
			t.Fatal("saved a refused body")
		}
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
		h = open()
		var saved SavedChoices
		if err := json.Unmarshal(b, &saved); err != nil {
			t.Fatal(err)
		}
		if err := h.RestoreChoices(&saved, now); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { h.Close() }()
	now = now.Add(24 * time.Hour)
	reopen()
	count := func(want string) {
		t.Helper()
		found, _, _, err := h.Find(searchFor(t, OfKey(KeyOf("topic", topic)).String(), []any{"wwap.listing"}, 1, now), "", nil, true, now)
		if err != nil {
			t.Fatal(err)
		}
		ext, _ := found["extensions"].(obj)
		left, _ := ext[wwap.ExtLeftOut].(obj)
		got, _ := left["count"].(string)
		if got != want || left != nil && len(left) != 2 {
			t.Fatalf("left out %v, wanted %q", left, want)
		}
	}
	count("1")
	if _, err := h.GetAt(id, now); wwap.CodeOf(err) != wwap.NotWanted {
		t.Fatal(err)
	}
	// An answer at a doubtful time cannot permanently delete the
	// omission. MSH-031 allows regular expiration only after correction.
	right := now
	now = now.AddDate(10, 0, 0)
	count("")
	if _, d, _ := h.reportSubject(RefusalSubject{Object: id}, now); d.Refuse {
		t.Fatal("expired omission still counted")
	}
	now = right
	count("1")
	if _, d, _ := h.reportSubject(RefusalSubject{Object: id}, now); !d.Refuse {
		t.Fatal("a question during a clock jump erased a refusal")
	}
	if _, err := h.GetAt(id, now.AddDate(10, 0, 0)); wwap.CodeOf(err) != wwap.NotHeld {
		t.Fatal(err)
	}
	reopen()
	count("1")
	wantResult(t, "same", offer(first), "refused", wwap.NotWanted)
	next := issue(now)
	wantResult(t, "new revision", offer(next), "refused", wwap.NotWanted)
	reopen()
	count("1")
	if err := h.ApplyChoices(Choices{}, now); err != nil {
		t.Fatal(err)
	}
	count("")
	newer, _ := wwap.RecordDigest(next)
	if _, err := h.GetAt(newer, now); wwap.CodeOf(err) != wwap.NotHeld {
		t.Fatal(err)
	}
	wantResult(t, "offer again", offer(next), "kept", "")
}

func TestEarlierRefusalSnapshot(t *testing.T) {
	now := testStart.Add(time.Hour)
	author := newPerson(t, "supplier")
	who := RefusalSubject{Issuer: author.id}
	c := Choices{Local: map[RefusalSubject]Decision{who: {Refuse: true, Until: now.Add(time.Hour)}}}
	h := openTest(t, wwap.Policy{})
	h.SetRegion(&Region{})
	if err := h.ApplyChoices(c, now); err != nil {
		t.Fatal(err)
	}
	newRevision := func(at time.Time, gone bool) {
		listing := plainListing(author.id, "beam", "/ops/beams", holdNode, at)
		listing["withdrawn"] = gone
		wantResult(t, "refused", putOne(h, signWith(t, listing, author.work), author.evidence(true), now), "refused", wwap.NotWanted)
	}
	newRevision(testStart, false)
	saved := h.SaveChoices(now)
	if len(saved.Omitted) != 1 {
		t.Fatal("missing refused listing")
	}
	newRevision(now, true)
	// A withdrawal reached the journal after the last snapshot.
	if err := h.RestoreChoices(saved, now); err != nil {
		t.Fatal(err)
	}
	if len(h.omitted) != 0 || len(h.marks) != 1 {
		t.Fatal("withdrawal must leave just the newer mark")
	}
	if h.SaveChoices(now.Add(time.Hour)) != nil {
		t.Fatal("expired choice was still saved")
	}
}
