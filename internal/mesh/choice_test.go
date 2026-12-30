package mesh

import (
	"fmt"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestChoiceThroughOffers(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	h.SetRegion(&Region{})
	now := testStart.Add(time.Hour)
	anna := newPerson(t, "supplier")
	listing := func(at time.Time) obj {
		return signWith(t, plainListing(anna.id, "pumps", "/ops/cryo", holdNode, at), anna.work)
	}
	first := listing(testStart)
	name, _ := wwap.RecordDigest(first)
	c := Choices{Local: map[RefusalSubject]Decision{{Object: name}: {Refuse: true}}}
	if err := h.ApplyChoices(c, now); err != nil {
		t.Fatal(err)
	}
	count := func(want string) {
		t.Helper()
		found, _, _, err := h.Find(searchFor(t, OfKey(KeyOf("topic", "/ops/cryo")).String(), []any{"wwap.listing"}, 1, now), "", nil, true, now)
		if err != nil {
			t.Fatal(err)
		}
		ext, _ := found["extensions"].(obj)
		left, _ := ext[wwap.ExtLeftOut].(obj)
		have, _ := left["count"].(string)
		if want != have || left != nil && len(left) != 2 {
			t.Fatalf("left out: %v", left)
		}
	}
	wantResult(t, "no evidence", putOne(h, first, newEvidence(), now), "refused", wwap.NotWanted)
	count("")
	if len(h.marks) != 0 {
		t.Fatal("unverified offer raised a mark")
	}
	for range 2 {
		wantResult(t, "refused", putOne(h, first, anna.evidence(true), now), "refused", wwap.NotWanted)
	}
	count("1")
	if _, ok := h.Get(name); ok {
		t.Fatal("retained refused content")
	}
	if _, err := h.GetAt(name, now); wwap.CodeOf(err) != wwap.NotWanted {
		t.Fatal(err)
	}
	wantResult(t, "new revision", putOne(h, listing(now), anna.evidence(true), now), "kept", "")
	count("")
	if len(h.omittedCount) != 0 {
		t.Fatal("old revision still counted")
	}
}

func TestChoiceOfAFile(t *testing.T) {
	h := openWide(t)
	now := testStart
	raw := []byte("one piece")
	name, file := wwap.RawDigest(raw), nameFor("whole file")
	p := Put{Evidence: newEvidence(), Objects: [][]byte{raw}}
	c := Choices{Files: map[string][]string{name: {file}}}
	apply := func() {
		t.Helper()
		if err := h.ApplyChoices(c, now); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	wantResult(t, "wanted", h.Offer(p, "g", now)[0], "kept", "")
	c.Local = map[RefusalSubject]Decision{{Object: file}: {Refuse: true, Reason: "child-abuse"}}
	apply()
	if _, ok := h.Get(name); ok {
		t.Fatal("still serves piece")
	}
	if _, err := h.GetAt(name, now); wwap.CodeOf(err) != wwap.NotHeld {
		t.Fatal(err)
	}
	wantResult(t, "refused", h.Offer(p, "g", now)[0], "refused", wwap.NotWanted)
	delete(c.Local, RefusalSubject{Object: file})
	wantResult(t, "snapshot", h.Offer(p, "g", now)[0], "refused", wwap.NotWanted)
	apply()
	if _, ok := h.Get(name); ok {
		t.Fatal("removing a decision brought bytes back")
	}
	wantResult(t, "fresh", h.Offer(p, "g", now)[0], "kept", "")
}

func TestOmittedPlaces(t *testing.T) {
	h := openWide(t)
	now := testStart
	c := Choices{Local: map[RefusalSubject]Decision{{Issuer: "issuer"}: {Refuse: true, Until: now.Add(time.Hour)}}}
	if err := h.ApplyChoices(c, now); err != nil {
		t.Fatal(err)
	}
	for i := range 1025 {
		h.rememberOmitted(omittedRecord{Name: fmt.Sprint(i), Issuer: "issuer", Kind: "wwap.feed", Keys: []ListKey{{"id", "issuer"}}}, now)
	}
	if len(h.omitted) != 1024 {
		t.Fatal(len(h.omitted))
	}
	h.Expire(now)
	h.Expire(now.Add(time.Hour))
	if len(h.omitted)+len(h.omittedCount) != 0 {
		t.Fatal("expired refusals kept places")
	}
}
