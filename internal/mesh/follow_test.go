package mesh

import (
	"fmt"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestFollowThroughOffers(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	h.SetRegion(&Region{})
	now := testStart.Add(time.Hour)
	supplier, curator := newPerson(t, "supplier"), newPerson(t, "curator")
	item := signWith(t, plainListing(supplier.id, "pumps", "/ops/cryo", holdNode, testStart), supplier.work)
	name, _ := wwap.RecordDigest(item)
	offer := func() Result { return putOne(h, item, supplier.evidence(true), now) }
	wantResult(t, "first", offer(), "kept", "")
	raw, err := wwap.Canonical(obj{"about": obj{"object": name}, "class": "fraud", "until": wwap.FormatInstant(now.Add(2 * time.Hour))})
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	list := func(revision string, withdrawn bool) obj {
		m := announceList(raw)
		m["issuer"], m["revision"] = curator.id, revision
		if withdrawn {
			m["withdrawn"] = true
			delete(m, "extensions")
			m["summary"] = ""
		}
		return signWith(t, m, curator.work)
	}
	first := list("1", false)
	classes := []string{"fraud"}
	preview, err := h.ReviewList(first, raw, classes, false, now)
	if err != nil || preview.Summary != first["summary"] || preview.Entries != 1 || preview.WouldRefuse != 1 || !preview.Ask {
		t.Fatal(preview, err)
	}
	if _, ok := h.Get(name); !ok {
		t.Fatal("preview removed an item")
	}
	if _, err := h.ReviewList(first, raw, classes, true, now); err != nil {
		t.Fatal(err)
	}
	classes[0] = "changed"
	if _, ok := h.Get(name); ok {
		t.Fatal("still serving a refused item")
	}
	second := list("2", false)
	if _, err := h.ReviewList(second, nil, nil, false, now); wwap.CodeOf(err) != wwap.BindingMismatch {
		t.Fatal(err)
	}
	wantResult(t, "missing file", offer(), "refused", wwap.NotWanted)
	if impact, err := h.ReviewList(second, raw, []string{}, false, now); err != nil || impact.Ask {
		t.Fatal(impact, err)
	}
	wantResult(t, "same classes", offer(), "refused", wwap.NotWanted)
	if _, err := h.ReviewList(first, raw, nil, true, now); wwap.CodeOf(err) != wwap.NotCurrent {
		t.Fatal(err)
	}
	if _, err := h.ReviewList(list("3", true), nil, nil, false, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.Get(name); ok {
		t.Fatal("withdrawal restored the content")
	}
	wantResult(t, "withdrawn", offer(), "kept", "")
	if _, err := h.ReviewList(list("4", false), raw, nil, false, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.Get(name); ok {
		t.Fatal("lost subscription")
	}
	if err := h.LeaveList(ListName{curator.id, "list"}, now); err != nil {
		t.Fatal(err)
	}
	wantResult(t, "left", offer(), "kept", "")
}

func TestFollowSources(t *testing.T) {
	names := map[ListName]bool{}
	for i := range 12 {
		names[ListName{fmt.Sprint(i % 2), fmt.Sprintf("%02d", i)}] = true
	}
	got := listSources(names)
	if len(got) != 8 {
		t.Fatal(got)
	}
	for i, id := range []string{"00", "02", "04", "06", "08", "10", "01", "03"} {
		m := got[i].(obj)
		if len(m) != 2 || m["listing_id"] != id || m["issuer"] != fmt.Sprint(i/6) {
			t.Fatal(got)
		}
	}
}
