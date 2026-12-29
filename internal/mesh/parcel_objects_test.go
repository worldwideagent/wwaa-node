package mesh

import (
	"bytes"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestMailboxPageStopsAtTheFirstMiss(t *testing.T) {
	to := carryID(1)
	key := OfKey(KeyOf("to", to))
	m := NewMailbox(1 << 20)
	m.Serve(to)
	large, err := SealedParcel(to, make([]byte, 4096), "urn:example:seal/1", carryNow, carryNow.Add(day))
	if err != nil {
		t.Fatal(err)
	}
	first := m.Offer(large, "g", carryNow)
	second := m.Offer(carrySealed(t, to, 2), "g", carryNow)
	if first.Status != "kept" || second.Status != "kept" {
		t.Fatal(first, second)
	}
	page, mine, err := m.Page(key, to, 0, 2, 1024, carryNow)
	if err != nil || !mine || len(page.Items) != 2 || page.With != 0 || page.More || page.Next != 2 {
		t.Fatal(page, mine, err)
	}
	page, mine, err = m.Page(key, to, 0, 1, 0, carryNow)
	if err != nil || !mine || len(page.Items) != 1 || !page.More || page.Next != 1 || page.With != 0 {
		t.Fatal(page, mine, err)
	}
	// The cursor still works when the first parcel expires.
	page, mine, err = m.Page(key, to, page.Next, 1, 1024, carryNow.Add(day))
	if err != nil || !mine || page.With != 1 || page.Items[0].Name != second.Name || page.More || page.Next != 2 {
		t.Fatal(page, mine, err)
	}
}

func TestMailboxObjectsFollowTheirParcel(t *testing.T) {
	to := carryID(1)
	content := append(bytes.Repeat([]byte{0x41}, 262144), bytes.Repeat([]byte{0x42}, 38000)...)
	record, err := FileParcel(to, content, "urn:example:seal/1", false, carryNow, carryNow.Add(day))
	if err != nil {
		t.Fatal(err)
	}
	parcel, err := OpenParcel(record, carryNow)
	if err != nil {
		t.Fatal(err)
	}
	_, pieces := FileOf(content)
	root := Path(pieceNames(pieces), 0)
	m := NewMailbox(1205000)
	m.Serve(to)
	if got := m.OfferObject(root, carryNow); got.Status != "refused" || *got.Code != "NOT_WANTED" {
		t.Fatalf("object before parcel: %+v", got)
	}
	if got := m.Offer(record, "g1", carryNow); got.Status != "kept" {
		t.Fatal(got)
	}
	if got := m.OfferObject(root, carryNow); got.Status != "kept" {
		t.Fatal(got)
	}
	if got := m.OfferObject(root, carryNow); got.Status != "known" {
		t.Fatal(got)
	}
	for _, piece := range pieces {
		if got := m.OfferObject(piece, carryNow); got.Status != "kept" {
			t.Fatalf("%s: %+v", *got.Code, got)
		}
	}
	// The file uses mailbox space but only its parcel travels in this page.
	for enclosed := 0; enclosed <= 1; enclosed++ {
		page, mine, err := m.Page(OfKey(KeyOf("to", to)), to, 0, 1, parcel.Size-1+enclosed, carryNow)
		if err != nil || !mine || len(page.Items) != 1 || page.Items[0].Name != parcel.Name ||
			page.With != enclosed || page.More || page.Next != 1 {
			t.Fatalf("enclose %d: %+v, %v, %v", enclosed, page, mine, err)
		}
	}
	if _, ok := m.GetObject(wwapRawName(root), carryNow); !ok {
		t.Fatal("root tile is not returned")
	}
	if _, ok := m.GetObject(parcel.Name, carryNow); ok {
		t.Fatal("get exposed a parcel")
	}
	held := &wwap.Record{Type: "wwap.held", Version: 1, Obj: map[string]any{
		"issuer": to, "of": map[string]any{"kind": "set", "name": nil}, "count": "1", "root": Root([]string{parcel.Name}),
		"state": "delivered", "withdrawn": false,
	}}
	if gone, err := m.Delivered(held, []string{parcel.Name}); err != nil || len(gone) != 1 {
		t.Fatalf("delivery: %v, %v", gone, err)
	}
	if _, ok := m.GetObject(wwapRawName(root), carryNow); ok {
		t.Fatal("file objects outlived their parcel")
	}
}

func wwapRawName(data []byte) string { return wwap.RawDigest(data) }
