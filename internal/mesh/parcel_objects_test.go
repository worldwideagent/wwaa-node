package mesh

import (
	"bytes"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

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
