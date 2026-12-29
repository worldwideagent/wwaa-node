package mesh

import (
	"bytes"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestMailboxHugeFileCountHasConstantWork(t *testing.T) {
	to := carryID(1)
	m := NewMailbox(1_000_000)
	m.Serve(to)
	parcel := obj{
		"type": "wwap.parcel", "version": int64(1), "to": to,
		"expires_at": wwap.FormatInstant(testStart.Add(day)),
		"frame":      nil,
		"file": obj{
			"name": wwap.RawDigest([]byte("name")), "root": wwap.RawDigest([]byte("root")),
			"count": "3814697266", "size": "1000000000000000",
		},
		"seal": "urn:example:seal/1",
	}
	if got := m.Offer(parcel, "g1", testStart); got.Status != "kept" {
		t.Fatalf("parcel: %+v", got)
	}
	done := make(chan Result, 1)
	go func() { done <- m.OfferObject([]byte("x"), testStart) }()
	select {
	case got := <-done:
		if got.Status != "refused" || got.Code == nil || *got.Code != wwap.NotWanted {
			t.Fatalf("one byte: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("object acceptance did not finish")
	}
}

func TestMailboxTileUsesItsRecipientsAllowance(t *testing.T) {
	to := carryID(1)
	content := bytes.Repeat([]byte("a"), wwap.PieceBytes+1)
	parcel, err := FileParcel(to, content, "urn:example:seal/1", false, testStart, testStart.Add(day))
	if err != nil {
		t.Fatal(err)
	}
	_, pieces := FileOf(content)
	tile := Path(pieceNames(pieces), 0)
	p, err := OpenParcel(parcel, testStart)
	if err != nil {
		t.Fatal(err)
	}
	full := 4 * (p.Size + len(tile))
	m := NewMailbox(2_000_000)
	m.ServeWithSpace(to, full-1)
	if r := m.Offer(parcel, "g", testStart); r.Status != "kept" {
		t.Fatal(r)
	}
	if r := m.OfferObject(tile, testStart); r.Code == nil || *r.Code != wwap.Busy {
		t.Fatalf("one byte short: %+v", r)
	}
	m.ServeWithSpace(to, full)
	if r := m.OfferObject(tile, testStart); r.Status != "kept" {
		t.Fatalf("exact fit: %+v", r)
	}
}

func TestMailboxSharedObjectHasAParcelLifetime(t *testing.T) {
	for _, sameRecipient := range []bool{false, true} {
		name := "two recipients"
		if sameRecipient {
			name = "two parcels of one recipient"
		}
		t.Run(name, func(t *testing.T) {
			toA, toB := carryID(1), carryID(2)
			if sameRecipient {
				toB = toA
			}
			content := append(bytes.Repeat([]byte{0x41}, wwap.PieceBytes), bytes.Repeat([]byte{0x42}, 38_000)...)
			parcelA, err := FileParcel(toA, content, "urn:example:seal/1", false, testStart, testStart.Add(day))
			if err != nil {
				t.Fatal(err)
			}
			parcelB, err := FileParcel(toB, content, "urn:example:seal/1", false, testStart, testStart.Add(2*day))
			if err != nil {
				t.Fatal(err)
			}
			_, pieces := FileOf(content)
			rootTile := Path(pieceNames(pieces), 0)
			rootName := wwap.RawDigest(rootTile)
			m := NewMailbox(2_000_000)
			m.Serve(toA)
			m.Serve(toB)
			if got := m.Offer(parcelA, "g1", testStart); got.Status != "kept" {
				t.Fatal(got)
			}
			if got := m.OfferObject(rootTile, testStart); got.Status != "kept" {
				t.Fatalf("first tile: %+v", got)
			}
			if got := m.Offer(parcelB, "g2", testStart); got.Status != "kept" {
				t.Fatal(got)
			}
			if got := m.OfferObject(rootTile, testStart); got.Status != "kept" {
				t.Fatalf("second parcel's tile: %+v", got)
			}
			nameA := digestOf(t, parcelA)
			held := &wwap.Record{Type: "wwap.held", Version: 1, Obj: obj{
				"issuer": toA, "of": obj{"kind": "set", "name": nil},
				"count": "1", "root": Root([]string{nameA}), "state": "delivered", "withdrawn": false,
			}}
			if _, err := m.Delivered(held, []string{nameA}); err != nil {
				t.Fatal(err)
			}
			if _, ok := m.GetObject(rootName, testStart); !ok {
				t.Fatal("delivery deleted an object of another waiting parcel")
			}
		})
	}
}

func TestMailboxRejectsLeafSubstringAndExpiredParcelObject(t *testing.T) {
	to := carryID(1)
	m := NewMailbox(4_000_000)
	m.Serve(to)
	junk := bytes.Repeat([]byte{0x99}, 128)
	digest, err := digestBytes(wwap.RawDigest(junk))
	if err != nil {
		t.Fatal(err)
	}
	piece0 := bytes.Repeat([]byte{0x41}, wwap.PieceBytes)
	copy(piece0[7:], digest)
	piece1 := bytes.Repeat([]byte{0x42}, 38_000)
	content := append(piece0, piece1...)
	parcel, err := FileParcel(to, content, "urn:example:seal/1", false, testStart, testStart.Add(day))
	if err != nil {
		t.Fatal(err)
	}
	rootTile := Path([]string{wwap.RawDigest(piece0), wwap.RawDigest(piece1)}, 0)
	if got := m.Offer(parcel, "g2", testStart); got.Status != "kept" {
		t.Fatal(got)
	}
	if got := m.OfferObject(rootTile, testStart); got.Status != "kept" {
		t.Fatal(got)
	}
	if got := m.OfferObject(piece0, testStart); got.Status != "kept" {
		t.Fatal(got)
	}
	if got := m.OfferObject(junk, testStart); got.Status != "refused" || got.Code == nil || *got.Code != wwap.NotWanted {
		t.Fatalf("leaf substring: %+v", got)
	}
	if got := m.OfferObject(piece1, testStart.Add(2*day)); got.Status != "refused" || got.Code == nil || *got.Code != wwap.NotWanted {
		t.Fatalf("expired parcel: %+v", got)
	}
}

func TestReceiverDoesNotCheckInnerExpiry(t *testing.T) {
	end := testStart.Add(5 * day)
	frame := carryFrame(t, frameSubmit, map[string]any{"record": map[string]any{"expires_at": wwap.FormatInstant(end)}})
	parcel, err := NewParcel(carryID(1), frame, true, testStart, end)
	if err != nil {
		t.Fatal(err)
	}
	parcel["expires_at"] = wwap.FormatInstant(testStart.Add(10 * day))
	if _, err := OpenParcel(parcel, testStart); err != nil {
		t.Fatalf("receiver checked the sender's inner expiry: %v", err)
	}
}

func TestBookReadNeedsSealAndFreshNonceRules(t *testing.T) {
	signed := map[string]any{"issuer": carryID(1)}
	anonymous := map[string]any{"issuer": nil}
	for _, c := range []struct {
		name   string
		record map[string]any
		sealed bool
		agreed bool
		want   string
	}{
		{"signed question", signed, true, true, wwap.NotWanted},
		{"anonymous question in the open", anonymous, false, false, wwap.NotWanted},
		{"sealed anonymous question", anonymous, true, false, ""},
		{"agreed anonymous question", anonymous, false, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			frame := &wwap.Frame{Op: frameBookRead, Body: map[string]any{"record": c.record}}
			carryCode(t, "book-read", c.want, MayCarry(frame, c.sealed, c.agreed))
		})
	}
}
