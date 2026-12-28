package mesh

import (
	"testing"
	"time"
)

func TestReviewThirdKnownCarrierAddressIsNotFromPerson(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	table := reviewTable(true)
	oldAddress := Address{Binding: "https", Address: "https://192.0.2.10:443"}
	newAddress := Address{Binding: "https", Address: "https://198.51.100.10:443"}
	table.former.add(&Contact{ID: "known", At: []Address{oldAddress}, Used: oldAddress, Sources: []string{"pack"}})
	if !table.IntroduceCarrier(Peer{ID: "known", At: []Address{newAddress}}, "ignored", now) {
		t.Fatal("known carrier address was not introduced")
	}
	if table.FromPerson("known", newAddress, now) {
		t.Fatal("known carrier address bypasses host limits as a person-entered address")
	}
	if candidate := table.named["known"]; candidate == nil || !candidate.Named || !candidate.Given.IsZero() {
		t.Fatalf("known carrier candidate has person metadata: %+v", candidate)
	}
}
