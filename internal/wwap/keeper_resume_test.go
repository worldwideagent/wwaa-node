package wwap

import (
	"math/big"
	"testing"
	"time"
)

func TestResumeDeliveryMovesEachOpenDateOnce(t *testing.T) {
	start := time.Date(2027, 3, 12, 12, 0, 0, 0, time.UTC)
	k := NewKeeper("book")
	for _, key := range []string{"first", "later", "expired", "short"} {
		k.entries[key] = &keeperEntry{digest: key, end: start, still: big.NewInt(1)}
	}
	k.entries["expired"].end = start.Add(-time.Second)
	k.ResumeDelivery("first", start, start.Add(7*time.Minute))
	k.ResumeDelivery("short", start, start.Add(300*time.Second))
	k.ResumeDelivery("", start, start.Add(2*time.Hour))
	for key, expected := range map[string]time.Duration{
		"first": 67 * time.Minute, "later": 3 * time.Hour, "expired": -time.Second, "short": 0,
	} {
		if got := k.entries[key].end.Sub(start); got != expected {
			t.Errorf("%s moved by %v, want %v", key, got, expected)
		}
	}
}

func TestResumeDeliveryUsesLastExtraHour(t *testing.T) {
	start := time.Date(2027, 3, 12, 12, 0, 0, 0, time.UTC)
	k := NewKeeper("book")
	e := &keeperEntry{digest: "sale", end: start.Add(2 * 24 * time.Hour), still: big.NewInt(1)}
	k.entries["sale"] = e
	original := e.end
	for _, delay := range []time.Duration{0, 12 * time.Hour, 24 * time.Hour} {
		k.ResumeDelivery("", start.Add(delay), start.Add(delay+10*time.Minute))
	}
	if got := e.end.Sub(original); got != 150*time.Minute {
		t.Fatalf("three pauses in a day, got %v", got)
	}
}
