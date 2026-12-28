package dirset

import (
	"testing"
	"time"
)

func TestReviewSecondLocalChangeDuringFetchRestarts(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	local, _ := NewDirectory(Config{Issuer: "local", Clock: clk.Now})
	remote, _ := NewDirectory(Config{Issuer: "remote", Clock: clk.Now})
	local.Enable()
	remote.Enable()
	missing := makeRecord("alice", "remote", uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
	if _, err := remote.Put(missing); err != nil {
		t.Fatal(err)
	}
	rec, err := NewReconciler(local, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ApplyOpenSnapshot(RawDigest([]byte("snapshot")), clk.Now().Add(HeadLifetime), 1, TreeRoot([]Digest{missing.Name}), []Digest{missing.Name}); err != nil {
		t.Fatal(err)
	}
	if _, err := local.Put(missing); err != nil {
		t.Fatal(err)
	}
	extra := makeRecord("bob", "external-local-change", uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
	if _, err := local.Put(extra); err != nil {
		t.Fatal(err)
	}
	rec.MarkFetched(1)
	step, err := rec.NextStep(clk.Now(), 16)
	if err != nil {
		t.Fatal(err)
	}
	if step.Kind != StepOpenSnapshot || rec.Stats().Restarts != 1 {
		t.Fatalf("local change during fetch did not restart reconciliation: step=%v restarts=%d", step.Kind, rec.Stats().Restarts)
	}
}
