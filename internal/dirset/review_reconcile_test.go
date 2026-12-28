package dirset

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestReviewReconcileReportsRejectedFetch(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	local, _ := NewDirectory(Config{Issuer: "local", Clock: clk.Now, CheckRecord: func(Record) error {
		return errors.New("rejected")
	}})
	remote, _ := NewDirectory(Config{Issuer: "remote", Clock: clk.Now})
	local.Enable()
	remote.Enable()
	rec := makeRecord("alice", "missing", uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
	if _, err := remote.Put(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := ReconcileInMemory(local, remote, false, 16); err == nil {
		t.Fatal("reconciliation reported success after every fetched record was rejected")
	}
}

func TestReviewBidirectionalReconcileOffersLocalNames(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	local, _ := NewDirectory(Config{Issuer: "local", Clock: clk.Now})
	remote, _ := NewDirectory(Config{Issuer: "remote", Clock: clk.Now})
	local.Enable()
	remote.Enable()
	left := makeRecord("alice", "local-only", uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
	right := makeRecord("bob", "remote-only", uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
	_, _ = local.Put(left)
	_, _ = remote.Put(right)
	if _, err := ReconcileInMemory(local, remote, true, 16); err != nil {
		t.Fatal(err)
	}
	if _, ok := remote.Get(left.Name); !ok {
		t.Fatal("bidirectional reconciliation never offered the local-only record")
	}
}

func TestReviewLocalChangeRestartsReconciliation(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	local, _ := NewDirectory(Config{Issuer: "local", Clock: clk.Now})
	local.Enable()
	for i := range 17 {
		rec := makeRecord("alice", fmt.Sprintf("item-%d", i), uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
		if _, err := local.Put(rec); err != nil {
			t.Fatal(err)
		}
	}
	rec, err := NewReconciler(local, false)
	if err != nil {
		t.Fatal(err)
	}
	snap := RawDigest([]byte("remote-snapshot"))
	if err := rec.ApplyOpenSnapshot(snap, clk.Now().Add(HeadLifetime), 17, RawDigest([]byte("remote-root")), nil); err != nil {
		t.Fatal(err)
	}
	extra := makeRecord("alice", "new-after-snapshot", uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
	if _, err := local.Put(extra); err != nil {
		t.Fatal(err)
	}
	step, err := rec.NextStep(clk.Now(), 16)
	if err != nil {
		t.Fatal(err)
	}
	if step.Kind != StepOpenSnapshot || rec.Stats().Restarts != 1 {
		t.Fatalf("local set change did not restart from /0: step=%v restarts=%d", step.Kind, rec.Stats().Restarts)
	}
}

func TestReviewContradictionRetainedAtCapacity(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	d, _ := NewDirectory(Config{Issuer: "dir", Clock: clk.Now, MaxNames: 1})
	d.Enable()
	a := makeRecord("alice", "slot", uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
	b := a
	b.Body = append(b.Body, ' ')
	b.Name = RawDigest(b.Body)
	if _, err := d.Put(a); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Put(b); !errors.Is(err, ErrNotCurrent) {
		t.Fatalf("contradiction result: %v", err)
	}
	if got := len(d.slots[a.Slot].records); got != 2 {
		t.Fatalf("MSH-006 requires both contradictory records; retained %d", got)
	}
	if _, ok := d.byName[b.Name]; !ok {
		t.Fatal("second contradictory record was dropped at the name limit")
	}
}

func TestReviewRestoreDurableTopicLimit(t *testing.T) {
	d, _ := NewDirectory(Config{Issuer: "dir"})
	state := DurableState{TopicHeads: make(map[string]TopicHeadState)}
	for i := range MaxTrackedTopics + 1 {
		state.TopicHeads[fmt.Sprintf("/topic/%d", i)] = TopicHeadState{}
	}
	d.RestoreDurable(state)
	if got := len(d.topicHeads); got > MaxTrackedTopics {
		t.Fatalf("restored %d topic slots above the limit %d", got, MaxTrackedTopics)
	}
}

func TestReviewPersistCallbackRunsOutsideDirectoryLock(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	d, _ := NewDirectory(Config{Issuer: "dir", Sign: func([]byte) ([]byte, error) {
		return []byte("signature"), nil
	}, PersistState: func(DurableState) error {
		close(entered)
		<-release
		return nil
	}})
	d.Enable()
	headDone := make(chan struct{})
	go func() {
		_, _ = d.SignHead(nil)
		close(headDone)
	}()
	<-entered
	callDone := make(chan struct{})
	go func() {
		d.SetHeadBlocked(true, "concurrent state update")
		close(callDone)
	}()
	blocked := false
	select {
	case <-callDone:
	case <-time.After(100 * time.Millisecond):
		blocked = true
	}
	close(release)
	<-headDone
	<-callDone
	if blocked {
		t.Fatal("concurrent directory operation blocked for the whole persistence callback")
	}
}
