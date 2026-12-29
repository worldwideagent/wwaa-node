package node

import (
	"testing"
	"time"
)

// The store fills after both streams have been copied, but before the
// scheduler gets another turn. The new wait must survive the same save.
func TestNewWaitBeforeSavingCopies(t *testing.T) {
	a, b := overlappingPeers(t)
	now := a.clock.Now()
	old := copyProgress{Whole: true, Covers: true, Last: now}
	old.After[0] = "last page"
	old.Waits.Next = now.Add(time.Hour)
	a.renewCopies()
	a.copies[b.self.ID] = &copyFrom{Region: a.table.Own().String(), Filtered: true,
		copyProgress: old, Notices: &old}
	a.covers.SetStoreFull(true, now)
	if err := a.save(); err != nil {
		t.Fatal(err)
	}
	a.stop()
	a.server.close()
	a = quietly(t, a.cfg).goes()
	s := a.copies[b.self.ID]
	if s == nil || s.Notices == nil {
		t.Fatal("lost the copies")
	}
	for _, p := range []*copyProgress{&s.copyProgress, s.Notices} {
		if !p.Waits.Next.IsZero() || p.Covers {
			t.Errorf("old wait or coverage survived: %+v", p)
		}
		if p.After[0] != "last page" || !p.Whole {
			t.Error("lost the saved copy position")
		}
	}
}

func TestWiderRegionKeepsEarlierOffers(t *testing.T) {
	n := caseNode(t)
	now := n.clock.Now()
	half, whole := mustRegion(t, "0/1"), mustRegion(t, "/0")
	n.covers.SetRegion(&half, now)
	n.renewCopies()
	stream := copyProgress{Whole: true, Covers: true}
	stream.Waits.Next = now.Add(time.Hour)
	s := &copyFrom{Region: half.String(), Filtered: true, copyProgress: stream, Notices: &stream}
	n.copies["a"] = s
	n.covers.SetRegion(&whole, now)
	n.renewCopies()
	for _, p := range []*copyProgress{&s.copyProgress, s.Notices} {
		if !p.Waits.Next.IsZero() || !p.Covers {
			t.Fatalf("growth should end the delay but keep the offer: %+v", p)
		}
	}
}

// At the first copy turn the clock allows the wait to end, and a live
// contact has just answered covers true for the whole region (MSH-037).
func TestWaitForBothKindsOfCopy(t *testing.T) {
	for _, first := range []string{"records", "notices"} {
		t.Run(first+" first", func(t *testing.T) {
			a, b := overlappingPeers(t)
			b.Node.mu.Lock()
			b.choosing = false
			b.hold.SetRegion(b.table.Own())
			b.covers.Parts = nil
			b.Node.mu.Unlock()
			now := a.clock.Now()
			since := now.Add(-24 * time.Hour)
			// Both streams finished before this wait began. A directed
			// copy can run before the scheduler picks the next contact.
			prior := copyProgress{Whole: true, Covers: true, Last: since}
			a.copies[b.self.ID] = &copyFrom{Region: a.table.Own().String(), Filtered: true,
				copyProgress: prior, Notices: &prior}
			a.covers.HoldBack(since)
			a.covers.LiveSince, a.covers.LastLive = since, now
			turn := func(notices bool) {
				if notices {
					a.sinceNotices = 9
				}
				ctx, _ := limitedTo(262144)
				a.actCopy(ctx, b.self.ID)
			}
			turn(first == "notices")
			s := a.copies[b.self.ID]
			if s == nil || (first == "notices" && (s.Notices == nil || !s.Notices.Whole || !s.Notices.Covers)) ||
				(first == "records" && (!s.Whole || !s.Covers)) {
				t.Fatalf("first stream did not complete with covers true: %+v", s)
			}
			if a.covers.Covers(a.table.Own(), a.clock.Now()) {
				t.Error("announced coverage before the other kind was copied")
			}
			if err := a.save(); err != nil {
				t.Fatal(err)
			}
			a.stop()
			a.server.close()
			a = quietly(t, a.cfg).goes()
			a.up(b.self.ID)
			s = a.copies[b.self.ID]
			if s == nil || a.covers.Covers(a.table.Own(), a.clock.Now()) {
				t.Fatal("lost the unfinished copy at an ordinary restart")
			}
			turn(first == "records")
			if !s.Whole || s.Notices == nil || !s.Notices.Whole {
				t.Fatal("second copy did not finish")
			}
			if !a.covers.Covers(a.table.Own(), a.clock.Now()) {
				t.Error("still held back after both copies and the wait")
			}
		})
	}
}
