package node

import (
	"testing"
	"time"
)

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
