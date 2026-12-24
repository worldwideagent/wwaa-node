package mesh

import (
	"testing"
	"time"
)

// The present MSH-037 is off unless Now is set. A part then stays held back
// after two copies, and after 24 hours while a live contact answers covers true
// and the part was not copied. The old path ends in both of those cases.

func TestNowMSH037(t *testing.T) {
	now := netAt(0)
	own := Region{}

	t.Run("off", func(t *testing.T) {
		c := NewCovers(&own, now)
		c.Copied("a", own)
		c.Copied("b", own)
		if !c.Covers(&own, netAt(1)) {
			t.Fatal("two copies did not end the hold-back")
		}
		c = NewCovers(&own, now)
		for m := 0; m <= 24*60; m += 15 {
			c.Answered(now.Add(time.Duration(m) * time.Minute))
		}
		if !c.Covers(&own, now.Add(24*time.Hour)) {
			t.Fatal("24 hours with live contacts did not end the hold-back")
		}
	})

	t.Run("copy-waits", func(t *testing.T) {
		c := NewCovers(&own, now)
		c.Now = true
		c.Answered(now)
		c.Copied("n1", own)
		c.Copied("n2", own)
		c.Copied("n3", own)
		c.Settle(now.Add(10*time.Minute), func(Region) bool { return true })
		if c.Covers(&own, now.Add(10*time.Minute)) {
			t.Fatal("covers became true before 24 hours")
		}
		for m := 15; m <= 24*60; m += 15 {
			c.Answered(now.Add(time.Duration(m) * time.Minute))
		}
		c.Settle(now.Add(24*time.Hour), func(Region) bool { return true })
		if !c.Covers(&own, now.Add(24*time.Hour)) {
			t.Fatal("covers stayed false after 24 hours and a complete copy")
		}
	})

	t.Run("needs-a-copy", func(t *testing.T) {
		c := NewCovers(&own, now)
		c.Now = true
		for m := 0; m <= 24*60; m += 15 {
			c.Answered(now.Add(time.Duration(m) * time.Minute))
		}
		c.Settle(now.Add(24*time.Hour), func(Region) bool { return true })
		if c.Covers(&own, now.Add(24*time.Hour)) {
			t.Fatal("covers became true while a live contact covers and nothing was copied")
		}
		c.Settle(now.Add(24*time.Hour), func(Region) bool { return false })
		if !c.Covers(&own, now.Add(24*time.Hour)) {
			t.Fatal("covers stayed false when no live contact covers")
		}
	})

	t.Run("store-full", func(t *testing.T) {
		c := NewCovers(&own, now)
		c.Now = true
		for m := 0; m <= 24*60; m += 15 {
			c.Answered(now.Add(time.Duration(m) * time.Minute))
		}
		c.Settle(now.Add(24*time.Hour), func(Region) bool { return false })
		c.SetStoreFull(true, now.Add(25*time.Hour))
		if c.Covers(&own, now.Add(25*time.Hour)) {
			t.Fatal("covers stayed true when the store became full")
		}
		c.SetStoreFull(false, now.Add(26*time.Hour))
		for m := 0; m < 24*60; m += 15 {
			c.Answered(now.Add(26*time.Hour + time.Duration(m)*time.Minute))
		}
		at := now.Add(49*time.Hour + 45*time.Minute)
		c.Settle(at, func(Region) bool { return false })
		if c.Covers(&own, at) {
			t.Fatal("covers became true before 24 hours of room")
		}
		c.Answered(now.Add(50 * time.Hour))
		c.Settle(now.Add(50*time.Hour), func(Region) bool { return false })
		if !c.Covers(&own, now.Add(50*time.Hour)) {
			t.Fatal("covers stayed false after 24 hours with room")
		}
	})
}
