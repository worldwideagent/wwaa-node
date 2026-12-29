package mesh

import (
	"slices"
	"time"
)

// Periods of MSH-037.
const (
	coversAfter = 24 * time.Hour // with live contacts, or without any
	coverCopies = 2
	partsMax    = 1024 // more parts than this are not divided further
)

// Part is a part of the own region that the node may not hold completely.
type Part struct {
	Region  Region    `json:"region"`
	Since   time.Time `json:"since"`
	From    []string  `json:"from,omitempty"`    // nodes from which it was copied completely
	Copying []string  `json:"copying,omitempty"` // live sources that said they cover this part
}

// Covers knows for which parts of its region a node may answer with covers true
// (MSH-037). It is stored with the records: an ordinary restart changes nothing.
type Covers struct {
	Own       *Region   `json:"own"`
	Parts     []Part    `json:"parts,omitempty"`
	LastLive  time.Time `json:"last_live"`  // the last answer of any contact
	LiveSince time.Time `json:"live_since"` // since then there was a live contact at every moment. Zero: none since the start or for a day
	// Now follows the current MSH-037 rules (set from Config.Final in node.Open). It is not stored.
	Now bool `json:"-"`
	// Full is set while copying is stopped because the store is at its limit.
	Full bool `json:"full,omitempty"`
	// Room is when the store last had room again after Full. Zero means room
	// did not start the 24 hours.
	Room time.Time `json:"room,omitempty"`
	// Apply these changes to task 2 before copying or saving (MSH-036).
	CopyDue      bool `json:"-"` // all copy waits end, including on growth
	ForgetOffers bool `json:"-"` // only a new wait for the whole region replaces old offers
}

// NewCovers is the first start of a node: nothing is held completely.
func NewCovers(own *Region, now time.Time) *Covers {
	c := &Covers{Own: copyRegion(own)}
	c.HoldBack(now)
	return c
}

// HoldBack holds the whole region back: at the first start, when the store is a
// backup or an older copy, and after more than 24 hours without a live contact.
func (c *Covers) HoldBack(now time.Time) {
	c.CopyDue, c.ForgetOffers = true, true
	c.Parts = nil
	if c.Own != nil {
		c.Parts = []Part{{Region: *c.Own, Since: now}}
	}
}

// SetRegion changes the own region. What is new in it is held back.
func (c *Covers) SetRegion(own *Region, now time.Time) {
	was := c.Own
	c.Own = copyRegion(own)
	if own == nil {
		c.Parts = nil
		return
	}
	switch {
	case was != nil && was.Contains(*own): // smaller, or the same
		c.cut(*own)
	case was != nil && own.Contains(*was): // wider: the siblings on the way up are new
		c.CopyDue = true
		for i := own.Bits; i < was.Bits; i++ {
			c.Parts = append(c.Parts, Part{Region: was.Neighbour(i), Since: now})
		}
	default:
		c.HoldBack(now)
	}
}

// SetStoreFull records that copying stopped because the store is full, or that
// there is room again (MSH-037). Without Now it does nothing.
func (c *Covers) SetStoreFull(full bool, now time.Time) {
	if !c.Now {
		return
	}
	if full && !c.Full {
		c.Full = true
		c.HoldBack(now)
		c.Room = time.Time{}
		return
	}
	if !full && c.Full {
		c.Full = false
		c.Room = now
	}
}

// cut keeps only what lies in own.
func (c *Covers) cut(own Region) {
	var kept []Part
	for _, p := range c.Parts {
		switch {
		case own.Contains(p.Region):
			kept = append(kept, p)
		case p.Region.Contains(own):
			p.Region = own
			kept = append(kept, p)
		}
	}
	c.Parts = kept
}

// Answered records that a contact answered. A gap of more than 30 minutes means
// that there was no live contact for a while.
func (c *Covers) Answered(now time.Time) {
	c.expire(now)
	if c.LiveSince.IsZero() || now.Sub(c.LastLive) >= liveFor {
		c.LiveSince = now // the 24 hours count from the first answer after a gap
	}
	c.LastLive = now
	if c.Now {
		return // Settle ends a part. A copy alone does not.
	}
	c.Parts = slices.DeleteFunc(c.Parts, func(p Part) bool {
		return now.Sub(later(p.Since, c.LiveSince)) >= coversAfter
	})
}

// Source keeps a live contact's offer for the region asked about. A reply
// can create a copying obligation at the instant a wait would otherwise end.
func (c *Covers) Source(node string, offered Region) {
	if !c.Now {
		return
	}
	for i := range c.Parts {
		p := &c.Parts[i]
		if offered.Contains(p.Region) && !slices.Contains(p.Copying, node) {
			p.Copying = append(p.Copying, node)
		}
	}
}

// DropSources forgets sources that are no longer live. A finished copy still counts.
func (c *Covers) DropSources(gone func(string) bool) {
	for i := range c.Parts {
		p := &c.Parts[i]
		p.Copying = slices.DeleteFunc(p.Copying, gone)
	}
}

// Settle ends parts under the present MSH-037. Without Now it does nothing.
func (c *Covers) Settle(now time.Time) {
	if !c.Now {
		return
	}
	c.expire(now)
	if c.Full || c.LiveSince.IsZero() {
		return
	}
	c.Parts = slices.DeleteFunc(c.Parts, func(p Part) bool {
		since := later(p.Since, c.LiveSince)
		if !c.Room.IsZero() {
			since = later(since, c.Room)
		}
		if now.Sub(since) < coversAfter {
			return false
		}
		return len(p.From) > 0 || len(p.Copying) == 0
	})
}

// expire holds everything back once after more than 24 hours without a contact. When
// the last answer was stored with a clock that was ahead, nobody knows how long ago
// it was, and the node may have been alone for a day.
func (c *Covers) expire(now time.Time) {
	if !c.LiveSince.IsZero() && since(c.LastLive, now) > coversAfter {
		c.HoldBack(now)
		c.LiveSince = time.Time{}
	}
	for i := range c.Parts {
		c.Parts[i].Since = notAhead(c.Parts[i].Since, now)
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Copied records that everything that a node holds in a region was copied from
// it, where the node answered with covers true for that region. Under the
// current MSH-037 only a copy of a whole waiting part counts. The earlier
// edition splits parts and ends the wait after two different nodes.
func (c *Covers) Copied(node string, region Region) {
	var parts []Part
	for _, p := range c.Parts {
		switch {
		case region.Contains(p.Region):
			parts = p.from(node, parts, c.Now)
		case !c.Now && p.Region.Contains(region) && len(c.Parts)+region.Bits-p.Region.Bits <= partsMax:
			for i := p.Region.Bits; i < region.Bits; i++ { // the pieces that were not copied
				parts = append(parts, Part{region.Neighbour(i), p.Since, slices.Clone(p.From), slices.Clone(p.Copying)})
			}
			p.Region = region
			parts = p.from(node, parts, c.Now)
		default:
			parts = append(parts, p)
		}
	}
	c.Parts = parts
}

// from adds the part to parts. Without keep, the second different node ends it.
// With keep, the part stays until Settle: one complete copy is only recorded.
func (p Part) from(node string, parts []Part, keep bool) []Part {
	if !slices.Contains(p.From, node) {
		p.From = append(slices.Clone(p.From), node)
	}
	if !keep && len(p.From) >= coverCopies {
		return parts
	}
	return append(parts, p)
}

// Covers tells whether an answer for this region may say covers true (MSH-019).
// A question without a region gets false.
func (c *Covers) Covers(region *Region, now time.Time) bool {
	c.expire(now)
	if region == nil || c.Own == nil || !c.Own.Contains(*region) {
		return false
	}
	return !slices.ContainsFunc(c.Parts, func(p Part) bool {
		return p.Region.Contains(*region) || region.Contains(p.Region)
	})
}

// OwnGuard notices that this node started from an old copy, or that somebody else
// uses its key (MSH-064).
type OwnGuard struct {
	Blocked bool `json:"blocked"`
}

// Seen compares the revision of an own record that the node met with the one that
// it remembers. When the operator has to be told, the node holds its region back
// and signs nothing until Confirm. Meeting the record again, as with each holder that
// is asked, does not begin the copying again.
func (g *OwnGuard) Seen(revision, remembered uint64, covers *Covers, now time.Time) (tell bool) {
	if revision <= remembered {
		return false
	}
	if !g.Blocked {
		covers.HoldBack(now)
	}
	g.Blocked = true
	return true
}

// Confirm records that no second copy of the node runs.
func (g *OwnGuard) Confirm() { g.Blocked = false }

func (g *OwnGuard) MaySign() bool { return !g.Blocked }
