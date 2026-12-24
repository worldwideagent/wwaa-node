package mesh

import (
	"math"
	"time"
)

const (
	clockSlack  = 300 * time.Second // the difference that a clock may have (MSH-031)
	clockUnsure = 24 * time.Hour    // switched off for longer than this, a node does not trust its clock alone
)

// since is the time from at to now. An instant that lies ahead of the clock by more
// than 300 s was stored with a wrong clock. Nobody knows how long ago it was, so it
// counts as very long ago. Otherwise a contact would be live for years after the
// clock was set right.
func since(at, now time.Time) time.Duration {
	if d := now.Sub(at); d >= -clockSlack {
		return d
	}
	return math.MaxInt64
}

// notAhead is at, or now when at was stored with a clock that was ahead. A wait that
// began then begins again now, and does not last until the wrong date comes.
func notAhead(at, now time.Time) time.Time {
	if at.After(now) {
		return now
	}
	return at
}

// Reasons for which the operator is told about the clock.
const (
	ClockWentBack = "CLOCK_BEFORE_STORED" // more than 300 s earlier than the last stored instant
	ClockJumped   = "CLOCK_JUMPED"        // against the clock that only runs forward
	ClockDiffers  = "CLOCK_DIFFERS"       // from most live contacts, or from most answers when there is none
	ClockAhead    = "CLOCK_AHEAD"         // a start more than a day later than the stored instant
)

// ClockGuard compares the wall clock with a clock that only runs forward, with
// the last instant that the node stored, and with its contacts (MSH-031).
type ClockGuard struct {
	Stored  time.Time `json:"stored"`  // the last instant that the node stored
	Blocked string    `json:"blocked"` // why the operator has to confirm the time, or ""

	started  bool
	unsure   bool // kept so a stored guard from an older program still refuses to delete
	holdSign bool // a step back of at most 300 s: sign nothing until the stored instant
	wall     time.Time
	steady   time.Duration
	differs  bool
	answers  map[string]clockAnswer // the last answer of each contact since the start
}

type clockAnswer struct{ away, offset, steady time.Duration }

// Heard notes the clock of a contact from its answer. Only its last answer counts.
func (g *ClockGuard) Heard(id string, asOf, wall time.Time, steady time.Duration) {
	if g.answers == nil {
		g.answers = map[string]clockAnswer{}
	}
	g.answers[id] = clockAnswer{wall.Round(0).Sub(asOf), offsetOf(wall, steady), steady}
}

func offsetOf(wall time.Time, steady time.Duration) time.Duration {
	return time.Duration(wall.UnixNano()) - steady
}

// Recent gives how far the wall clock of the last look is from the clocks of the recent contacts, each carried on by the
// clock that only runs forward. An answer does not count when the wall clock has moved by more than 300 seconds
// against that clock since then, as it does when the machine sleeps. has tells whether somebody is still a contact.
func (g *ClockGuard) Recent(has func(id string) bool) (all []time.Duration) {
	for id, a := range g.answers {
		if !has(id) || g.steady-a.steady >= recentFor {
			delete(g.answers, id)
			continue
		}
		if moved := offsetOf(g.wall, g.steady) - a.offset; moved.Abs() <= clockSlack {
			all = append(all, a.away+moved)
		}
	}
	return all
}

// Look compares the clocks. steady is the reading of the clock that only runs
// forward, from any zero that stays the same while the program runs. The result
// is the reason to tell the operator now, or "".
//
// The wall clock is in doubt when it is more than 300 seconds earlier than the
// stored instant, at a start more than a day later, or jumps by more than 300
// seconds. Until that ends, the node does not sign, does not delete because a
// period ended, and keeps the stored instant (MSH-031). A start that far ahead
// is also the clock of MSH-062, so no valid record is destroyed and the operator
// is told. A smaller step back only stops signing until the stored instant.
func (g *ClockGuard) Look(wall time.Time, steady time.Duration) (tell string) {
	// time.Now has the forward clock inside too, and Sub and Before prefer it. With it
	// nobody would see that the wall clock was set.
	wall = wall.Round(0)
	switch {
	case !g.started && !g.Stored.IsZero() && wall.Sub(g.Stored) > clockUnsure:
		tell = ClockAhead
	case wall.Before(g.Stored) && g.Stored.Sub(wall) > clockSlack:
		tell = ClockWentBack
	case wall.Before(g.Stored):
		g.holdSign = true
	case g.started && (wall.Sub(g.wall)-(steady-g.steady)).Abs() > clockSlack:
		tell = ClockJumped
	}
	g.started, g.wall, g.steady = true, wall, steady
	if tell != "" {
		g.Blocked = tell
		g.holdSign = false
	}
	if g.Blocked != "" {
		return tell
	}
	if !wall.Before(g.Stored) {
		g.holdSign = false
	}
	if !g.unsure && !g.holdSign {
		g.Stored = wall
	}
	return ""
}

// Contacts takes the difference between the wall clock and `as_of`. live is false
// when there is no live contact and the list is the nodes that answered: they can
// show that the clock differs, and they do not end a doubt. When most differ by
// more than 300 seconds the operator is told and nothing is deleted, but the node
// goes on working. A doubt ends only once the wall clock is past the stored instant
// and within 300 seconds of most live contacts, and of at least one.
func (g *ClockGuard) Contacts(differences []time.Duration, live bool) (tell string) {
	far := 0
	for _, d := range differences {
		if d.Abs() > clockSlack {
			far++
		}
	}
	g.differs = 2*far > len(differences)
	close := len(differences) - far
	if live && close >= 1 && 2*close > len(differences) && g.wall.After(g.Stored) {
		g.Blocked, g.unsure, g.holdSign = "", false, false
		g.Stored = g.wall
	}
	if g.differs {
		return ClockDiffers
	}
	return ""
}

// Confirm records that the operator has confirmed the time that the wall clock
// showed at the last look. A stored instant ahead of that time is set to it.
func (g *ClockGuard) Confirm() {
	g.Stored, g.Blocked, g.unsure, g.holdSign = g.wall, "", false, false
}

// Reasons gives everything about the clock that the operator has to see now.
func (g *ClockGuard) Reasons() (all []string) {
	if g.Blocked != "" {
		all = append(all, g.Blocked)
	}
	if g.differs {
		all = append(all, ClockDiffers)
	}
	return all
}

// MaySign tells whether the node may sign. A small step back stops it until the
// stored instant, and a doubt stops it until the operator or the live contacts end it.
func (g *ClockGuard) MaySign() bool { return g.Blocked == "" && !g.holdSign }

// MayDelete tells whether a record may be deleted because its period ended.
func (g *ClockGuard) MayDelete() bool { return g.Blocked == "" && !g.differs && !g.unsure }
