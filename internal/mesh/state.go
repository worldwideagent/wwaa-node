package mesh

import "time"

// States and reasons of MSH-027.
const (
	StateOff     = "off"
	StateSeeking = "seeking"
	StateLinked  = "linked"
	StateJoined  = "joined"

	FewContacts  = "FEW_CONTACTS"
	FewNetworks  = "FEW_NETWORKS"
	SingleSource = "SINGLE_SOURCE"
	NotFindable  = "NOT_FINDABLE"
)

const (
	liveFor      = 30 * time.Minute
	recentFor    = 24 * time.Hour
	readBackFor  = 24 * time.Hour
	joinContacts = 4
	joinGroups   = 3
	joinSources  = 2
	joinReadBack = 3
)

// Live tells whether a proven contact answered within the last 30 minutes.
func (c *Contact) Live(now time.Time) bool {
	return !c.Answered.IsZero() && since(c.Answered, now) < liveFor
}

// Recent tells whether a proven contact answered within the last 24 hours, also before this program started (MSH-027).
// The clock of MSH-031 counts only answers since the start: ClockGuard.Heard keeps them in memory alone.
func (c *Contact) Recent(now time.Time) bool {
	return !c.Answered.IsZero() && since(c.Answered, now) < recentFor
}

// StateOf is the state of a node with the reasons, in the order of the table of
// MSH-027. readBack has, for each covering node from which the node read back
// its own record, the instant when it did so last.
func StateOf(on bool, contacts []*Contact, hasOwnRecord bool, readBack []time.Time, now time.Time) (state string, reasons []string) {
	return nodeState(on, contacts, (*Contact).Live, hasOwnRecord, readBack, now)
}

// StateRecent is StateOf with the address groups and sources of the contacts of 24 hours. With the waits of
// MSH-036 only a few contacts are live at a time, and most healthy nodes would show SINGLE_SOURCE.
func StateRecent(on bool, contacts []*Contact, hasOwnRecord bool, readBack []time.Time, now time.Time) (state string, reasons []string) {
	return nodeState(on, contacts, (*Contact).Recent, hasOwnRecord, readBack, now)
}

func nodeState(on bool, contacts []*Contact, counts func(*Contact, time.Time) bool, hasOwnRecord bool, readBack []time.Time, now time.Time) (state string, reasons []string) {
	if !on {
		return StateOff, nil
	}
	live, pinned := 0, 0
	groups, sources := map[string]bool{}, map[string]bool{}
	for _, c := range contacts {
		if c.Live(now) {
			live++
			if c.PinMatched {
				pinned++
			}
		}
		if !c.PinMatched || !counts(c, now) {
			continue
		}
		if c.Used.Binding != RelayBinding {
			groups[c.Group] = true
		}
		for _, s := range c.Sources {
			sources[s] = true
		}
	}
	fresh := 0
	for _, at := range readBack {
		if since(at, now) < readBackFor {
			fresh++
		}
	}
	for _, test := range []struct {
		failed bool
		reason string
	}{
		{pinned < joinContacts, FewContacts},
		{len(groups) < joinGroups, FewNetworks},
		{len(sources) < joinSources, SingleSource},
		{hasOwnRecord && fresh < joinReadBack, NotFindable},
	} {
		if test.failed {
			reasons = append(reasons, test.reason)
		}
	}
	switch {
	case live == 0:
		return StateSeeking, reasons
	case len(reasons) > 0:
		return StateLinked, reasons
	default:
		return StateJoined, nil
	}
}
