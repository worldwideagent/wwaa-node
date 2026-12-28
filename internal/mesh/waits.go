package mesh

import (
	"cmp"
	"slices"
	"time"
)

// The waits of MSH-035 and MSH-036: what a node looks at again and again, and finds
// unchanged, it looks at less and less often.
const (
	waitFirst   = time.Hour
	waitMost    = 8 * time.Hour
	readFirst   = 15 * time.Minute // after a key was published
	contactGap  = 10 * time.Minute // between two lookups of one key because of a new contact
	copiesFew   = 4                // with fewer known copies a key does not wait for a new contact
	copyRest    = 24 * time.Hour   // before a node that does not return a revision gets it again
	regionGap   = time.Hour        // MSH-038: a neighbour region is checked at most so often
	answeredFor = 8 * time.Hour    // a contact that answered in this time counts in a check without a question
	quietFor    = 240 * time.Second
	liveWanted  = 5
	formerGap   = time.Hour
	newActions  = 12
)

// Waits has the turns of one thing: a key, a contact to copy from, or a neighbour
// region. The zero value was never looked at and is due.
type Waits struct {
	Step int       `json:"step,omitempty"` // turns since the waits began again, with the one that began them
	Next time.Time `json:"next,omitzero"`
}

// Due tells whether its turn has come. An instant that was stored with a clock that
// was ahead does not hold it up for longer than the longest wait.
func (w Waits) Due(now time.Time) bool { return !now.Before(w.Next) || w.Next.Sub(now) > waitMost }

// Nearly tells whether three quarters of the wait have passed. A node may then read a
// key back together with another one (MSH-035).
func (w Waits) Nearly(now time.Time) bool { return w.Due(now) || w.Next.Sub(now)*4 <= w.wait() }

// Turn sets the wait after a turn: 1, 2 and 4 hours, and then always 8. again tells that
// the waits begin again.
func (w *Waits) Turn(again bool, now time.Time) {
	if w.Step = min(w.Step+1, 4); again {
		w.Step = 1
	}
	w.Next = now.Add(w.wait())
}

func (w Waits) wait() time.Duration {
	if w.Step == 0 {
		return readFirst
	}
	return min(waitFirst<<(w.Step-1), waitMost)
}

// Published starts the waits of a key: the first reading follows after 15 minutes.
func (w *Waits) Published(now time.Time) { *w = Waits{Next: now.Add(readFirst)} }

// Read sets the wait after a key was read back. returned is the number of nodes that
// returned the record.
func (w *Waits) Read(returned int, now time.Time) { w.Turn(returned < copiesWanted, now) }

// Copied sets the wait of a contact after its turn in task 2. brought tells whether
// something new came. A contact that had more than it sent is due at once.
func (w *Waits) Copied(brought, more bool, now time.Time) {
	if w.Turn(brought || more, now); more {
		w.Next = now
	}
}

// AskForNotices gives notices one in ten copying actions while other
// records wait, or the next action when they are the only work (MSH-037).
func AskForNotices(since int, others bool) bool {
	return !others || since >= 9
}

// Checked sets the wait of a neighbour region after a check: gone is the number of
// contacts there that did not answer.
func (w *Waits) Checked(gone, count int, now time.Time) { w.Turn(gone > 0 || count < thinCount, now) }

// LooksAgain tells whether a key is due before its time, because the node has a contact
// that it did not have at the last lookup of this key (MSH-035). then has the contacts of
// that time, and last is when this rule caused a lookup of the key.
func LooksAgain(copies int, then map[string]bool, contacts []string, last, now time.Time) bool {
	return copies < copiesFew && (last.IsZero() || now.Sub(last) >= contactGap || last.After(now)) &&
		slices.ContainsFunc(contacts, func(id string) bool { return !then[id] })
}

// RefusalWait is separate from the wait for a copy that was not
// returned. A shortage of copies never shortens this day (MSH-035).
func RefusalWait(refused, now time.Time) bool {
	return !refused.IsZero() && now.Sub(refused) < copyRest
}

// GetsAgain tells whether a node that kept this revision and does not return it gets it
// once more in its turn. returned is how many nodes returned it in this lookup.
func GetsAgain(offered, now time.Time, returned int) bool {
	return returned < copiesFew || now.Sub(offered) >= copyRest
}

// SlotWait is the time until a change of a slot starts an action of its own. A
// withdrawal does not wait (MSH-035).
func SlotWait(withdrawn bool, last, now time.Time) time.Duration {
	if passed := now.Sub(last); !withdrawn && !last.IsZero() && passed < slotGap {
		return slotGap - max(passed, 0)
	}
	return 0
}

const slotGap = 600 * time.Second

// IsNew tells whether a node is new (MSH-036). acted is the number of its actions that
// began with a live contact, with those of the hour before the start, or since a person
// gave a card. least has the known copies of the key with the fewest, or a negative number
// when the node has no key to publish.
func IsNew(acted, live, least int) bool {
	return acted < newActions && live > 0 && (live < enoughLive || least >= 0 && least < copiesFew)
}

// Neighbours gives the neighbour regions their turns under MSH-038 with the waits of
// MSH-036. All is keyed by the text of the region, so that a region which is a neighbour
// again after a change of the own one goes on where it was.
type Neighbours struct {
	All map[string]*Neighbour `json:"all,omitempty"`
}

// Neighbour is what the node remembers about one neighbour region.
type Neighbour struct {
	Waits
	Last time.Time `json:"last,omitzero"` // the last check
	Done bool      `json:"done,omitempty"`
	Soon bool      `json:"soon,omitempty"` // the count was below 4, or a contact there lost its place
	Low  int       `json:"low,omitempty"`  // checks in a row with a count below 4
}

// neighboursKept is more than a region has neighbours, with those of some other regions.
const neighboursKept = 1024

func (s *Neighbours) of(r Region) *Neighbour {
	x := s.All[r.String()]
	if x == nil {
		x = &Neighbour{}
	}
	return x
}

func (s *Neighbours) due(r Region, now time.Time) bool {
	x := s.of(r)
	passed := now.Sub(x.Last)
	if x.Last.IsZero() || passed < 0 {
		return true
	}
	return passed >= regionGap && (x.Soon || x.Due(now))
}

// Next gives the i of the neighbour region whose turn it is, the nearest one first. In
// one round each region has one turn, and a round ends when no other region is due.
func (s *Neighbours) Next(own Region, now time.Time) (i int, ok bool) {
	second := -1
	for i := own.Bits - 1; i >= 0; i-- {
		r := own.Neighbour(i)
		switch {
		case !s.due(r, now):
		case !s.of(r).Done:
			return i, true
		case second < 0:
			second = i
		}
	}
	return second, second >= 0
}

// Begin notes that a region has its turn. When it had one in this round, a new one begins.
func (s *Neighbours) Begin(r Region) {
	if s.All == nil {
		s.All = map[string]*Neighbour{}
	}
	x := s.of(r)
	if x.Done {
		for _, y := range s.All {
			y.Done = false
		}
	}
	x.Done = true
	if s.All[r.String()] = x; len(s.All) > neighboursKept {
		s.forget(r)
	}
}

// forget removes the region that was checked longest ago.
func (s *Neighbours) forget(but Region) {
	oldest := ""
	for name, x := range s.All {
		if name != but.String() && (oldest == "" || cmp.Or(x.Last.Compare(s.All[oldest].Last), cmp.Compare(name, oldest)) < 0) {
			oldest = name
		}
	}
	delete(s.All, oldest)
}

// Checked applies Check to a region that all its contacts were asked about, and sets its wait.
func (s *Neighbours) Checked(i int, own Region, contacts []*Contact, candidatesLeft bool, gone int, now time.Time) (widen bool) {
	r := own.Neighbour(i)
	if s.All[r.String()] == nil {
		s.Begin(r)
	}
	x := s.All[r.String()]
	count := CountIn(r, own.Bits, contacts)
	widen, x.Low = Check(i, own, contacts, candidatesLeft, x.Low)
	x.Waits.Checked(gone, count, now)
	x.Last, x.Soon = now, count < thinnest
	return widen
}

// Lost notes that a contact with this region lost its place.
func (s *Neighbours) Lost(region *Region, own *Region) {
	if region == nil || own == nil || region.Contains(*own) || own.Contains(*region) {
		return
	}
	if x := s.All[own.Neighbour(Shared(*region, *own)).String()]; x != nil {
		x.Soon = true
	}
}

// CheckOf gives the contacts that a check of N(i) asks (MSH-038): those of ToCheck without
// the ones there that answered within the last 8 hours, which count without a question.
func (t *Table) CheckOf(i int, now time.Time) (ask []Contact) {
	if t.own == nil {
		return nil
	}
	n := t.own.Neighbour(min(i, max(t.own.Bits-1, 0)))
	return slices.DeleteFunc(t.ToCheck(i, now), func(c Contact) bool {
		return len(c.Fails) == 0 && c.There(n) && since(c.Answered, now) < answeredFor
	})
}

// There tells whether a contact is one of a neighbour region.
func (c *Contact) There(n Region) bool { return c.Region != nil && n.Contains(*c.Region) }

// CopyFrom tells whether a node copies from a contact with this region, and gives the
// smaller one of both regions (MSH-036). Only a contact with a region has one.
func CopyFrom(own Region, region *Region) (Region, bool) {
	switch {
	case region == nil:
		return Region{}, false
	case region.Contains(own):
		return own, true
	case own.Contains(*region):
		return *region, true
	}
	return Region{}, false
}

// AskOne chooses the contact of task 6, and the region for the question. about is nil when
// the node asks only for `near` (MSH-036).
func (t *Table) AskOne(now time.Time) (c Contact, about *Region, ok bool) {
	var over, longest *Contact
	heard, live := false, 0
	for _, x := range t.Contacts() {
		if x.Live(now) {
			live++
		}
		heard = heard || now.Sub(x.Answered) < quietFor
		switch {
		case !x.Due(now): // it failed or was busy, and its wait goes on
		case len(x.Fails) > 0:
			if over == nil || x.Retry.Before(over.Retry) {
				over = x
			}
		case longest == nil || x.Answered.Before(longest.Answered):
			longest = x
		}
	}
	best := over
	if best == nil && (!heard || live < liveWanted) {
		best = longest
	}
	return t.askAbout(best)
}

// AskLast chooses the contact that a node without a live contact asks, of those whose wait under MSH-028 is over: the one
// with the fewest questions since its last answer, and of several the one heard from last (MSH-036). So nobody is
// asked again before all were asked, and dead contacts cannot keep the node from one that still runs. The question is that of AskOne.
func (t *Table) AskLast(now time.Time) (Contact, *Region, bool) {
	var last *Contact
	for _, x := range t.Contacts() {
		if x.Due(now) && (last == nil || x.Unanswered < last.Unanswered || x.Unanswered == last.Unanswered && x.Answered.After(last.Answered)) {
			last = x
		}
	}
	return t.askAbout(last)
}

func (t *Table) askAbout(best *Contact) (c Contact, about *Region, ok bool) {
	if best == nil {
		return Contact{}, nil, false
	}
	if t.own != nil && best.Region != nil {
		r, own := CopyFrom(*t.own, best.Region)
		if !own {
			r = t.own.Neighbour(Shared(*best.Region, *t.own))
		}
		about = &r
	}
	return *best, about, true
}

// TriesFormer tells whether task 6 tries a former contact in place of a candidate.
func TriesFormer(former int, last, now time.Time) bool {
	return former > 0 && (last.IsZero() || last.After(now) || now.Sub(last) >= formerGap)
}
