package mesh

import (
	"slices"
	"testing"
	"time"
)

// netWaitsOf gives the runner for the cases about new nodes and about the waits of MSH-035 and MSH-036.
func netWaitsOf(c netCase) func(*testing.T, netCase) any {
	for _, x := range []struct {
		member string
		run    func(*testing.T, netCase) any
	}{{"copies", netRunNew}, {"returned", netRunReturned}, {"readings", netRunReturned}, {"brought", netRunBrought}, {"checks", netRunChecks},
		{"asks_one_of", netRunAsks}, {"former_contacts", netRunTries}, {"contacts_then", netRunAgain}, {"passed", netRunSlot}} {
		if c.has(x.member) {
			return x.run
		}
	}
	for _, name := range []string{"due", "ran_last", "life", "copies_and_refusals", "first_turn"} {
		if c.has(name) {
			return func(t *testing.T, _ netCase) any { t.Skip("in package node"); return nil }
		}
	}
	return nil
}

func netRunNew(t *testing.T, c netCase) any {
	var copies map[string]int
	var before []int64
	c.read(t, "copies", &copies)
	c.read(t, "before_the_start", &before)
	least := -1
	for _, n := range copies {
		if least < 0 || n < least {
			least = n
		}
	}
	acted := int(c.number(t, "actions"))
	for _, passed := range before {
		if passed < 3600 && !c.has("before_the_card") {
			acted++
		}
	}
	acted -= int(c.number(t, "before_the_card"))
	fresh := IsNew(acted, int(c.number(t, "live")), least)
	if c.has("first_contact") {
		return netObject{"at_once": fresh && c.number(t, "actions") == 0 && least >= 0 && least < copiesFew}
	}
	return netObject{"new": fresh}
}

// netWaitsRun gives the waits after the publication and after each turn, when each comes in time.
func netWaitsRun(w *Waits, turns int, turn func(i int, now time.Time)) []int64 {
	waits, now := []int64{}, netEpoch
	for i := range turns {
		waits = append(waits, int64(max(w.Next.Sub(now), 0)/time.Second))
		now = now.Add(time.Duration(waits[i]) * time.Second)
		turn(i, now)
	}
	return append(waits, int64(max(w.Next.Sub(now), 0)/time.Second))
}

func netRunReturned(t *testing.T, c netCase) any {
	var returned []int
	c.read(t, "returned", &returned)
	for range c.number(t, "readings") - 1 {
		returned = append(returned, 8)
	}
	var w Waits
	w.Published(netEpoch)
	return netObject{"waits": netWaitsRun(&w, len(returned), func(i int, now time.Time) { w.Read(returned[i], now) })}
}

func netRunBrought(t *testing.T, c netCase) any {
	var brought []string
	c.read(t, "brought", &brought)
	var w Waits
	return netObject{"waits": netWaitsRun(&w, len(brought), func(i int, now time.Time) {
		switch brought[i] {
		case "interrupted":
			// The contact retry is separate. No copy completed (MSH-028, MSH-036).
		case "new", "nothing", "more":
			w.Copied(brought[i] == "new", brought[i] == "more", now)
		default:
			t.Fatalf("unknown copy result %q", brought[i])
		}
	})}
}

func netRunChecks(t *testing.T, c netCase) any {
	var checks [][2]int
	c.read(t, "checks", &checks)
	var w Waits
	return netObject{"waits": netWaitsRun(&w, len(checks), func(i int, now time.Time) { w.Checked(checks[i][0], checks[i][1], now) })}
}

func netRunAsks(t *testing.T, c netCase) any {
	var list []struct {
		ID         string
		Heard      int64
		Region     *Region
		Retry      *int64
		Unanswered int
	}
	c.read(t, "asks_one_of", &list)
	table := NewTable("self", "m", c.region(t, "own"), nil)
	for i, x := range list {
		peer := netPeer(x.ID, i, i+1, x.Region)
		contact := netProof(peer)
		contact.Answered, contact.Unanswered = netAt(-x.Heard), x.Unanswered
		if x.Retry != nil {
			contact.Fails, contact.Retry = []time.Time{netAt(-30)}, netAt(*x.Retry)
		}
		table.contacts[x.ID] = &contact
		table.aged = append(table.aged, &contact)
	}
	one, about, ok := table.AskOne(netEpoch)
	if c.has("alone") {
		one, about, ok = table.AskLast(netEpoch)
	}
	if !ok {
		return netObject{"asked": nil, "region": nil}
	}
	return netObject{"asked": one.ID, "region": about}
}

func netRunTries(t *testing.T, c netCase) any {
	switch {
	case TriesFormer(int(c.number(t, "former_contacts")), netAt(-c.number(t, "last_one")), netEpoch):
		return netObject{"tried": "former contact"}
	case c.number(t, "candidates") > 0:
		return netObject{"tried": "candidate"}
	}
	return netObject{"tried": nil}
}

func netRunAgain(t *testing.T, c netCase) any {
	var then, now []string
	var passed *int64
	c.read(t, "contacts_then", &then)
	c.read(t, "contacts_now", &now)
	c.read(t, "last_time", &passed)
	set, last := map[string]bool{}, time.Time{}
	for _, id := range then {
		set[id] = true
	}
	if passed != nil {
		last = netAt(-*passed)
	}
	return netObject{"due": LooksAgain(int(c.number(t, "known_copies")), set, now, last, netEpoch)}
}

func netRunSlot(t *testing.T, c netCase) any {
	return netObject{"after": int64(SlotWait(c.boolean(t, "withdrawn"), netAt(-c.number(t, "passed")), netEpoch) / time.Second)}
}

func netRunNextNeighbour(t *testing.T, c netCase) any {
	var passed, waits map[string]int64
	var soon []string
	c.read(t, "passed", &passed)
	c.read(t, "waits", &waits)
	c.read(t, "soon", &soon)
	s := Neighbours{All: map[string]*Neighbour{}}
	for name, n := range passed {
		x := &Neighbour{Last: netAt(-n), Soon: slices.Contains(soon, name)}
		x.Next = x.Last.Add(time.Duration(waits[name]) * time.Second)
		s.All[name] = x
	}
	own := *c.region(t, "own")
	i, ok := s.Next(own, netEpoch)
	if !ok {
		return netObject{"next": nil}
	}
	return netObject{"next": own.Neighbour(i)}
}

// netRunOffers goes through the answered nodes like publishKey in package node.
func netRunOffers(t *testing.T, c netCase) any {
	var nodes []struct {
		ID            string
		Region        *Region
		Group         string
		Returned      bool
		Status        any    // a word, or an error
		KeptBefore    *int64 `json:"kept_before"`
		RefusedBefore *int64 `json:"refused_before"`
	}
	c.read(t, "answered", &nodes)
	l, returned, at := &Lookup{target: *c.region(t, "key")}, 0, map[string]int{}
	for i, x := range nodes {
		q := &question{namedNode: namedNode{Peer: Peer{ID: x.ID, Region: x.Region}, group: x.Group, level: Level(x.Region, l.target, int(c.number(t, "reference_bits")))}}
		l.answered, at[x.ID] = append(l.answered, q), i
		if x.Returned {
			returned++
		}
	}
	offered, known, placing := []string{}, returned, l.Placing()
	for p, ok := placing.Next(); ok; p, ok = placing.Next() {
		x := nodes[at[p.ID]]
		if x.Returned {
			placing.Kept(x.Group)
			continue
		}
		if x.RefusedBefore != nil && RefusalWait(netAt(-*x.RefusedBefore), netEpoch) {
			continue
		}
		over := x.KeptBefore != nil
		if over && !GetsAgain(netAt(-*x.KeptBefore), netEpoch, returned) {
			continue
		}
		if offered = append(offered, x.ID); (x.Status == "kept" || x.Status == "known") && !over {
			placing.Kept(x.Group)
			known++
		}
	}
	return netObject{"offered": offered, "known_copies": known}
}

func TestRefusalAtOneDay(t *testing.T) {
	if !RefusalWait(netAt(-86399), netEpoch) || RefusalWait(netAt(-86400), netEpoch) || RefusalWait(time.Time{}, netEpoch) {
		t.Fatal("expected the wait to end exactly one day after NOT_WANTED")
	}
}
