package node

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	copyItems   = 64        // records named in one answer of a copy
	copyReserve = 24 * 1024 // for these names, for the nodes in the answer and for the question
)

// copyFrom remembers how far everything of one contact was copied (MSH-037).
type copyFrom struct {
	After        [len(copyOrder)]string
	AfterBinding [len(copyOrder)]string
	Whole        bool // all was copied once
	Covers       bool // the last answer had covers true
	Last         time.Time

	Missing []listedItem `json:",omitempty"` // what did not fit into an answer. It is fetched by name before the next question
	Waits   mesh.Waits   // with -waits long: when it has its turn again (MSH-036)
	Region  string       // with -waits long: what was copied, the smaller one of both regions

	reached bool // the last question had the end of the list, and the other node covers the region
}

type listedItem struct {
	Name string
	Size int64
}

// copyOrder is the order of MSH-037. A question can ask for types, but not for
// withdrawals alone, so these come with the node records and with the rest.
var copyOrder = [...][]string{
	{"wwap.identity", "wwap.revocation"},
	{"wwap.book", "wwap.checkpoint", "wwap.cosign", "wwap.turn"},
	{"wwap.node"},
	nil,
}

// Run starts the node and returns when it was stopped.
func (n *Node) Run() error {
	n.running.Store(true)
	defer n.running.Store(false)
	defer n.Close()
	if err := n.runBody(); err != nil {
		return err
	}
	<-n.ctx.Done() // a node that leaves still publishes its withdrawals
	return nil
}

func (n *Node) runBody() error {
	done, ok := n.enterTask()
	if !ok {
		return nil
	}
	defer done()
	if err := n.server.listen(n.cfg.Listen); err != nil {
		return fmt.Errorf("the listen address cannot be opened: %w", err)
	}
	if n.cfg.Real {
		if err := n.ControlSocket(); err != nil {
			return err
		}
		if err := n.joinSaved(); err != nil {
			n.log("warning", obj{"msg": fmt.Sprintf("The joining card in the data folder cannot be used: %v. Get a new one and use join.", err)})
		}
	}
	n.log("start", obj{"id": n.self.ID, "suite": n.cfg.Suite, "mesh": n.cfg.Mesh, "speed": n.cfg.Speed, "checks": labChecks, "switches": n.cfg.switched(), "again": n.again})
	n.log("listening", obj{"addr": n.cfg.Listen})
	if n.cfg.Real {
		if warning := keyReminder(n.cfg.Dir, n.clock.Now()); warning != "" {
			n.log("warning", obj{"msg": warning})
		}
		if warning := n.delegationWarning(n.clock.Now()); warning != "" {
			n.log("warning", obj{"msg": warning})
		}
		if len(n.cfg.Addresses) > 0 && n.reached.IsZero() {
			n.log("warning", obj{"msg": "No other node has reached a published address yet."})
		}
	}
	for _, t := range n.self.signed {
		n.log("renewed", obj{"type": t, "revision": nil, "changed": true})
	}
	n.mu.Lock()
	why := n.blockedLocked()
	n.mu.Unlock()
	if n.cfg.Real && why != "" {
		n.log("warning", obj{"msg": blockedWarning(why)})
	}
	n.tell(why)
	if n.cfg.Real { // before the first signature: own records without node.json mean that the clock is in doubt
		_ = n.save()
	}
	if err := n.signRecords(); err != nil {
		n.fail("SIGN", err)
	}
	n.startTask(n.watch)
	if n.cfg.Real {
		n.startTask(func() { n.watchNetwork(machineAddresses, networkEvery) })
	}
	n.startTask(n.begin)
	n.background()
	return nil
}

// shouldBootWait tells whether this start waits a random 0 to 60 seconds before its
// first attempt (MSH-028). A real node waits only when the computer started less than
// 10 minutes ago (or uptime cannot be found out), and never on a first start with a card.
func (n *Node) shouldBootWait() bool {
	if !n.cfg.BootWait || !n.self.old {
		return false
	}
	if !n.cfg.Real {
		return true
	}
	n.mu.Lock()
	remembered := len(n.table.Contacts())+len(n.table.Former()) > 0
	n.mu.Unlock()
	if !remembered {
		return false
	}
	return recentBoot(n.uptime)
}

// begin takes the ways in of MSH-025: remembered contacts, and the entries by hand.
//
// With -boot-wait a start counts as one of the machine, and no attempt of any kind comes
// before a random time of 0 to 60 s (MSH-028). A node that never ran before begins at
// once with the card or the address that a person gave it (MSH-025).
//
// With -again timer a node that ran a moment ago does neither at once: a program that crashes and starts again every
// few seconds would ask all its contacts each time. It only tries the entries by hand whose wait is over.
func (n *Node) begin() {
	defer close(n.begun)
	if n.shouldBootWait() {
		n.mu.Lock()
		first := mesh.FirstAttemptWait(n.rnd)
		n.mu.Unlock()
		n.sleep(first)
	}
	close(n.ready)
	if n.working.Err() != nil {
		return
	}
	n.mu.Lock()
	known := n.table.Contacts()
	if known = known[:min(len(known), 8)]; n.again { // the others get their turn with the timer and with lookups
		for _, c := range known {
			n.greet = append(n.greet, c.ID)
		}
		known = nil
	}
	n.mu.Unlock()
	var wait sync.WaitGroup
	turn := make(chan struct{}, mesh.AttemptsAtOnce)
	run := func(f func()) {
		turn <- struct{}{}
		wait.Go(func() { defer func() { <-turn }(); f() })
	}
	for _, c := range known {
		if c.Used.Binding == onion.GroupName {
			_ = n.startTask(func() { _ = n.prove(as(n.working, "contact", "timer"), c.Peer(), "") })
			continue
		}
		run(func() { _ = n.prove(as(n.working, "contact", "timer"), c.Peer(), "") })
	}
	for _, h := range n.handsDue() {
		run(func() { n.report("hand", n.proveHand(n.working, h)) })
	}
	wait.Wait()
	n.publishSoon()
}

func (n *Node) report(what string, err error) {
	if err != nil {
		n.log("not_proven", obj{"what": what, "code": wwap.CodeOf(err), "msg": err.Error()})
	}
}

// handsDue gives the entries by hand that nobody has answered yet and that may be tried
// now. For 24 hours they follow the row "Retry of a contact" of MSH-028, 30 s doubled each
// time, so that a node which starts a moment before the nodes that its operator named is
// not alone for 600 s. After that the row for all other hosts holds, 3 times in 24 hours.
// An entry whose name is not known yet has its lookup started and comes the next time.
func (n *Node) handsDue() (out []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock.Now()
	for a, h := range n.hands {
		if h.ID != "" || h.busy || now.Before(h.Next) {
			continue
		}
		addr := handAddress(a)
		if ip, _ := n.locate(addr); ip.IsValid() && (h.given(now) || n.table.MayAttemptAt(n.hostKey(ip), addr.Address, "", now)) {
			out = append(out, a)
		}
	}
	return out
}

// hostKey is the text under which attempts at a host are counted (MSH-028).
func (n *Node) hostKey(ip netip.Addr) string {
	if n.table.Now {
		return mesh.HostSpan(ip)
	}
	return mesh.HostKey(ip)
}

func (n *Node) sleep(d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case <-time.After(n.clock.Real(d)):
	case <-n.working.Done():
	}
}

// watch looks at the clocks (MSH-031), deletes what has ended and stores the state.
func (n *Node) watch() {
	last := ""
	for i := 1; ; i++ {
		select {
		case <-time.After(time.Second):
		case <-n.working.Done():
			return
		}
		n.mu.Lock()
		now := n.clock.Now()
		tell := n.guard.Look(now, n.clock.Forward())
		// Live contacts are asked even while the clock is in doubt, because their
		// agreement is what ends it (MSH-031). Without one, the nodes that answered
		// are not kept as a separate list here.
		var away []time.Duration
		if n.rules.long {
			away = n.guard.Recent(func(id string) bool { return n.table.Get(id) != nil })
		} else {
			for _, c := range n.table.Live(now) {
				if x := n.info[c.ID]; x != nil {
					away = append(away, x.Away)
				}
			}
		}
		if ct := n.guard.Contacts(away, true); tell == "" {
			tell = ct
		}
		if n.guard.Blocked != "" { // also a doubt that began when the node was opened
			tell = n.guard.Blocked
		}
		if i%10 == 0 && n.guard.MayDelete() {
			n.hold.Expire(now)
		}
		if i%10 == 0 {
			n.pruneForeignLocked(now)
		}
		full := n.fullLocked(now)
		state, reasons := n.state(now)
		ahead, quiet := n.hold.Ahead(), n.maySign() == nil
		n.mu.Unlock()
		if full {
			n.narrow()
		}
		if tell != "" || quiet {
			n.tell(tell)
		}
		if ahead != nil { // somebody has put or copied it here
			n.meetOwn(ahead)
		}
		if n.signDue() {
			if err := n.signRecords(); err != nil {
				n.fail("SIGN", err)
			}
			n.publishSoon()
		}
		if line := fmt.Sprint(state, reasons); line != last {
			last = line
			n.log("state", obj{"state": state, "reasons": reasons})
		}
		if n.live() == 0 {
			for _, h := range n.handsDue() {
				n.startTask(func() { n.report("hand", n.proveHand(n.working, h)); n.publishSoon() })
			}
		}
		// A contact that is only in memory would be lost with the power, so a change is stored at once.
		if n.changed.Swap(false) || i%15 == 0 {
			_ = n.save()
		}
	}
}

// ---- the one timer (MSH-036) ----

func (n *Node) background() {
	select {
	case <-n.begun: // the first action follows the start
	case <-n.working.Done():
	}
	n.noteLiveContact()
	for n.working.Err() == nil {
		n.mu.Lock()
		now := n.clock.Now()
		live, fresh := len(n.table.Live(now)), n.isNew(now)
		known := len(n.table.Contacts())
		if n.actionCounts(known, live) {
			n.countAction(now, fresh)
		}
		task := n.nextTask(now, live, fresh && known > 0)
		odd, former := n.timer.Odd, n.timer.Former
		done := newLoad(mesh.ActionLimit(live))
		done.meet, n.tookNow = n.tookNow, false
		n.mu.Unlock()
		ctx, cancel := context.WithTimeout(withPurpose(n.working, purpose{load: done}), 60*time.Second)
		try := func() bool { return n.actTry(ctx) }
		if live == 0 && n.rules.long {
			try = func() bool { return n.actAlone(ctx, !odd) }
		}
		if task == mesh.TaskCandidate && !try() && fresh && known > 0 {
			task = mesh.TaskPublish // there was nobody to try, and a new node publishes at every other action
		}
		n.act(ctx, task, former, fresh)
		cancel()
		moved := done.bytes.Load()
		n.mu.Lock()
		now4 := len(n.table.Live(n.clock.Now()))
		wait := mesh.Wait(now4, moved, n.rnd)
		if fresh && (now4 < 4 || n.poor()) {
			wait = mesh.WaitNew(now4, moved, n.rnd)
		}
		if n.nowRush {
			wait = 0 // the one publish of -quick ,now follows this action at once
		}
		n.mu.Unlock()
		more := obj{"task": task, "bytes": moved, "largest": done.largest.Load(), "live": live, "wait_ms": wait.Milliseconds(), "odd": odd, "new": fresh}
		if region := done.region.Load(); region >= 0 {
			more["i"] = region
		}
		n.log("action", more)
		n.await(wait)
	}
}

// await waits out the pause after an action. With -quick ,now the first live contact ends that pause.
// The boot wait and other pauses use sleep, so a contact does not cut them short.
func (n *Node) await(d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case <-time.After(n.clock.Real(d)):
	case <-n.working.Done():
	case <-n.hurry:
	}
}

// isNew is the rule for new nodes of MSH-036, switched on with -quick 12: in its first 12 actions after a start a node
// is new as long as it has fewer than 4 live contacts, or a key of its own records has fewer than 4 known copies.
// With -final the node is new only while an action begins with a live contact (MSH-036).
func (n *Node) isNew(now time.Time) bool {
	live := len(n.table.Live(now))
	if n.cfg.Final && live == 0 {
		return false
	}
	return n.acted < n.rules.quick && (live < 4 || n.poor())
}

// actionCounts tells whether this action is one of the 12. With -final only an action that begins with a live
// contact counts. Otherwise -quick ,met counts one that had a contact or a candidate, and without ,met every action.
func (n *Node) actionCounts(known, live int) bool {
	if n.cfg.Final {
		return live > 0
	}
	return known+n.table.Candidates() > 0 || !n.rules.met
}

// countAction counts one action, and keeps its instant while the node is new.
func (n *Node) countAction(now time.Time, fresh bool) {
	if n.acted++; fresh {
		n.young = append(n.young, now)
		n.changed.Store(true)
	}
}

// goOn is the start of a node that ran before. The actions as a new node in the hour before count on, so that a program
// that crashes again and again does not begin with 12 quick ones each time. last is the last instant that it stored.
func (n *Node) goOn(young []time.Time, last, now time.Time) {
	for _, at := range young {
		if at.After(now) { // stored with a clock that was ahead
			at = now
		}
		if now.Sub(at) < time.Hour {
			n.young = append(n.young, at)
		}
	}
	n.acted = len(n.young)
	n.again = n.rules.timer && !last.IsZero() && now.Sub(last) < time.Hour
	n.changed.Store(true) // this start is stored within a second
}

// nextTask gives the task of the next action. A new node publishes in place of a task, which keeps its turn.
// With -final and no live contact every action is a try (MSH-036). With -quick ,now the first action after the
// first live contact is a publish, and the timer is not moved, so the turns after that one stay the normal ones.
func (n *Node) nextTask(now time.Time, live int, publish bool) int {
	if n.takeNow(live) {
		if n.rules.long {
			n.timer.Turn(nil, live, true, true, n.rnd)
		}
		return mesh.TaskPublish
	}
	if n.rules.long {
		return n.timer.Turn(n.work(now), live, publish, false, n.rnd)
	}
	before := n.timer
	next := n.timer.Next
	if n.cfg.Final {
		next = n.timer.NextFinal
	}
	task := next(n.work(now), live, n.rnd)
	if publish && task != mesh.TaskCandidate {
		n.timer.Replaced(before)
		return mesh.TaskPublish
	}
	return task
}

// takeNow is the one immediate publish of -quick ,now. The caller holds mu. Next is not called, so this action
// stands in front of the timer and the task that would have had the next turn keeps it, including a candidate turn.
func (n *Node) takeNow(live int) bool {
	if !n.nowRush && !(n.rules.now && !n.nowDone && live > 0) {
		return false
	}
	if !n.nowRush && n.rules.long && !(n.isNew(n.clock.Now()) && n.poor()) {
		n.nowDone = true
		return false
	}
	n.nowDone, n.nowRush, n.tookNow = true, false, true
	n.drainHurry()
	return true
}

// armNow arms that publish the first time this start has a live contact. A second contact, at the same moment or
// later, does not. The caller holds mu. The send does not block: the channel holds one signal.
func (n *Node) armNow() {
	if n.hurry == nil || n.nowDone || len(n.table.Live(n.clock.Now())) == 0 {
		return
	}
	if n.nowDone = true; n.rules.long && !(n.isNew(n.clock.Now()) && n.poor()) {
		return // only a new node with fewer than 4 known copies of a key does this (MSH-036)
	}
	n.nowRush = true
	select {
	case n.hurry <- struct{}{}:
	default:
	}
}

// drainHurry drops the wake signal once the immediate publish has been taken, so the wait after it stays normal.
func (n *Node) drainHurry() {
	select {
	case <-n.hurry:
	default:
	}
}

// work tells which tasks have something to do.
func (n *Node) work(now time.Time) map[int]bool {
	if n.rules.long {
		check := n.checking != nil
		if own := n.table.Own(); own != nil && !check {
			_, check = n.regions.Next(*own, now)
		}
		_, _, asks := n.table.AskOne(now)
		return map[int]bool{
			mesh.TaskPublish: n.keysDue(now),
			mesh.TaskCopy:    !n.covers.Full && n.nextCopy(now) != nil,
			mesh.TaskCheck:   check,
			mesh.TaskNear:    asks || n.table.Candidates() > 0 || mesh.TriesFormer(len(n.table.Former()), n.formerAt, now),
		}
	}
	return map[int]bool{
		mesh.TaskPublish: len(n.records) > 0 && len(n.table.Contacts()) > 0,
		mesh.TaskCopy:    n.nextCopy(now) != nil,
		mesh.TaskCheck:   n.table.Own() != nil && n.table.Own().Bits > 0,
		mesh.TaskNear:    len(n.table.Contacts())+n.table.Candidates()+len(n.table.Former()) > 0,
	}
}

func (n *Node) act(ctx context.Context, task int, former, fresh bool) {
	switch task {
	case mesh.TaskPublish:
		n.actPublish(ctx, fresh)
	case mesh.TaskCopy:
		n.actCopy(ctx, "")
	case mesh.TaskCheck:
		if n.rules.long {
			n.actCheckLong(ctx)
			return
		}
		n.actCheck(ctx)
	case mesh.TaskNear:
		if n.rules.long {
			n.actNearLong(ctx)
			return
		}
		n.actNear(ctx)
		if former {
			n.tryFormer(ctx)
		} else {
			n.tryCandidate(ctx)
		}
	}
}

// actTry is the action of a node with fewer than 4 live contacts that brings another one. It is false when there was
// nobody to try.
func (n *Node) actTry(ctx context.Context) bool {
	return n.tryRemembered(ctx) || n.tryCandidate(ctx) || n.tryFormer(ctx)
}

// actAlone is the action of a node without a live contact under -waits long: in turn a candidate or former contact, and
// one of its own contacts. When one of the two kinds has nobody, it is one of the other kind. Without it a node that slept
// for more than 30 minutes would never ask its own contacts again.
func (n *Node) actAlone(ctx context.Context, contact bool) bool {
	return contact && n.askLast(ctx) || n.actTry(ctx) || !contact && n.askLast(ctx)
}

// askLast asks the contact that AskLast chooses with the question of task 6.
func (n *Node) askLast(ctx context.Context) bool {
	n.mu.Lock()
	c, about, ok := n.table.AskLast(n.clock.Now())
	n.mu.Unlock()
	if ok {
		_, _ = n.ask(as(ctx, "near", "timer"), c.Peer(), question{region: about, limit: 1})
	}
	return ok
}

// tryRemembered proves a contact from before the start that is not live, with -again timer. Contacts that are live are
// asked by the tasks.
func (n *Node) tryRemembered(ctx context.Context) bool {
	n.mu.Lock()
	var next *mesh.Contact
	for now := n.clock.Now(); next == nil && len(n.greet) > 0; n.greet = n.greet[1:] {
		if c := n.table.Get(n.greet[0]); c != nil && !c.Live(now) && c.Due(now) {
			next = c
		}
	}
	var p mesh.Peer
	if next != nil {
		p = next.Peer()
	}
	n.mu.Unlock()
	if next == nil {
		return false
	}
	n.report("contact", n.prove(as(ctx, "contact", "timer"), p, ""))
	return true
}

// tryCandidate tries the next candidate, or an entry by hand that nobody answered.
func (n *Node) tryCandidate(ctx context.Context) bool {
	if !purposeOf(ctx).load.fits(copyReserve) {
		return false // the proof of a node needs its records, and goes on at the next turn
	}
	for _, h := range n.handsDue() {
		n.report("hand", n.proveHand(ctx, h))
		return true
	}
	for {
		n.mu.Lock()
		p, ok := n.table.NextCandidate(n.clock.Now())
		n.mu.Unlock()
		if !ok {
			return false
		}
		usable := false
		for _, a := range p.At {
			usable = usable || a.Binding == onion.GroupName && n.currentTor(p.ID, a) || a.Binding != onion.GroupName && n.usable(a)
		}
		if !usable {
			n.mu.Lock()
			n.table.Forget(p.ID)
			n.mu.Unlock()
			continue
		}
		n.report("candidate", n.prove(as(ctx, "candidate", "timer"), p, ""))
		return true
	}
}

func (n *Node) tryFormer(ctx context.Context) bool {
	if !purposeOf(ctx).load.fits(copyReserve) {
		return false
	}
	n.mu.Lock()
	c, ok := n.table.NextFormer(n.clock.Now())
	n.mu.Unlock()
	if ok {
		n.report("former", n.prove(as(ctx, "former", "timer"), c.Peer(), ""))
	}
	return ok
}

// actNear asks one random contact whom it knows.
func (n *Node) actNear(ctx context.Context) {
	n.mu.Lock()
	c, ok := n.table.NextContact(n.clock.Now())
	n.mu.Unlock()
	if ok {
		_, _ = n.ask(as(ctx, "near", "timer"), c.Peer(), question{limit: 1})
	}
}

// actNearLong is task 6 with -waits long: a contact that failed and whose wait is over, or, when hardly anybody answers,
// the one that was silent for longest. The question is that of task 2 or 3 for its list. Then one candidate, or once an
// hour a former contact.
func (n *Node) actNearLong(ctx context.Context) {
	n.mu.Lock()
	now := n.clock.Now()
	c, about, ok := n.table.AskOne(now)
	own, former := n.table.Own(), mesh.TriesFormer(len(n.table.Former()), n.formerAt, now)
	mine := false
	if ok && about != nil && !n.covers.Full {
		_, mine = mesh.CopyFrom(*own, c.Region)
	}
	n.mu.Unlock()
	switch {
	case mine:
		n.actCopy(ctx, c.ID)
	case ok:
		_, _ = n.ask(as(ctx, "near", "timer"), c.Peer(), question{region: about, limit: 1})
	}
	if former && n.tryFormer(ctx) {
		n.mu.Lock()
		n.formerAt = now
		n.mu.Unlock()
		return
	}
	n.tryCandidate(ctx)
}

// nextCopyLong is nextCopy with -waits long: the contacts of the list of the own region whose wait is over. A node that
// begins to hold back a part of its region copies from everybody again at once (MSH-036, MSH-037).
func (n *Node) nextCopyLong(now time.Time) *mesh.Contact {
	region := n.table.Own()
	if region == nil {
		return nil
	}
	if n.heldBack != n.covers.Held {
		n.heldBack = n.covers.Held
		for _, s := range n.copies {
			s.Waits = mesh.Waits{}
		}
	}
	var best *mesh.Contact
	for _, c := range n.table.Contacts() {
		part, ok := mesh.CopyFrom(*region, c.Region)
		if !ok || !c.Due(now) {
			continue
		}
		if s := n.silent[c.ID]; s != nil && now.Before(s.next) {
			continue
		}
		if s := n.copies[c.ID]; s != nil && !s.Waits.Due(now) && !s.grows(part) {
			continue
		}
		if best == nil || n.copiedAt(c.ID).Before(n.copiedAt(best.ID)) {
			best = c
		}
	}
	return best
}

// grows tells whether a contact now has to be copied for more than before, because one of the regions changed.
func (s *copyFrom) grows(part mesh.Region) bool {
	before, err := mesh.ParseRegion(s.Region)
	return err != nil || !before.Contains(part)
}

// nextCopy chooses the contact that covers the own region and was copied from
// longest ago. One that did not answer, or was busy, keeps its turn until its wait is over.
func (n *Node) nextCopy(now time.Time) *mesh.Contact {
	if n.rules.long {
		return n.nextCopyLong(now)
	}
	region := n.table.Own()
	if region == nil {
		return nil
	}
	var best *mesh.Contact
	for _, c := range n.table.Contacts() {
		if c.Region == nil || !c.Region.Contains(*region) || !c.Due(now) {
			continue
		}
		if s := n.silent[c.ID]; s != nil && now.Before(s.next) {
			continue
		}
		if best == nil || n.copiedAt(c.ID).Before(n.copiedAt(best.ID)) {
			best = c
		}
	}
	return best
}

func (n *Node) copiedAt(id string) time.Time {
	if c := n.copies[id]; c != nil {
		return c.Last
	}
	return time.Time{}
}

// actCopy copies what is new at one contact, within the limit of one action (MSH-036). Without a name it is the one
// whose turn it is.
func (n *Node) actCopy(ctx context.Context, from string) {
	ctx = as(ctx, "copy", "timer")
	load := purposeOf(ctx).load
	n.mu.Lock()
	now := n.clock.Now()
	c := n.table.Get(from)
	if from == "" {
		c = n.nextCopy(now)
	}
	if c == nil || n.covers.Full { // MSH-037
		n.mu.Unlock()
		return
	}
	p, group, region, sources := c.Peer(), c.Group, *n.table.Own(), slices.Clone(c.Sources)
	state := n.copies[p.ID]
	if n.rules.long {
		region, _ = mesh.CopyFrom(region, c.Region)
		if state != nil && state.grows(region) {
			state = nil
		}
	}
	if state == nil {
		state = &copyFrom{}
		n.copies[p.ID] = state
	}
	state.Region = region.String()
	state.Last = now
	n.mu.Unlock()
	kept, end, silent := 0, false, false
	for i := 0; ctx.Err() == nil && load.left() > 0; {
		if len(state.Missing) > 0 {
			next := state.Missing[0]
			if !load.whole(next.Size + 1024) { // with the question and the head of the answer
				break
			}
			n.mu.Lock()
			state.Missing = state.Missing[1:]
			n.mu.Unlock()
			kept += n.fetch(ctx, p, next.Name)
			continue
		}
		if i == len(copyOrder) {
			if end = true; state.reached {
				n.mu.Lock()
				n.covers.Copied(p.ID, region)
				n.mu.Unlock()
			}
			break
		}
		if state.Whole && copyOrder[i] != nil {
			i++ // after the first time everything new comes in one list
			continue
		}
		most := load.left() - copyReserve
		if most < copyReserve {
			break
		}
		a, err := n.ask(ctx, p, question{region: &region, types: copyOrder[i], after: state.After[i], afterBinding: state.AfterBinding[i], limit: copyItems, bytes: int(most)})
		if err != nil {
			silent = true
			break
		}
		kept += n.offerLocked(a.Records, a.Evidence, group, sources, n.clock.Now())
		n.mu.Lock()
		if n.fullLocked(n.clock.Now()) {
			n.mu.Unlock()
			break
		}
		state.After[i], state.AfterBinding[i], state.Covers = a.Found.Str("next"), a.used.Binding, a.Covers
		for _, x := range a.Found.Arr("items") {
			item := x.(obj)
			if name := item["name"].(string); slices.Contains(a.Missing, name) {
				size, _ := strconv.ParseInt(item["size"].(string), 10, 64)
				state.Missing = append(state.Missing, listedItem{name, size})
			}
		}
		if more, _ := a.Found.Obj["more"].(bool); !more {
			state.Whole, state.reached = copyOrder[i] == nil, copyOrder[i] == nil && a.Covers
			i++
		}
		n.mu.Unlock() // with -waits long save reads the state too
	}
	if n.rules.long && !silent { // one that did not answer keeps its turn until its wait under MSH-028 is over
		n.mu.Lock()
		state.Waits.Copied(kept > 0, !end, n.clock.Now())
		n.mu.Unlock()
	}
	if kept > 0 {
		n.log("copied", obj{"peer": n.nameLocked(p.ID), "records": kept})
	}
	n.narrow()
}

// fullLocked notices when the region no longer fits into the store, also without the
// records that lie outside it, and when it does again (MSH-037). Then all is copied anew.
func (n *Node) fullLocked(now time.Time) bool {
	full := n.hold.Full()
	if n.covers.Now && full != n.covers.Full {
		n.covers.SetStoreFull(full, now)
		if full {
			n.fail("STORE_FULL", nil)
		} else {
			clear(n.copies)
			n.log("store_has_room", nil)
		}
	}
	return n.covers.Full
}

// fetch gets a listed record that did not fit into an answer, by name.
func (n *Node) fetch(ctx context.Context, p mesh.Peer, name string) (kept int) {
	b, err := n.get(ctx, p, name)
	if err != nil {
		return 0
	}
	r, err := foreignRecord(n, "fetch/parse", "fetched", b, "")
	if err != nil {
		return 0
	}
	n.mu.Lock()
	sources, now := n.table.Sources(p.ID), n.clock.Now()
	n.mu.Unlock()
	return n.offerLocked([]*wwap.Record{r}, emptyEvidence(), "fetched", sources, now)
}

// checking is the check of one N(i), which can take more than one action (MSH-036).
type checking struct {
	i    int
	own  mesh.Region
	left []mesh.Contact // whom to ask about it
	gone int            // with -waits long: contacts there that did not answer
}

// actCheck looks at one neighbour region (MSH-038).
func (n *Node) actCheck(ctx context.Context) {
	ctx = as(ctx, "check", "timer")
	n.mu.Lock()
	region, c := *n.table.Own(), n.checking
	if c == nil || c.own != region {
		i, ok := n.checks.Next(region.Bits)
		if !ok {
			n.mu.Unlock()
			return
		}
		c = &checking{i: i, own: region, left: n.table.ToCheck(i, n.clock.Now())}
		n.checking = c
	}
	n.mu.Unlock()
	load, target := purposeOf(ctx).load, region.Neighbour(c.i)
	load.region.Store(int64(c.i))
	for len(c.left) > 0 && ctx.Err() == nil && load.fits(askSize) {
		var wait sync.WaitGroup
		for k := 1; len(c.left) > 0 && load.fits(int64(k)*askSize); k++ {
			p := c.left[0].Peer()
			c.left = c.left[1:]
			wait.Go(func() { _, _ = n.ask(ctx, p, question{region: &target, limit: 1}) })
		}
		wait.Wait()
	}
	if len(c.left) > 0 {
		return // the others follow at the next turn of this task
	}
	n.mu.Lock()
	n.checking = nil
	widen := n.checks.Done(c.i, region, n.table.Contacts(), n.table.CandidatesIn(target))
	records := n.hold.Inside(n.clock.Now())
	n.mu.Unlock()
	switch {
	case !widen:
	case mesh.MayWiden(records, region.Bits, c.i, n.cfg.MaxRecords):
		n.setRegion(region.First(c.i), "widened")
	default:
		n.log("not_widened", obj{"region": region.First(c.i).String(), "records": records, "most": n.cfg.MaxRecords})
	}
}

// actCheckLong is actCheck with -waits long: a region whose wait is over, and no question to a contact there that
// answered within the last 8 hours.
func (n *Node) actCheckLong(ctx context.Context) {
	ctx = as(ctx, "check", "timer")
	n.mu.Lock()
	region, c := *n.table.Own(), n.checking
	if c == nil || c.own != region {
		now := n.clock.Now()
		i, ok := n.regions.Next(region, now)
		if !ok {
			n.checking = nil
			n.mu.Unlock()
			return
		}
		n.regions.Begin(region.Neighbour(i))
		c = &checking{i: i, own: region, left: n.table.CheckOf(i, now)}
		n.checking = c
	}
	n.mu.Unlock()
	load, target := purposeOf(ctx).load, region.Neighbour(c.i)
	load.region.Store(int64(c.i))
	for len(c.left) > 0 && ctx.Err() == nil && load.fits(askSize) {
		var wait sync.WaitGroup
		for k := 1; len(c.left) > 0 && load.fits(int64(k)*askSize); k++ {
			contact := c.left[0]
			c.left = c.left[1:]
			wait.Go(func() {
				_, err := n.ask(ctx, contact.Peer(), question{region: &target, limit: 1})
				if err != nil && !isRefusal(err) && ctx.Err() == nil && contact.There(target) {
					n.mu.Lock()
					c.gone++
					n.mu.Unlock()
				}
			})
		}
		wait.Wait()
	}
	if len(c.left) > 0 {
		return // the others follow at the next turn of this task
	}
	n.mu.Lock()
	n.checking = nil
	now := n.clock.Now()
	widen := n.regions.Checked(c.i, region, n.table.Contacts(), n.table.CandidatesIn(target), c.gone, now)
	records := n.hold.Inside(now)
	n.mu.Unlock()
	switch {
	case !widen:
	case mesh.MayWiden(records, region.Bits, c.i, n.cfg.MaxRecords):
		n.setRegion(region.First(c.i), "widened")
	default:
		n.log("not_widened", obj{"region": region.First(c.i).String(), "records": records, "most": n.cfg.MaxRecords})
	}
}

// narrow gives up half of the region when the records with a key in it are more than the
// limit that the operator has set (MSH-038). Others in the store do not count.
func (n *Node) narrow() {
	if n.cfg.MaxRecords <= 0 {
		return
	}
	n.mu.Lock()
	region := n.table.Own()
	over := n.hold.Inside(n.clock.Now()) > n.cfg.MaxRecords || n.cfg.Real && n.hold.Full()
	half, ok := mesh.Narrow(*region, n.table.Contacts(), n.table.Reference(), n.rnd)
	n.mu.Unlock()
	if over && ok {
		n.setRegion(half, "narrowed")
	}
}

// takeRegion changes the own region everywhere but in the own node record.
func (n *Node) takeRegion(r mesh.Region, why string) {
	n.mu.Lock()
	n.places("region", "", n.clock.Now(), func() { n.table.SetRegion(&r) })
	n.changed.Store(true) // a node that is killed now keeps its region
	n.covers.SetRegion(&r, n.clock.Now())
	n.hold.SetRegion(&r)
	if why == "widened" && !n.rules.long { // with -waits long, grows finds those that have more for it
		clear(n.copies) // copy again what the others have for the new part
	}
	n.mu.Unlock()
	n.log("region", obj{"region": r.String(), "why": why})
}

func (n *Node) setRegion(r mesh.Region, why string) {
	n.takeRegion(r, why)
	if err := n.signRecords(); err != nil {
		n.fail("SIGN", err)
		return
	}
	n.publishSoon()
}
