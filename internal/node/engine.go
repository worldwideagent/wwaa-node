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
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	copyItems   = 64        // records named in one answer of a copy
	copyReserve = 24 * 1024 // for these names, for the nodes in the answer and for the question
)

// copyFrom remembers how far everything of one contact was copied (MSH-037).
type copyFrom struct {
	copyProgress               // ordinary records use the same fields on disk as before
	Notices      *copyProgress `json:",omitempty"`
	Region       string        `json:",omitempty"` // the smaller one of both regions
	Filtered     bool          `json:",omitempty"` // the last question no longer asks for every type
}

// The two streams keep separate cursors, outstanding items and waits. A
// notice answer never contributes to the coverage of ordinary records.
type copyProgress struct {
	Step   int `json:",omitempty"` // resume an unfinished action at this group
	After  [len(copyOrder)]string
	Whole  bool // all was copied once
	Covers bool // the last answer had covers true
	Last   time.Time

	Missing []listedItem `json:",omitempty"` // what did not fit into an answer. It is fetched by name before the next question
	Waits   mesh.Waits   // with -waits long: when it has its turn again (MSH-036)
}

type listedItem struct {
	Name string
	Size int64
}

func (p *copyProgress) complete() bool {
	return p != nil && p.Whole && p.Covers && p.Step == 0 && len(p.Missing) == 0
}

// copyOrder is the order of MSH-037. A question can ask for types, but not for
// withdrawals alone, so these come with the node records and with the rest.
var copyOrder = [...][]string{
	{"wwap.identity", "wwap.revocation"},
	{"wwap.book", "wwap.checkpoint", "wwap.cosign", "wwap.turn"},
	{"wwap.node"},
	nil,
}

// In the current edition no ordinary question may also ask for notices.
// Each group is in the sorted order required by MSH-018.
var ordinaryOrder = [len(copyOrder)][]string{
	copyOrder[0],
	{"wwap.book", "wwap.book-consent", "wwap.checkpoint", "wwap.cosign", "wwap.turn"},
	copyOrder[2],
	{"wwap.delegation", "wwap.feed", "wwap.held", "wwap.listing", "wwap.sealing-key", "wwap.witness"},
}

var noticeOrder = [][]string{{"wwap.notice"}}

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
	// Reserve the address before signing it. Let early connections queue
	// until the first Find can return our own node record.
	listener, err := n.server.bind(n.cfg.Listen)
	if err != nil {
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
	// Start the one machine wait before saving and signing. Local work
	// can use this time. No caller gets past ready until begin.
	if n.shouldBootWait() {
		n.mu.Lock()
		wait := n.firstWaitLocked("machine")
		n.mu.Unlock()
		n.log("first_wait", wait)
	}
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
	n.server.serve(listener)
	n.log("listening", obj{"addr": n.cfg.Listen})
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
	_ = n.waitAttemptGate(n.working)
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

// Record the age of a contact or a returned record from the confirmed time
// if the node observed it while the wall clock was ahead (MSH-031).
func (n *Node) clockConfirmedLocked(now time.Time) {
	n.table.ClockConfirmed(now)
	for id, at := range n.readBack {
		if at.After(now) {
			n.readBack[id] = now
		}
	}
	n.changed.Store(true)
}

// observeClockLocked compares the clocks before the node decides whether it
// may sign or expire records (MSH-031).
func (n *Node) observeClockLocked(now time.Time) string {
	tell := n.guard.Look(now, n.clock.Forward())
	// Contacts can end a doubt even if the operator is away.
	blocked := n.guard.Blocked != ""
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
	} else if blocked {
		n.clockConfirmedLocked(now)
	}
	return tell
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
		tell := n.observeClockLocked(now)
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
		task := n.nextTask(now, live, fresh && known > 0)
		if n.actionCounts(known, live) {
			n.countAction(now, fresh)
		}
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

// countAction records the first live turns (MSH-036), even with enough
// copies. Whether the node is new on this turn only affects its work and wait.
func (n *Node) countAction(now time.Time, fresh bool) {
	n.acted++
	if fresh || n.cfg.Final && n.acted <= n.rules.quick {
		n.young = append(n.young, now)
		n.changed.Store(true)
	}
}

// goOn is the start of a node that ran before. The stored actions in the hour before count on, so that a program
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
	// A first contact can grow stale before the timer takes its turn.
	// Keep the first live turn available, and do not cut the next wait.
	if n.cfg.Final && live == 0 {
		n.nowDone, n.nowRush = false, false
		n.drainHurry()
		return false
	}
	if n.rules.long && !(n.isNew(n.clock.Now()) && n.poor()) {
		n.nowDone, n.nowRush = true, false
		n.drainHurry()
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
	n.mu.Lock()
	p, ok := n.table.NextCandidate(n.clock.Now())
	n.mu.Unlock()
	if ok {
		n.report("candidate", n.prove(as(ctx, "candidate", "timer"), p, ""))
	}
	return ok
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
	var waiting *copyFrom
	var after string
	if ok && about != nil && !n.covers.Full {
		_, mine = mesh.CopyFrom(*own, c.Region)
		if s := n.copies[c.ID]; mine && n.cfg.Final && s.waiting(*about, now) {
			waiting, after = s, s.After[0]
		}
	}
	n.mu.Unlock()
	switch {
	case after != "":
		// A change can make the ordinary copy due. A question alone cannot
		// advance its position or postpone it (MSH-036).
		q := question{region: about, types: ordinaryOrder[0], after: after, limit: 1}
		a, err := n.ask(as(ctx, "near", "timer"), c.Peer(), q)
		if err == nil && a.Found.Str("next") != after {
			n.mu.Lock()
			if s := n.copies[c.ID]; s == waiting && s.After[0] == after {
				s.Waits = mesh.Waits{}
				n.changed.Store(true)
			}
			n.mu.Unlock()
		}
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

// renewCopies ends both delays once. A new wait for the whole region
// needs fresh answers in both streams, but keeps their page positions.
func (n *Node) renewCopies() {
	if !n.covers.CopyDue {
		return
	}
	for _, s := range n.copies {
		for _, p := range []*copyProgress{&s.copyProgress, s.Notices} {
			if p != nil {
				p.Waits = mesh.Waits{}
				if n.cfg.Final && n.covers.ForgetOffers {
					p.Covers = false
				}
			}
		}
	}
	n.covers.CopyDue, n.covers.ForgetOffers = false, false
}

// nextCopyLong is nextCopy with -waits long: the contacts of the list of the own region whose wait is over.
func (n *Node) nextCopyLong(now time.Time) (*mesh.Contact, bool) {
	region := n.table.Own()
	if region == nil {
		return nil, false
	}
	n.renewCopies()
	var best, notice *mesh.Contact
	var last, lastNotice time.Time
	for _, c := range n.table.Contacts() {
		part, ok := mesh.CopyFrom(*region, c.Region)
		if !ok || !c.Due(now) {
			continue
		}
		if s := n.silent[c.ID]; s != nil && now.Before(s.next) {
			continue
		}
		var ordinary, notices *copyProgress
		if s := n.copies[c.ID]; s != nil && !s.grows(part) {
			ordinary, notices = &s.copyProgress, s.Notices
		}
		if at, due := ordinary.due(now); due && (best == nil || at.Before(last)) {
			best, last = c, at
		}
		if at, due := notices.due(now); n.cfg.Final && due && (notice == nil || at.Before(lastNotice)) {
			notice, lastNotice = c, at
		}
	}
	if notice != nil && mesh.AskForNotices(n.sinceNotices, best != nil) {
		return notice, true
	}
	return best, false
}

// waiting is true only if both the ordinary copy and notices have a wait.
func (s *copyFrom) waiting(region mesh.Region, now time.Time) bool {
	return s != nil && s.Filtered && s.Whole && s.Region == region.String() &&
		!s.Waits.Due(now) && s.Notices != nil && !s.Notices.Waits.Due(now)
}

func (p *copyProgress) due(now time.Time) (time.Time, bool) {
	if p == nil {
		return time.Time{}, true
	}
	return p.Last, p.Waits.Due(now)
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
		c, _ := n.nextCopyLong(now)
		return c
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
	notices := false
	if from == "" {
		if n.rules.long {
			c, notices = n.nextCopyLong(now)
		} else {
			c = n.nextCopy(now)
		}
	} else if n.cfg.Final {
		n.renewCopies()
	}
	if c == nil || n.covers.Full { // MSH-037
		n.mu.Unlock()
		return
	}
	p, group, region, sources := c.Peer(), c.Group, *n.table.Own(), slices.Clone(c.Sources)
	streams := n.copies[p.ID]
	if n.rules.long {
		region, _ = mesh.CopyFrom(region, c.Region)
		if streams != nil && streams.grows(region) {
			streams = nil
		}
	}
	if streams == nil {
		streams = &copyFrom{}
		n.copies[p.ID] = streams
	}
	streams.Region = region.String()
	state, order := &streams.copyProgress, copyOrder[:]
	if streams.Filtered != n.cfg.Final {
		// A cursor is bound to the exact type list that produced it.
		streams.After = [len(copyOrder)]string{}
		streams.Step, streams.Whole, streams.Filtered = 0, false, n.cfg.Final
	}
	if n.cfg.Final {
		if !n.rules.long {
			notices = mesh.AskForNotices(n.sinceNotices, true)
		} else if from != "" {
			_, due := streams.Notices.due(now)
			notices = due && mesh.AskForNotices(n.sinceNotices, streams.Waits.Due(now))
		}
		if notices {
			if streams.Notices == nil {
				streams.Notices = &copyProgress{}
			}
			state, order = streams.Notices, noticeOrder
			n.sinceNotices = 0
		} else {
			order = ordinaryOrder[:]
			n.sinceNotices = min(9, n.sinceNotices+1)
		}
		defer n.changed.Store(true) // include the last answer even if we saved during a request
	}
	state.Last = now
	if n.cfg.Final && state.Step == 0 {
		state.Whole = false
	}
	i := state.Step
	if i < 0 || i > len(order) {
		i = 0
	}
	n.mu.Unlock()
	kept, end, silent := 0, false, false
	for ctx.Err() == nil && load.left() > 0 {
		if len(state.Missing) > 0 {
			next := state.Missing[0]
			if !load.whole(next.Size + 1024) { // with the question and the head of the answer
				break
			}
			// The page cursor already includes this name. Keep it through a
			// restart or a lost reply until the contact has given an answer.
			got, retry := n.fetch(ctx, p, next.Name)
			if retry {
				silent = true
				break
			}
			kept += got
			n.mu.Lock()
			state.Missing = state.Missing[1:]
			n.mu.Unlock()
			continue
		}
		if i == len(order) {
			n.mu.Lock()
			end, state.Step = true, 0
			if streams.complete() && (!n.cfg.Final || streams.Notices.complete()) {
				n.covers.Copied(p.ID, region)
				n.covers.Settle(n.clock.Now())
			}
			n.mu.Unlock()
			break
		}
		if !n.cfg.Final && state.Whole && order[i] != nil {
			i++ // after the first time everything new comes in one list
			continue
		}
		most := load.left() - copyReserve
		if most < copyReserve {
			break
		}
		q := question{region: &region, types: order[i], after: state.After[i], limit: copyItems}
		// Different contacts often list the same records. With room for two
		// questions, ask for names first. A new name still needs the page,
		// including the evidence, from this same cursor.
		if !n.cfg.Final || most < 2*copyReserve {
			q.bytes = int(most)
		}
		a, err := n.ask(ctx, p, q)
		if err == nil && q.bytes == 0 && !n.havePage(a) {
			q.bytes = int(load.left() - copyReserve)
			if q.bytes < copyReserve {
				break
			}
			a, err = n.ask(ctx, p, q)
		}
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
		state.After[i], state.Covers = a.Found.Str("next"), a.Covers
		for _, x := range a.Found.Arr("items") {
			item := x.(obj)
			if name := item["name"].(string); slices.Contains(a.Missing, name) && !n.hold.Has(name) {
				size, _ := strconv.ParseInt(item["size"].(string), 10, 64)
				state.Missing = append(state.Missing, listedItem{name, size})
			}
		}
		if more, _ := a.Found.Obj["more"].(bool); !more {
			i++
			state.Whole = i == len(order)
			if n.cfg.Final {
				state.Step = i
			}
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

func (n *Node) havePage(a *answer) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, name := range a.Missing {
		if !n.hold.Has(name) {
			return false
		}
	}
	return true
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
func (n *Node) fetch(ctx context.Context, p mesh.Peer, name string) (kept int, retry bool) {
	b, err := n.get(ctx, p, name)
	if err != nil {
		_, busy := isBusy(err)
		return 0, busy || !isRefusal(err)
	}
	r, err := foreignRecord(n, "fetch/parse", "fetched", b, "")
	if err != nil {
		return 0, false
	}
	n.mu.Lock()
	sources, now := n.table.Sources(p.ID), n.clock.Now()
	n.mu.Unlock()
	return n.offerLocked([]*wwap.Record{r}, emptyEvidence(), "fetched", sources, now), false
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
