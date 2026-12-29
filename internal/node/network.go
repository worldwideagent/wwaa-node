package node

import (
	"net"
	"slices"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// networkEvery is how often a real node looks at the addresses of its machine.
const networkEvery = 10 * time.Second

// sleepGap is how much further the wall clock has to move than the forward clock between two looks to count as sleep.
const sleepGap = 60 * time.Second

// recentBootLimit is how recently the computer must have booted for the start delay (MSH-028).
const recentBootLimit = 10 * time.Minute

// recentBoot reports whether the computer started less than 10 minutes ago,
// or whether its uptime cannot be found out.
func recentBoot(uptime func() (time.Duration, bool)) bool {
	if uptime == nil {
		return true
	}
	up, ok := uptime()
	return !ok || up < recentBootLimit
}

// watchNetwork ends the waits of the contacts when the own network comes back while none of them is live (MSH-028).
// The machine has an address again then, or another one, or it slept and woke with the same one: the forward clock
// stands still during sleep on Linux and macOS, the wall clock does not. A wall clock that is set forward looks the
// same and does no harm, because networkReturned does nothing while a contact is live. A cut farther away does not
// show here: after that one the contacts are tried again when their waits are over, which is after an hour at the latest.
func (n *Node) watchNetwork(addresses func() string, every time.Duration) {
	// Round(0) takes the forward reading out of the start time, so that Sub compares wall clocks.
	ahead := func() time.Duration { return n.clock.Now().Sub(n.clock.start.Round(0)) - n.clock.Forward() }
	before, slept := addresses(), ahead()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(every):
		}
		now, gap := addresses(), ahead()
		if now != "" && (now != before || gap-slept > sleepGap) {
			n.networkReturned()
		}
		before, slept = now, gap
	}
}

// networkReturned clears failed-contact retry waits when no contact is live and sets one
// randomized 0 to 60 second delay before the first outbound attempt (MSH-028).
func (n *Node) networkReturned() {
	n.mu.Lock()
	now := n.clock.Now()
	if len(n.table.Live(now)) != 0 {
		n.mu.Unlock()
		return
	}
	n.table.NetworkReturned(now)
	wait := n.firstWaitLocked("network")
	n.mu.Unlock()
	n.log("first_wait", wait)
}

// Draw once per return, however many callers are waiting. Report the chosen
// wait separately from time spent on startup or scheduling the first request.
func (n *Node) firstWaitLocked(reason string) obj {
	start := n.clock.Forward()
	delay := mesh.FirstAttemptWait(n.rnd)
	n.attemptAfter = start + delay
	if n.attemptReset != nil {
		close(n.attemptReset)
		n.attemptReset = nil
	}
	return obj{"reason": reason, "after_start_ms": start.Milliseconds(), "wait_ms": delay.Milliseconds(),
		"due_ms": n.attemptAfter.Milliseconds()}
}

// machineAddresses names the addresses of this machine that lead to others, or "" when there is none.
func machineAddresses() string {
	all, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	var out []string
	for _, a := range all {
		if x, ok := a.(*net.IPNet); ok && x.IP.IsGlobalUnicast() {
			out = append(out, x.IP.String())
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), " ")
}
