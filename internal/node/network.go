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
// The machine has an address again then, or another one. A cut farther away does not show here: after that one the
// contacts are tried again when their waits are over, which is after an hour at the latest.
func (n *Node) watchNetwork(addresses func() string, every time.Duration) {
	before := addresses()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(every):
		}
		now := addresses()
		if now != "" && now != before {
			n.networkReturned()
		}
		before = now
	}
}

// networkReturned clears failed-contact retry waits when no contact is live and sets one
// randomized 0 to 60 second delay before the first outbound attempt (MSH-028).
func (n *Node) networkReturned() {
	n.mu.Lock()
	now := n.clock.Now()
	if len(n.table.Live(now)) == 0 {
		n.table.NetworkReturned(now)
		n.attemptAfter = n.clock.Forward() + mesh.FirstAttemptWait(n.rnd)
	}
	n.mu.Unlock()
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
