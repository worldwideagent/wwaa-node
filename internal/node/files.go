package node

import (
	"syscall"
	"time"
)

// share divides the files that the system lets this process open: 30 stay for the store, the log and the control port, 5 in 9 of the rest are for
// others who ask, 2 in 9 for addresses that this node keeps a client for, and what is left is for connections that end a moment later. A node with
// few files also closes idle connections after 3 seconds, so that a place comes free. Without this a small device loses its store when many ask.
func share() (inbound, clients int, idle time.Duration) {
	var l syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &l) != nil {
		return connections, maxClients, 0
	}
	return shareOf(uint64(l.Cur))
}

func shareOf(files uint64) (inbound, clients int, idle time.Duration) {
	if files > 4096 {
		return connections, maxClients, 0
	}
	most := max(int(files)-30, 18)
	inbound, clients = min(connections, most*5/9), min(maxClients, most*2/9)
	if inbound < connections || clients < maxClients {
		idle = 3 * time.Second
	}
	return
}
