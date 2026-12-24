package mesh

import (
	"cmp"
	"encoding/json"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"
)

// Limits of MSH-028.
const (
	AttemptsAtOnce   = 8
	AttemptSilence   = 10 * time.Second
	AttemptEnd       = 600 * time.Second
	hostSpacing      = 600 * time.Second
	hostWindow       = 24 * time.Hour
	hostAttempts     = 3  // old rule per host; present rule per address (name, port and path)
	hostOpenMost     = 4  // present rule: open attempts at once at one host
	hostBaseAttempts = 5  // present rule: attempts in 24 hours at one host without proved nodes
	hostPerProved    = 3  // present rule: more attempts for each different identity proved there in 24 hours
	hostMaxAttempts  = 32 // present rule: attempts in 24 hours at one host in any case
	hostProvedCap    = (hostMaxAttempts - hostBaseAttempts + hostPerProved - 1) / hostPerProved
	retryFirst       = 30 * time.Second
	retryMost        = 3600 * time.Second
	firstAttempt     = 60 * time.Second

	// GivenFor is how long an address that a person gave follows the retry row.
	GivenFor = 24 * time.Hour

	// Limits that the text does not name. In an ordinary day the timer starts about
	// 360 lookups with 64 questions each, so 23,000 attempts.
	triesKept = 32768
	nodesKept = 4096
)

// AttemptOver tells whether an attempt has to end: after 10 s without a byte
// from the other side, and after 600 s in any case. lastByte is the start when
// nothing came yet.
func AttemptOver(started, lastByte, now time.Time) bool {
	return now.Sub(lastByte) >= AttemptSilence || now.Sub(started) >= AttemptEnd
}

// AttemptSpan is one attempt for AttemptBegins. First is nil when no byte came.
// End is the second, from the beginning of this attempt, at which the other side
// answered as a node or the attempt ended.
type AttemptSpan struct {
	First *int64
	End   int64
}

// AttemptEnds is the second at which an attempt ends (MSH-028). heard holds the
// seconds at which bytes came, wait is that of the question, and errorAt is the
// second of an error, or nil. A byte that arrives after the attempt would already
// have ended does not start it again.
func AttemptEnds(heard []int64, wait int64, errorAt *int64) int64 {
	if errorAt != nil {
		var before []int64
		for _, s := range heard {
			if s < *errorAt {
				before = append(before, s)
			}
		}
		if end := AttemptEnds(before, wait, nil); *errorAt < end {
			return *errorAt
		} else {
			return end
		}
	}
	slices.Sort(heard)
	var last int64
	for _, second := range heard {
		if second < min(last+10+wait, int64(AttemptEnd/time.Second)) {
			last = second
		}
	}
	return min(last+10+wait, int64(AttemptEnd/time.Second))
}

// AttemptBegins gives the second at which each attempt begins (MSH-028). Eight
// attempts run at once. One that brought no byte within 1 s goes on but no longer
// counts, so the next can begin. An error is an end of 0 and frees the place at once.
func AttemptBegins(attempts []AttemptSpan) []int64 {
	busy := make([]int64, AttemptsAtOnce)
	out := make([]int64, len(attempts))
	for i, a := range attempts {
		place := 0
		for p := 1; p < len(busy); p++ {
			if busy[p] < busy[place] {
				place = p
			}
		}
		out[i] = busy[place]
		add := a.End
		if a.First == nil || *a.First > 1 {
			add = min(a.End, 1)
		}
		busy[place] += add
	}
	return out
}

// RetryLimit is the limit after so many failures of one contact in a row: 30 s,
// doubled each time up to 3,600 s.
func RetryLimit(failures int) time.Duration {
	limit := retryFirst
	for i := 1; i < failures && limit < retryMost; i++ {
		limit *= 2
	}
	return min(limit, retryMost)
}

// RetryWait is random between 0 and the limit.
func RetryWait(failures int, rnd *rand.Rand) time.Duration {
	return randomUpTo(RetryLimit(failures), rnd)
}

// FirstAttemptWait is the wait after the machine started or its network came
// back: random between 0 and 60 s.
func FirstAttemptWait(rnd *rand.Rand) time.Duration { return randomUpTo(firstAttempt, rnd) }

func randomUpTo(limit time.Duration, rnd *rand.Rand) time.Duration {
	return time.Duration(rnd.Int64N(int64(limit) + 1))
}

// Attempts counts the open connection attempts of a node, at most 8 at once. A
// name lookup is none.
type Attempts struct{ open int }

func (a *Attempts) Begin() bool {
	if a.open >= AttemptsAtOnce {
		return false
	}
	a.open++
	return true
}

func (a *Attempts) End() { a.open = max(a.open-1, 0) }

// addrNode names one node at one address (name, port and path) of a host.
type addrNode struct {
	addr, node string
}

// hostTry is one open or failed attempt at an address of a host (present MSH-028).
type hostTry struct {
	addr string
	node string    // named identity while open; cleared once closed
	at   time.Time // when the attempt began
	open bool      // still open in memory; after a restart it counts as failed
}

// Hosts limits the attempts to hosts that have not yet answered as a node: under
// the older rule at least 600 s apart and at most 3 in 24 hours per host; under the
// present MSH-028 (Table.Now) per address and per host with open and proved counts.
//
// The lists have limits of their own, so that a day of attempts to invented hosts
// cannot push out the hosts of the contacts.
type Hosts struct {
	nodes map[string]time.Time   // old rule: hosts that answered as a node, and when they did so last
	tries map[string][]time.Time // old rule: the others: their attempts of the last 24 hours, at most 3
	busy  map[string]int         // old rule: BUSY answers in a row. They are not failed attempts
	free  time.Time              // when tries was found full: the first instant at which an entry ends
	seen  time.Time              // the last look

	// Present MSH-028 (Table.Now).
	recent      map[string][]hostTry              // open or failed attempts of the last 24 hours, by host
	proved      map[string]map[addrNode]time.Time // proved (address, node) pairs, by host, capped at nodesKept total
	provedCount int
	busyAt      map[string]map[addrNode]int // BUSY answers in a row, by host and (address, node), capped at nodesKept total
	busyCount   int
	freeNow     time.Time // when recent was found full: the first instant at which a host entry ends
}

func newHosts() *Hosts {
	return &Hosts{
		nodes:  map[string]time.Time{},
		tries:  map[string][]time.Time{},
		busy:   map[string]int{},
		recent: map[string][]hostTry{},
		proved: map[string]map[addrNode]time.Time{},
		busyAt: map[string]map[addrNode]int{},
	}
}

// May tells whether a connection to the host may be opened now. When the memory
// is full of fresh attempts, an unknown host has to wait, because a forgotten
// attempt could be the fourth of a day.
func (h *Hosts) May(host string, now time.Time) bool {
	h.seen = now
	if _, ok := h.nodes[host]; ok {
		return true
	}
	return h.mayOpen(host, now)
}

// mayOpen is May without the old rule that a host which once answered as a node
// is free of the limit.
func (h *Hosts) mayOpen(host string, now time.Time) bool {
	h.seen = now
	at := h.fresh(host, now)
	if len(at) == 0 {
		return h.room(now)
	}
	return len(at) < hostAttempts && now.Sub(at[len(at)-1]) >= hostSpacing
}

// migrateLegacy moves older state-file entries (tries, busy) into the present MSH-028
// maps on first use under Table.Now. Old Node entries name no identity or address, so
// they do not exempt a host under the present rule.
func (h *Hosts) migrateLegacy() {
	if len(h.tries) == 0 && len(h.busy) == 0 {
		return
	}
	if h.recent == nil {
		h.recent = map[string][]hostTry{}
	}
	for host, ats := range h.tries {
		key := host
		if ip, err := netip.ParseAddr(host); err == nil {
			key = HostSpan(ip)
		}
		if _, exists := h.recent[key]; !exists && len(h.recent) >= triesKept {
			continue
		}
		list := h.recent[key]
		for _, t := range ats {
			list = append(list, hostTry{at: t})
		}
		slices.SortFunc(list, func(a, b hostTry) int { return a.at.Compare(b.at) })
		if len(list) > hostMaxAttempts {
			list = list[len(list)-hostMaxAttempts:]
		}
		if len(list) > 0 {
			h.recent[key] = list
		}
	}
	clear(h.tries)
	if h.busyAt == nil {
		h.busyAt = map[string]map[addrNode]int{}
	}
	for host, n := range h.busy {
		if n <= 0 {
			continue
		}
		key := host
		if ip, err := netip.ParseAddr(host); err == nil {
			key = HostSpan(ip)
		}
		m := h.busyAt[key]
		if m == nil {
			if h.busyCount >= nodesKept {
				continue
			}
			m = map[addrNode]int{}
			h.busyAt[key] = m
		}
		k := addrNode{}
		if _, exists := m[k]; !exists {
			if h.busyCount >= nodesKept {
				continue
			}
			h.busyCount++
		}
		m[k] = max(m[k], n)
	}
	clear(h.busy)
}

// isProved tells whether this node was proved at this address of this host.
func (h *Hosts) isProved(host, addr, node string) bool {
	if node == "" {
		return false
	}
	_, ok := h.proved[host][addrNode{addr, node}]
	return ok
}

// freshNow drops attempts older than 24 hours and closes open attempts that have
// reached AttemptEnd (600 s, MSH-028).
func (h *Hosts) freshNow(host string, now time.Time) []hostTry {
	list := h.recent[host]
	if len(list) == 0 {
		return nil
	}
	for i := range list {
		list[i].at = notAhead(list[i].at, now)
		if list[i].open && now.Sub(list[i].at) >= AttemptEnd {
			list[i].open = false
			list[i].node = ""
		}
	}
	list = slices.DeleteFunc(list, func(a hostTry) bool { return now.Sub(a.at) >= hostWindow })
	if len(list) == 0 {
		delete(h.recent, host)
	} else {
		h.recent[host] = list
	}
	return list
}

// hostLimit is the 24-hour attempt limit for one host: 5 plus 3 for each different
// identity proved there in the last 24 hours, at most 32 (MSH-028).
func (h *Hosts) hostLimit(host string, now time.Time) int {
	m := h.proved[host]
	if len(m) == 0 {
		return hostBaseAttempts
	}
	var ids map[string]struct{}
	for k, at := range m {
		if k.node == "" {
			continue
		}
		if at.After(now) {
			at = now
			m[k] = at
		}
		if now.Sub(at) < hostWindow {
			if ids == nil {
				ids = make(map[string]struct{}, min(len(m), hostProvedCap))
			}
			ids[k.node] = struct{}{}
			if len(ids) >= hostProvedCap {
				return hostMaxAttempts
			}
		}
	}
	return min(hostBaseAttempts+hostPerProved*len(ids), hostMaxAttempts)
}

// mayOpenAt tells whether an attempt for (addr, node) at host may begin now under
// the present MSH-028. A proof ends the limit only for that node at that address.
func (h *Hosts) mayOpenAt(host, addr, node string, now time.Time) bool {
	h.migrateLegacy()
	h.seen = now
	if h.isProved(host, addr, node) {
		return true
	}
	list := h.freshNow(host, now)
	if len(list) == 0 {
		return h.roomNow(now)
	}
	open, addrCount := 0, 0
	var lastAddr time.Time
	for _, a := range list {
		if a.open {
			open++
		}
		if a.addr == addr {
			if addrCount == 0 || a.at.After(lastAddr) {
				lastAddr = a.at
			}
			addrCount++
		}
	}
	if open >= hostOpenMost {
		return false
	}
	if len(list) >= h.hostLimit(host, now) {
		return false
	}
	if addrCount >= hostAttempts {
		return false
	}
	if addrCount > 0 && now.Sub(lastAddr) < hostSpacing {
		return false
	}
	return true
}

// beginAt checks mayOpenAt and, when allowed and not already proved at (host, addr, node),
// records an open attempt. counted is true when an open attempt was recorded.
func (h *Hosts) beginAt(host, addr, node string, now time.Time) (ok, counted bool) {
	h.migrateLegacy()
	h.seen = now
	if h.isProved(host, addr, node) {
		return true, false
	}
	if !h.mayOpenAt(host, addr, node, now) {
		return false, false
	}
	if h.recent == nil {
		h.recent = map[string][]hostTry{}
	}
	h.recent[host] = append(h.recent[host], hostTry{addr: addr, node: node, at: now, open: true})
	return true, true
}

// asksSignedAt handles the second question with sign true of MSH-026. When it
// follows an answer from the same host (an open attempt for (addr, node) is already
// running there), it belongs to that attempt. At another host it is an attempt of its own.
func (h *Hosts) asksSignedAt(host, addr, node string, now time.Time) (ok, startedNew bool) {
	h.migrateLegacy()
	h.seen = now
	if h.isProved(host, addr, node) {
		return true, false
	}
	for _, a := range h.freshNow(host, now) {
		if a.open && a.addr == addr && a.node == node {
			return true, false
		}
	}
	return h.beginAt(host, addr, node, now)
}

// failedAt marks the open attempt for (addr, node) at host as closed so its open
// slot is freed while it stays counted as a failed attempt for 24 hours.
func (h *Hosts) failedAt(host, addr, node string) {
	h.migrateLegacy()
	list := h.recent[host]
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].open && list[i].addr == addr && list[i].node == node {
			list[i].open = false
			list[i].node = ""
			return
		}
	}
}

// removeOpen forgets the open attempt for (addr, node) at host without touching any
// other attempt or closed failure.
func (h *Hosts) removeOpen(host, addr, node string) bool {
	list := h.recent[host]
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].open && list[i].addr == addr && list[i].node == node {
			list = slices.Delete(list, i, i+1)
			if len(list) == 0 {
				delete(h.recent, host)
			} else {
				h.recent[host] = list
			}
			return true
		}
	}
	return false
}

// provedAt ends the open attempt for (addr, node) at host without counting it as a
// failure, clears its BUSY backoff, and records node as proved at (host, addr).
func (h *Hosts) provedAt(host, addr, node string, now time.Time) {
	h.migrateLegacy()
	h.removeOpen(host, addr, node)
	h.clearBusyAt(host, addr, node)
	if node == "" {
		return
	}
	if h.proved == nil {
		h.proved = map[string]map[addrNode]time.Time{}
	}
	m := h.proved[host]
	if m == nil {
		m = map[addrNode]time.Time{}
		h.proved[host] = m
	}
	k := addrNode{addr, node}
	if _, exists := m[k]; !exists {
		h.provedCount++
	}
	m[k] = now
	if h.provedCount > nodesKept {
		h.forgetProved()
	}
}

// noteBusyAt ends the open attempt for (addr, node) at host (BUSY is no failed
// attempt) and increments its BUSY backoff counter.
func (h *Hosts) noteBusyAt(host, addr, node string) int {
	h.migrateLegacy()
	h.removeOpen(host, addr, node)
	if h.busyAt == nil {
		h.busyAt = map[string]map[addrNode]int{}
	}
	m := h.busyAt[host]
	if m == nil {
		if h.busyCount >= nodesKept {
			clear(h.busyAt)
			h.busyCount = 0
		}
		m = map[addrNode]int{}
		h.busyAt[host] = m
	}
	k := addrNode{addr, node}
	if _, exists := m[k]; !exists {
		if h.busyCount >= nodesKept {
			clear(h.busyAt)
			h.busyCount = 0
			m = map[addrNode]int{}
			h.busyAt[host] = m
		}
		h.busyCount++
	}
	m[k]++
	return m[k]
}

func (h *Hosts) clearBusyAt(host, addr, node string) {
	m := h.busyAt[host]
	if m == nil {
		return
	}
	k := addrNode{addr, node}
	if _, exists := m[k]; exists {
		delete(m, k)
		h.busyCount--
		if len(m) == 0 {
			delete(h.busyAt, host)
		}
	}
}

// usedAt tells whether (addr, node) at host has exhausted its 24-hour allowance
// (either 3 attempts at addr or the host's daily limit) at the last look.
func (h *Hosts) usedAt(host, addr, node string) bool {
	h.migrateLegacy()
	if h.isProved(host, addr, node) {
		return false
	}
	list := h.recent[host]
	if len(list) == 0 {
		return false
	}
	hostFresh, addrFresh := 0, 0
	for _, a := range list {
		if h.seen.Sub(notAhead(a.at, h.seen)) < hostWindow {
			hostFresh++
			if a.addr == addr {
				addrFresh++
			}
		}
	}
	return addrFresh >= hostAttempts || hostFresh >= h.hostLimit(host, h.seen)
}

// roomNow tells whether one more unknown host can be remembered in recent.
func (h *Hosts) roomNow(now time.Time) bool {
	if len(h.recent) < triesKept {
		return true
	}
	if d := h.freeNow.Sub(now); d > 0 && d <= hostWindow {
		return false
	}
	h.freeNow = now.Add(hostWindow)
	for host := range h.recent {
		list := h.freshNow(host, now)
		if len(list) == 0 {
			continue
		}
		latest := list[0].at
		for _, a := range list[1:] {
			if a.at.After(latest) {
				latest = a.at
			}
		}
		if end := latest.Add(hostWindow); end.Before(h.freeNow) {
			h.freeNow = end
		}
	}
	return len(h.recent) < triesKept
}

// forgetProved forgets the oldest half of proved (host, addr, node) entries so
// memory stays within nodesKept.
func (h *Hosts) forgetProved() {
	all := make([]time.Time, 0, h.provedCount)
	for _, m := range h.proved {
		for _, at := range m {
			all = append(all, at)
		}
	}
	slices.SortFunc(all, time.Time.Compare)
	middle := all[len(all)/2]
	for host, m := range h.proved {
		for k, at := range m {
			if at.Before(middle) {
				delete(m, k)
				h.provedCount--
			}
		}
		if len(m) == 0 {
			delete(h.proved, host)
		}
	}
	// If many entries share one instant, trim down to half instead of clearing all.
	keep := nodesKept / 2
	for host, m := range h.proved {
		if h.provedCount <= keep {
			break
		}
		for k := range m {
			if h.provedCount <= keep {
				break
			}
			delete(m, k)
			h.provedCount--
		}
		if len(m) == 0 {
			delete(h.proved, host)
		}
	}
}

// Attempted records an attempt when it begins (answeredAsNode false), and that
// the host answered as a node (true), which ends the limit.
func (h *Hosts) Attempted(host string, answeredAsNode bool, now time.Time) {
	_, node := h.nodes[host]
	switch {
	case answeredAsNode:
		delete(h.tries, host)
		h.nodes[host] = now
		if len(h.nodes) > nodesKept {
			h.forgetNodes()
		}
	case !node:
		if at := h.fresh(host, now); len(at) > 0 || h.room(now) {
			at = append(at, now)
			h.tries[host] = at[max(len(at)-hostAttempts, 0):]
		}
	}
}

// popTry forgets the latest attempt. Proving the named identity, or BUSY, means
// that attempt did not fail (MSH-028).
func (h *Hosts) popTry(host string) {
	at := h.tries[host]
	if len(at) == 0 {
		return
	}
	at = at[:len(at)-1]
	if h.tries[host] = at; len(at) == 0 {
		delete(h.tries, host)
	}
}

// noteBusy forgets the latest attempt and counts one BUSY answer. The count is how
// many times the retry limit has doubled since the host last proved the named identity.
func (h *Hosts) noteBusy(host string) int {
	h.popTry(host)
	if h.busy == nil {
		h.busy = map[string]int{}
	}
	h.busy[host]++
	return h.busy[host]
}

// Used tells whether the host has had its 3 attempts and gets no other one before
// the first of them is 24 hours old, at the time of the last look with May.
func (h *Hosts) Used(host string) bool {
	at := h.tries[host]
	return len(at) >= hostAttempts && h.seen.Sub(at[0]) < hostWindow
}

// fresh gives the attempts of the last 24 hours and forgets the others.
func (h *Hosts) fresh(host string, now time.Time) []time.Time {
	at := h.tries[host]
	if at == nil {
		return nil
	}
	for i := range at {
		at[i] = notAhead(at[i], now)
	}
	at = slices.DeleteFunc(at, func(t time.Time) bool { return now.Sub(t) >= hostWindow })
	if h.tries[host] = at; len(at) == 0 {
		delete(h.tries, host)
	}
	return at
}

// room tells whether one more unknown host can be remembered. The whole list is read
// only when an entry of it has ended, and not for each question.
func (h *Hosts) room(now time.Time) bool {
	if len(h.tries) < triesKept {
		return true
	}
	if d := h.free.Sub(now); d > 0 && d <= hostWindow {
		return false
	}
	h.free = now.Add(hostWindow)
	for host := range h.tries {
		if at := h.fresh(host, now); len(at) > 0 && at[len(at)-1].Add(hostWindow).Before(h.free) {
			h.free = at[len(at)-1].Add(hostWindow)
		}
	}
	return len(h.tries) < triesKept
}

// forgetNodes forgets the half of the hosts that answered longest ago. Such a host
// only has to answer once more.
func (h *Hosts) forgetNodes() {
	all := slices.SortedFunc(maps.Values(h.nodes), time.Time.Compare)
	middle := all[len(all)/2]
	maps.DeleteFunc(h.nodes, func(_ string, at time.Time) bool { return at.Before(middle) })
	if len(h.nodes) > nodesKept { // all of them answered at one instant
		clear(h.nodes)
	}
}

// HostTry is one stored attempt at an address of a host (present MSH-028).
type HostTry struct {
	Addr string    `json:"addr,omitempty"`
	At   time.Time `json:"at"`
}

// HostProof is one identity proved at an address of a host (present MSH-028).
type HostProof struct {
	Addr string    `json:"addr,omitempty"`
	Node string    `json:"node"`
	At   time.Time `json:"at"`
}

// HostBusy is the stored BUSY backoff count for one address and node of a host.
type HostBusy struct {
	Addr  string `json:"addr,omitempty"`
	Node  string `json:"node,omitempty"`
	Count int    `json:"count"`
}

// HostLog is the stored form of what is remembered about one host.
type HostLog struct {
	Node   bool        `json:"node,omitempty"`    // old rule: it has answered as a node
	At     []time.Time `json:"at,omitempty"`      // old rule: attempts of the last 24 hours, or the last answer
	Busy   int         `json:"busy,omitempty"`    // old rule: BUSY answers since the last proof
	Tries  []HostTry   `json:"tries,omitempty"`   // present rule: attempts of the last 24 hours
	Proved []HostProof `json:"proved,omitempty"`  // present rule: identities proved at addresses of this host
	BusyAt []HostBusy  `json:"busy_at,omitempty"` // present rule: BUSY answers in a row
}

func (h *Hosts) MarshalJSON() ([]byte, error) {
	all := make(map[string]HostLog, len(h.nodes)+len(h.tries)+len(h.recent)+len(h.proved))
	for host, at := range h.tries {
		all[host] = HostLog{At: at, Busy: h.busy[host]}
	}
	for host, at := range h.nodes {
		all[host] = HostLog{Node: true, At: []time.Time{at}}
	}
	for host, n := range h.busy {
		if n == 0 {
			continue
		}
		if _, ok := all[host]; ok {
			continue
		}
		all[host] = HostLog{Busy: n}
	}
	for host, list := range h.recent {
		if len(list) == 0 {
			continue
		}
		log := all[host]
		log.Tries = make([]HostTry, len(list))
		for i, a := range list {
			log.Tries[i] = HostTry{Addr: a.addr, At: a.at}
		}
		all[host] = log
	}
	for host, m := range h.proved {
		if len(m) == 0 {
			continue
		}
		log := all[host]
		log.Proved = make([]HostProof, 0, len(m))
		for k, at := range m {
			log.Proved = append(log.Proved, HostProof{Addr: k.addr, Node: k.node, At: at})
		}
		slices.SortFunc(log.Proved, func(a, b HostProof) int {
			return cmp.Or(cmp.Compare(a.Addr, b.Addr), cmp.Compare(a.Node, b.Node))
		})
		all[host] = log
	}
	for host, m := range h.busyAt {
		if len(m) == 0 {
			continue
		}
		log := all[host]
		for k, n := range m {
			if n > 0 {
				log.BusyAt = append(log.BusyAt, HostBusy{Addr: k.addr, Node: k.node, Count: n})
			}
		}
		if len(log.BusyAt) > 0 {
			slices.SortFunc(log.BusyAt, func(a, b HostBusy) int {
				return cmp.Or(cmp.Compare(a.Addr, b.Addr), cmp.Compare(a.Node, b.Node))
			})
			all[host] = log
		}
	}
	return json.Marshal(all)
}

func (h *Hosts) UnmarshalJSON(b []byte) error {
	var all map[string]HostLog
	if err := json.Unmarshal(b, &all); err != nil {
		return err
	}
	*h = *newHosts()
	for host, log := range all {
		switch {
		case log.Node && len(log.At) > 0:
			h.nodes[host] = log.At[len(log.At)-1]
		case log.Node:
			h.nodes[host] = time.Time{}
		case len(log.At) > 0:
			h.tries[host] = log.At
		}
		if log.Busy > 0 {
			h.busy[host] = log.Busy
		}
		if len(log.Tries) > 0 && len(h.recent) < triesKept {
			list := make([]hostTry, 0, min(len(log.Tries), hostMaxAttempts))
			for _, x := range log.Tries {
				list = append(list, hostTry{addr: x.Addr, at: x.At})
			}
			if len(list) > hostMaxAttempts {
				list = list[len(list)-hostMaxAttempts:]
			}
			h.recent[host] = list
		}
		if len(log.Proved) > 0 {
			m := map[addrNode]time.Time{}
			for _, x := range log.Proved {
				if x.Node == "" {
					continue
				}
				k := addrNode{x.Addr, x.Node}
				if _, exists := m[k]; !exists {
					h.provedCount++
				}
				m[k] = x.At
			}
			if len(m) > 0 {
				h.proved[host] = m
			}
		}
		if len(log.BusyAt) > 0 {
			m := map[addrNode]int{}
			for _, x := range log.BusyAt {
				if x.Count <= 0 || h.busyCount >= nodesKept {
					continue
				}
				k := addrNode{x.Addr, x.Node}
				if _, exists := m[k]; !exists {
					h.busyCount++
				}
				m[k] = x.Count
			}
			if len(m) > 0 {
				h.busyAt[host] = m
			}
		}
	}
	if h.provedCount > nodesKept {
		h.forgetProved()
	}
	return nil
}
