// Package node is a running WWAP Mesh node: the network side of the rules in
// package mesh. It is made for the fault lab, so it can print its events, answer
// the control port of the lab and run faster than real time.
package node

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Config is what the flags say.
type Config struct {
	Name, Region, Mesh, Dir, Listen, Suite, ClockFile   string
	Intake, Attempts, Quick, Offer, Again, Paths, Waits string // see switches.go
	Final                                               bool
	DNS, Domain                                         string // name server with port, and the domain of the lab
	Seed                                                []byte
	Peers, Addresses                                    []string
	Speed, Rate                                         float64
	MaxBytes                                            int64
	MaxRecords, Hedge, Keys                             int
	BootWait, OwnName, Unlisted, Real, Events           bool
	Carrier                                             bool
	CarrierRelay                                        string
	NoPins                                              bool // test only: the own node record names no pin (MSH-026, point 3)
	Out                                                 io.Writer
}

// Node is one running node. mu guards everything below it. The network is never
// used while mu is held.
type Node struct {
	cfg           Config
	rules         rules
	clock         *Clock
	self          *Self
	client        *Client
	server        *server
	carrier       *nodeCarrier
	count         Counters
	began         time.Time
	outMu         sync.Mutex
	panicMu       sync.Mutex
	imports       sync.Mutex // one import of the operator at a time: limit, offer and timetable belong together
	panicAt       map[string]time.Time
	stop          context.CancelFunc
	ctx           context.Context
	working       context.Context // the work of its own that a node does. It ends when the node leaves
	rest          context.CancelFunc
	leaving       atomic.Bool
	running       atomic.Bool
	closeOnce     sync.Once
	closeMu       sync.Mutex
	closing       bool
	tasks         sync.WaitGroup
	control       net.Listener
	controlSrv    *http.Server
	labControl    net.Listener
	labControlSrv *http.Server
	locked        *os.File                     // the lock on the data folder of a real node
	uptime        func() (time.Duration, bool) // how long the machine has been running (MSH-028)
	ready         chan struct{}                // closed when the first attempt after a start may begin (MSH-028)
	begun         chan struct{}                // closed when the ways in of MSH-025 were tried
	peaks         *peaks
	names         *names                   // nil without -dns
	open          atomic.Int64             // connection attempts that are open now
	dialed        atomic.Bool              // there was one since the start
	signing       sync.Mutex               // one change of the own records at a time
	asked         map[string]pause         // attempts that a person asked for
	silent        map[string]*quiet        // nodes with open questions or without an answer
	trying        map[string]chan struct{} // hosts with an open first attempt
	changed       atomic.Bool              // something that has to survive a power cut changed since the last save

	mu           sync.Mutex
	rnd          *rand.Rand
	table        *mesh.Table
	hold         *mesh.Holder
	covers       *mesh.Covers
	timer        mesh.Timer
	checks       mesh.Checks
	guard        mesh.ClockGuard
	second       mesh.OwnGuard // a newer record of this node was seen (MSH-064)
	hosts        map[string]*hostLog
	info         map[string]*info
	hands        map[string]*hand     // entries by hand, by address
	readBack     map[string]time.Time // covering node: when it last returned our record
	copies       map[string]*copyFrom
	records      []*own
	slotAt       map[string]time.Time // with -final: when a slot last started an action at once (MSH-035)
	regions      mesh.Neighbours      // with -waits long: in place of checks
	formerAt     time.Time            // with -waits long: when it last tried a former contact in task 6
	heldBack     int                  // covers.Held when the waits of task 2 last ended
	findable     map[string]foundable // what the node knew about the copies of its records before the start, by digest
	mine         map[string]bool      // digests of records that this node has signed, as far as it has seen them
	turns        int                  // publishing turns so far
	acted        int                  // actions since the start that count for MSH-036, with those of the hour before
	young        []time.Time          // the instants of the actions while the node was new
	again        bool                 // it runs again within an hour, and -again timer is set
	nowDone      bool                 // -quick ,now has used its one immediate publish
	tookNow      bool                 // the action that begins now is that publish
	choosing     bool                 // the node is new and has not chosen its region yet (MSH-038)
	nowRush      bool                 // the next action is that publish
	hurry        chan struct{}        // wakes the timer wait for that one action; nil without ,now
	noted        map[string]bool      // first_contact, first_offer, first_kept already written this start
	greet        []string             // remembered contacts that it proves at the next turns, with -again timer
	checking     *checking            // a neighbour region of which not all contacts were asked yet
	renew        time.Time            // when the next own record has to be signed again
	gone         map[string]bool      // listings that were withdrawn and stay so
	outside      *outside             // what the lab compares the answers with
	listen       string               // where the node listens
	reached      time.Time            // when another node last reached this one
	stated       string               // the address in the own record, which can be the one before (MSH-035)
	moved        time.Time            // the last change of stated
	alarm        string
	arrived      chan struct{} // closed when a new record arrives
	attemptAfter time.Duration // monotonic deadline for first attempt after network return (MSH-028)
}

// info is what the node remembers about another node beside the table.
type info struct {
	Name     string              `json:"name,omitempty"`
	Pins     map[string][]string `json:"pins"` // address: pins
	Up       bool                `json:"up,omitempty"`
	Since    time.Time           `json:"since"`
	Away     time.Duration       `json:"away"` // our clock minus as_of
	Revision uint64              `json:"revision"`
}

// hand is an address that the operator typed in. Nobody knows yet who answers there.
type hand struct {
	Tries int       `json:"tries"`
	Tried time.Time `json:"tried"`
	Next  time.Time `json:"next"` // not before this, after a failure
	ID    string    `json:"id"`
	Given time.Time `json:"given,omitzero"` // when this node first had it from the operator
	busy  bool      // somebody tries it now
}

// given tells whether the operator typed the address in within the last 24 hours. So long it follows the row "Retry of
// a contact" of MSH-028, and later the row for all other hosts.
func (h *hand) given(now time.Time) bool { return now.Sub(h.Given) < mesh.GivenFor }

type stateFile struct {
	Table    json.RawMessage      `json:"table"`
	Covers   *mesh.Covers         `json:"covers"`
	Timer    mesh.Timer           `json:"timer"`
	Checks   mesh.Checks          `json:"checks"`
	Guard    mesh.ClockGuard      `json:"guard"`
	Info     map[string]*info     `json:"info"`
	Hands    map[string]*hand     `json:"hands"`
	ReadBack map[string]time.Time `json:"read_back"`
	Moved    time.Time            `json:"moved"`
	Reached  time.Time            `json:"reached,omitempty"`
	Stated   string               `json:"stated"`
	Second   mesh.OwnGuard        `json:"second"`
	Hosts    map[string]*hostLog  `json:"hosts"`
	Gone     map[string]bool      `json:"gone"`
	Heard    map[string]time.Time `json:"heard"` // node: when it last answered, for the lab
	Young    []time.Time          `json:"young,omitempty"`
	Choosing bool                 `json:"choosing,omitempty"` // the node is new and has not chosen its region yet

	// With -waits long. The known copies, the refusals and all waits stay when the node ends (MSH-036).
	Findable map[string]foundable `json:"findable,omitempty"`
	Copies   map[string]*copyFrom `json:"copies,omitempty"`
	Regions  mesh.Neighbours      `json:"regions,omitzero"`
	FormerAt time.Time            `json:"former_at,omitzero"`

	// Digests of accepted records of others kept in the publication schedule (MSH-035).
	Foreign []string      `json:"foreign,omitempty"`
	Carrier *carrierState `json:"carrier,omitempty"`
}

// Policy is what this node accepts: the suites that it can check.
func Policy() wwap.Policy { return wwap.Policy{} }

// Open reads the folder of the node or makes a new one.
func Open(cfg Config) (*Node, error) {
	if cfg.Carrier && !cfg.Final {
		return nil, fmt.Errorf("carrier requires Final")
	}
	if cfg.Out == nil {
		cfg.Out = io.Discard
	}
	rules, err := cfg.resolve()
	if err != nil {
		return nil, err
	}
	n := &Node{cfg: cfg, rules: rules, mine: map[string]bool{}, panicAt: map[string]time.Time{}, began: time.Now(), uptime: machineUptime, ready: make(chan struct{}), begun: make(chan struct{}),
		info: map[string]*info{}, hands: map[string]*hand{}, trying: map[string]chan struct{}{}, asked: map[string]pause{}, silent: map[string]*quiet{}, readBack: map[string]time.Time{}, copies: map[string]*copyFrom{}, slotAt: map[string]time.Time{},
		hosts: map[string]*hostLog{}, gone: map[string]bool{}, outside: newOutside(), arrived: make(chan struct{}), listen: cfg.Listen}
	n.ctx, n.stop = context.WithCancel(context.Background())
	n.working, n.rest = context.WithCancel(n.ctx)
	n.rnd = rand.New(rand.NewChaCha8([32]byte(random(32))))
	stored, hasState, err := n.read()
	if err != nil {
		return nil, err
	}
	n.guard, n.second = stored.Guard, stored.Second
	n.reached = stored.Reached
	last := n.guard.Stored
	// Check whether OpenSelf may sign before opening the clock timer, so heavy key/store
	// loading does not shift Forward() relative to start.
	probeClock := NewClock(cfg.Speed, "")
	if cfg.ClockFile != "" {
		probeClock.file = cfg.ClockFile
		probeClock.read()
	}
	probeGuard := n.guard
	probeGuard.Look(probeClock.Now(), 0)
	if n.self, err = OpenSelf(cfg.Dir, cfg.Seed, cfg.Suite, probeClock.Now(), probeGuard.MaySign() && n.second.MaySign()); err != nil {
		return nil, err
	}
	addr, err := listenAddress(cfg.Listen)
	if err != nil {
		return nil, err
	}
	n.peaks = newPeaks(n.log)
	n.client = NewClient(addr, cfg.Mesh, &n.count, n.peaks)
	n.client.node = n
	n.client.yield, n.client.opening, n.client.speed = rules.asked, n.opening, cfg.Speed
	if cfg.DNS != "" || cfg.Real {
		n.names = newNames(n, cfg.DNS)
	}
	if foreign(n, "open/journal", "store", nil, false, func() { n.hold, err = mesh.OpenHolder(cfg.Dir, n.self.ID, cfg.Mesh, Policy(), n.rnd) }) {
		err = fmt.Errorf("%s cannot be read, its reader panicked; restore it from a backup, or move it away and join again with a card", filepath.Join(cfg.Dir, "records.jsonl"))
	}
	if err != nil {
		return nil, err
	}
	n.hold.Panic = func(kind, group string, raw []byte, value any) {
		noteForeign(n, "offer", group, kind, raw, value, false)
	}
	if cfg.Real {
		n.hold.Limits.Records = cfg.MaxRecords
		n.hold.Limits.Bytes = cfg.MaxBytes
	}
	n.clock = NewClock(cfg.Speed, cfg.ClockFile)
	now := n.clock.Now()
	n.guard.Look(now, n.clock.Forward()) // before the first signature (MSH-031)
	if !hasState && n.hasOwnInStore(now) {
		// node.json is gone although records.jsonl already holds records of this node (MSH-031).
		// Keep the clock in doubt until confirm-clock so nothing is signed or expired by mistake.
		n.guard.Blocked = clockStateMissing
		if rev := n.self.revisionNow(); rev > 0 {
			n.guard.Stored = time.Unix(rev, 0).UTC()
		} else {
			n.guard.Stored = time.Time{}
		}
	}
	if err := n.load(stored, hasState, now); err != nil {
		_ = n.hold.Close()
		return nil, err
	}
	n.rememberOutside(stored.Heard, now)
	for _, p := range cfg.Peers {
		if n.hands[p] == nil && p != cfg.Listen {
			n.hands[p] = &hand{Given: now}
		}
	}
	n.goOn(stored.Young, last, now)
	n.loadForeign(stored.Foreign, now)
	n.table.IntakeRecords, n.table.EveryPath, n.table.Usable = rules.record, rules.every, n.usable
	n.hold.Now, n.covers.Now, n.client.now = cfg.Final, cfg.Final, cfg.Final
	if cfg.Final {
		n.table.UseNow()
	}
	if rules.now {
		n.hurry = make(chan struct{}, 1)
	}
	if !n.choosing { // the answers name the region of the present node record (MSH-019)
		n.hold.SetRegion(n.table.Own())
	}
	if cfg.Carrier {
		n.carrier = newNodeCarrier(n, stored.Carrier)
	} else {
		for _, c := range append(n.table.Contacts(), n.table.Former()...) {
			if c.Carrier != "" {
				c.Carrier = ""
				n.changed.Store(true)
			}
		}
	}
	n.server = newServer(n)
	return n, nil
}

func mkdir(dir string) error { return os.MkdirAll(dir, 0o700) }

func (n *Node) file() string { return filepath.Join(n.cfg.Dir, "node.json") }

const clockStateMissing = "CLOCK_STATE_MISSING"

func (n *Node) read() (stateFile, bool, error) {
	name := n.file()
	b, err := os.ReadFile(name)
	if os.IsNotExist(err) {
		return stateFile{}, false, nil
	}
	if err != nil {
		return stateFile{}, false, fmt.Errorf("%s cannot be read (%w); restore it from a backup, or move it away and join again with a card", name, err)
	}
	var f stateFile
	if err := json.Unmarshal(b, &f); err != nil {
		return stateFile{}, false, fmt.Errorf("%s cannot be understood (%w); restore it from a backup, or move it away and join again with a card", name, err)
	}
	return f, true, nil
}

// hasOwnInStore reports whether records.jsonl already holds any record of this node.
func (n *Node) hasOwnInStore(now time.Time) bool {
	if n.hold.MarkOf("wwap.node "+n.self.ID, now) != nil {
		return true
	}
	if _, ok := n.hold.Get(n.self.ID); ok {
		return true
	}
	for _, h := range n.hold.Records(time.Time{}) {
		if b, ok := n.hold.Get(h.Name); ok {
			if r, err := foreignRecord(n, "open/store", "store", b, ""); err == nil {
				if r.Str("issuer") == n.self.ID || mesh.IdentityOf(r) == n.self.ID || r.Str("identity") == n.self.ID {
					return true
				}
			}
		}
	}
	return false
}

func (n *Node) load(f stateFile, hasState bool, now time.Time) error {
	if hasState {
		if len(f.Table) == 0 || f.Covers == nil {
			return fmt.Errorf("%s cannot be understood; restore it from a backup, or move it away and join again with a card", n.file())
		}
		t, err := mesh.LoadTable(f.Table, n.rnd)
		if err != nil {
			return fmt.Errorf("%s cannot be understood (%w); restore it from a backup, or move it away and join again with a card", n.file(), err)
		}
		if empty(f.Info) || empty(f.Hands) || empty(f.Hosts) || empty(f.Copies) {
			return fmt.Errorf("%s cannot be understood (an entry is empty); restore it from a backup, or move it away and join again with a card", n.file())
		}
		n.table, n.covers, n.timer, n.checks, n.moved, n.stated = t, f.Covers, f.Timer, f.Checks, f.Moved, f.Stated
		n.choosing = f.Choosing && n.cfg.Final
		if n.rules.long {
			n.regions, n.formerAt, n.findable = f.Regions, f.FormerAt, f.Findable
			maps.Copy(n.copies, f.Copies)
		}
		maps.Copy(n.hosts, f.Hosts)
		maps.Copy(n.gone, f.Gone)
		n.rememberNames()
		for id, i := range f.Info {
			i.Up = false
			n.info[id] = i
		}
		for a, h := range f.Hands {
			if h.Given.IsZero() || h.Given.After(now) {
				h.Given = now
			}
			n.hands[a] = h
		}
		for id, at := range f.ReadBack {
			n.readBack[id] = at
		}
		return nil
	}
	// MSH-038: a new node knows fewer than 32 nodes and takes the whole space.
	// Its record states no region until it has chosen one, after the first lookup of its own id key that brought an answer.
	own := mesh.FirstRegion(0, 0, n.rnd)
	n.choosing = n.cfg.Final
	n.table = mesh.NewTable(n.self.ID, n.cfg.Mesh, &own, n.rnd)
	n.covers = mesh.NewCovers(&own, now)
	return nil
}

// empty tells whether an entry of a stored list has no content, as in a damaged file.
func empty[T any](list map[string]*T) bool {
	for _, x := range list {
		if x == nil {
			return true
		}
	}
	return false
}

// save stores what has to survive a restart (MSH-029).
func (n *Node) save() error {
	var b, t []byte
	var err error
	if foreign(n, "save/state", "store", nil, true, func() {
		n.prune()
		now := n.clock.Now()
		n.pruneForeignLocked(now)
		if t, err = n.table.MarshalJSON(); err != nil {
			return
		}
		f := stateFile{Table: t, Covers: n.covers, Timer: n.timer, Checks: n.checks, Guard: n.guard, Info: n.info, Hands: n.hands, ReadBack: n.readBack,
			Moved: n.moved, Reached: n.reached, Stated: n.stated, Second: n.second, Hosts: n.hosts, Gone: n.gone, Heard: n.outside.heardUntil(now), Young: n.young, Choosing: n.choosing,
			Foreign: n.foreignNamesLocked(), Carrier: n.carrierStateLocked()}
		if n.rules.long {
			f.Findable, f.Copies, f.Regions, f.FormerAt = n.findableNow(), n.copies, n.regions, n.formerAt
		}
		b, err = json.Marshal(f)
	}) {
		err = fmt.Errorf("the state panicked its writer")
	}
	if err == nil {
		err = writeFileMode(n.file(), b, n.cfg.Real)
	}
	if err != nil {
		n.fail("STORE", err)
		return fmt.Errorf("state cannot be stored in %s: %w", n.file(), err)
	}
	return nil
}

// prune forgets what belongs to nodes that are in no list any more.
func (n *Node) prune() {
	keep := map[string]bool{}
	for _, c := range append(n.table.Contacts(), n.table.Former()...) {
		keep[c.ID] = true
	}
	for id := range n.info {
		if !keep[id] && len(n.info) > 256 {
			delete(n.info, id)
		}
	}
	for id := range n.copies {
		if !keep[id] {
			delete(n.copies, id)
		}
	}
	now := n.clock.Now()
	n.pruneHosts(now, false)
	for id, at := range n.readBack {
		if now.Sub(at) > 48*time.Hour {
			delete(n.readBack, id)
		}
	}
}

// log writes lab events only when requested. The ordinary log is an allowlist,
// so a network error cannot reveal an asker, a question, or key material.
func (n *Node) log(ev string, more obj) {
	if n.cfg.Real && !n.cfg.Events {
		n.logReadable(ev, more)
		return
	}
	line := obj{"t": n.clock.Now().Format("2006-01-02T15:04:05.000Z"), "node": n.cfg.Name, "ev": ev}
	for k, v := range more {
		line[k] = v
	}
	b, err := json.Marshal(line)
	if err != nil {
		return
	}
	n.outMu.Lock()
	defer n.outMu.Unlock()
	_, _ = n.cfg.Out.Write(append(b, '\n'))
}

func (n *Node) logReadable(ev string, more obj) {
	var text string
	switch ev {
	case "start":
		text = fmt.Sprintf("Node started. Identity: %v. Mesh: %v.", more["id"], more["mesh"])
	case "listening":
		text = fmt.Sprintf("Listening on %v.", more["addr"])
	case "state":
		text = fmt.Sprintf("State: %v. Reasons: %v.", more["state"], more["reasons"])
	case "link_up", "proven":
		text = "A contact is available."
	case "link_down", "contact_lost":
		text = "A contact is not available."
	case "reached":
		text = "Another node reached a published address."
	case "warning":
		text = fmt.Sprint(more["msg"])
	case "error":
		text = fmt.Sprintf("The node reported %v. Run status for the current state.", more["code"])
	case "foreign_panic":
		text = fmt.Sprintf("Foreign input caused %v at %v for %v (group %v, SHA-256 %v).", more["panic"], more["place"], more["kind"], more["group"], more["sha256"])
		if more["fatal"] == true {
			text += fmt.Sprintf(" Stopping because the store in %v may be half changed. The last change was not written, so restarting is safe. If startup fails again, restore records.jsonl from a backup, or move it away and join again with a card.", more["folder"])
		}
	case "carrier_publish":
		if more["ok"] != false || more["tell"] != true {
			return
		}
		text = fmt.Sprintf("Carrier publication failed (%v).", more["transport"])
	case "carrier_lookup":
		if more["found"] != false || more["tell"] != true {
			return
		}
		text = "Carrier recovery lookup failed."
	case "leaving":
		text = "The node is publishing withdrawals."
	case "left":
		text = fmt.Sprintf("The node stopped. Unfinished withdrawals: %v.", more["unfinished"])
	case "stop":
		if saved, ok := more["saved"].(bool); ok && !saved {
			text = "Node stopped. State could not be stored."
		} else {
			text = "Node stopped. State was stored."
		}
	default:
		return
	}
	n.outMu.Lock()
	defer n.outMu.Unlock()
	_, _ = fmt.Fprintf(n.cfg.Out, "%s %s\n", n.clock.Now().Format("2006-01-02T15:04:05Z"), text)
}

func (n *Node) fail(code string, err error) {
	n.count.Errors.Add(1)
	more := obj{"code": code}
	if err != nil {
		more["msg"] = err.Error()
	}
	n.log("error", more)
}

// tell is a message for the operator that is written once for each new reason.
func (n *Node) tell(reason string) {
	n.mu.Lock()
	again := n.alarm == reason
	n.alarm = reason
	n.mu.Unlock()
	if !again && reason != "" {
		n.fail(reason, nil)
	}
}

// name is the lab name of a node, or "".
func (n *Node) name(id string) string {
	if i := n.info[id]; i != nil {
		return i.Name
	}
	return ""
}

// whole tells whether a live contact said that it has all of a region (MSH-037).
func (n *Node) whole(r mesh.Region, now time.Time) bool {
	return slices.ContainsFunc(n.table.Live(now), func(c *mesh.Contact) bool {
		s := n.copies[c.ID]
		return s != nil && s.Covers && c.Region != nil && c.Region.Contains(r)
	})
}

// up records that a contact answered, and writes link_up when it was not up.
func (n *Node) up(id string) {
	n.mu.Lock()
	now := n.clock.Now()
	n.table.Answered(id, now)
	n.outside.answered(id, now)
	n.covers.Answered(now)
	n.covers.Settle(now, func(r mesh.Region) bool { return n.whole(r, now) })
	if n.carrier != nil {
		n.carrier.recovery.Contact()
	}
	c, i := n.table.Get(id), n.info[id]
	event := c != nil && i != nil && !i.Up
	var said obj // built under mu, because the next answer changes both
	if event {
		i.Up, i.Since = true, now
		n.changed.Store(true)
		said = obj{"peer": i.Name, "id": id, "addr": c.IP.String(), "address": c.Used.Address, "transport": "https"}
	}
	n.armNow()
	live := len(n.table.Live(now)) > 0
	n.mu.Unlock()
	if live {
		n.noteFirst("first_contact")
	}
	if event {
		n.log("link_up", said)
	}
}

// down records a question without an answer.
func (n *Node) down(id string) {
	n.mu.Lock()
	now := n.clock.Now()
	hadHealthy := n.carrier != nil && n.hasHealthyLiveLocked(now)
	var removed bool
	c := n.table.Get(id)
	n.places("failed", id, now, func() { removed = n.table.Failed(id, now) })
	if hadHealthy && !n.hasHealthyLiveLocked(now) {
		n.carrier.recovery.Contact()
	}
	if removed {
		n.regions.Lost(c.Region, n.table.Own())
	}
	i := n.info[id]
	event, name := i != nil && i.Up, ""
	if event {
		i.Up, i.Since, name = false, now, i.Name
		n.changed.Store(true)
	}
	n.mu.Unlock()
	if event {
		n.log("link_down", obj{"peer": name, "id": id, "reason": "no_answer"})
	}
	if removed {
		n.log("contact_lost", obj{"peer": n.nameLocked(id), "id": id})
	}
}

func (n *Node) nameLocked(id string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.name(id)
}

func (n *Node) newRecordArrived() {
	close(n.arrived)
	n.arrived = make(chan struct{})
}

// live gives the number of live contacts.
func (n *Node) live() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.table.Live(n.clock.Now()))
}

// address gives the locator address for host and port.
func httpsAddress(hostport string) string { return "https://" + hostport }

func splitPort(listen string) (string, string) {
	h, p, _ := net.SplitHostPort(listen)
	return h, p
}

// state is MSH-027.
func (n *Node) state(now time.Time) (string, []string) {
	var back []time.Time
	for _, at := range n.readBack {
		back = append(back, at)
	}
	publishes := slices.ContainsFunc(n.records, func(o *own) bool { return !o.foreign && !unlistedNode(o.rec) })
	if n.rules.long {
		return mesh.StateRecent(true, n.table.Contacts(), publishes, back, now)
	}
	return mesh.StateOf(true, n.table.Contacts(), publishes, back, now)
}

func peersOf(list []any) (out []mesh.Peer) {
	for _, v := range list {
		b, err := json.Marshal(v)
		var p mesh.Peer
		if err == nil && json.Unmarshal(b, &p) == nil && p.ID != "" {
			out = append(out, p)
		}
	}
	return out
}

func containsAddress(list []mesh.Address, a mesh.Address) bool { return slices.Contains(list, a) }
