package mesh

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// netGroups are the vector groups of the row NET. Each function gives the
// result of one case in the form of its `expect` member.
var netGroups = map[string]func(t *testing.T, c netCase) any{
	"roots": netRunRoot, "earlier-roots": netRunEarlierRoot, "paths": netRunPath, "regions": netRunRegion,
	"addresses": netRunAddress, "levels": netRunLevel, "contacts": netRunContact, "sources": netRunSteps,
	"lookups": netRunLookup, "states": netRunState, "timers": netRunTimer, "repairs": netRunRepair,
	"attempts": netRunAttempt, "clocks": netRunSteps, "restarts": netRunSteps,
}

// netCase is one case, read loosely.
type netCase map[string]json.RawMessage

func (c netCase) has(name string) bool { _, ok := c[name]; return ok }

func (c netCase) read(t *testing.T, name string, into any) {
	t.Helper()
	if err := json.Unmarshal(c[name], into); err != nil && c.has(name) {
		t.Fatalf("member %s: %v", name, err)
	}
}

func (c netCase) text(t *testing.T, name string) (s string)    { c.read(t, name, &s); return s }
func (c netCase) number(t *testing.T, name string) (n int64)   { c.read(t, name, &n); return n }
func (c netCase) boolean(t *testing.T, name string) (b bool)   { c.read(t, name, &b); return b }
func (c netCase) region(t *testing.T, name string) (r *Region) { c.read(t, name, &r); return r }

type netObject = map[string]any

func TestVectorsNet(t *testing.T) {
	names := make([]string, 0, len(netGroups))
	for name := range netGroups {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "mesh", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var file struct{ Cases []netCase }
			if err := json.Unmarshal(raw, &file); err != nil {
				t.Fatal(err)
			}
			passed, elsewhere := 0, 0
			for _, c := range file.Cases {
				skipped := false // t.Run calls a skipped case a success
				if t.Run(c.text(t, "id"), func(t *testing.T) {
					defer func() { skipped = t.Skipped() }()
					netCompare(t, c["expect"], c, netGroups[name])
				}) && !skipped {
					passed++
				} else if skipped {
					elsewhere++
				}
			}
			t.Logf("GROUP %s: %d of %d, %d not run here", name, passed, len(file.Cases), elsewhere)
		})
	}
}

// netCompare runs a case. A story in steps has its expectations in the steps.
func netCompare(t *testing.T, expect json.RawMessage, c netCase, run func(*testing.T, netCase) any) {
	have := run(t, c)
	if expect == nil {
		return
	}
	netSame(t, "", expect, have)
}

func netSame(t *testing.T, where string, expect json.RawMessage, have any) {
	t.Helper()
	b, err := json.Marshal(have)
	if err != nil {
		t.Fatal(err)
	}
	var want, got any
	if err := json.Unmarshal(expect, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Errorf("%swant %.600s\n have %.600s", where, expect, b)
	}
}

func netRefused(err error) netObject { return netObject{"error": wwap.CodeOf(err)} }

// ---- tree ----

func netNames(n int64) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = wwap.RawDigest([]byte(strconv.Itoa(i)))
	}
	return names
}

func netRunRoot(t *testing.T, c netCase) any {
	return netObject{"root": Root(netNames(c.number(t, "count")))}
}

func netRunEarlierRoot(t *testing.T, c netCase) any {
	old, long := c.number(t, "shorter"), netNames(c.number(t, "longer"))
	var tiles []byte
	if old > 0 {
		tiles = Path(long, uint64(old-1))
	}
	root, err := EarlierRoot(uint64(old), uint64(len(long)), tiles, Root(long))
	if err != nil {
		return netRefused(err)
	}
	return netObject{"continues": root == c.text(t, "root")}
}

func netRunPath(t *testing.T, c netCase) any {
	index, count := uint64(c.number(t, "index")), c.number(t, "count")
	if !c.has("tiles") {
		names := netNames(count)
		tiles := Path(names, index)
		if err := CheckPath(names[index], index, uint64(count), tiles, Root(names)); err != nil {
			t.Error("the own path fails:", err)
		}
		return netObject{"tiles": hex.EncodeToString(tiles)}
	}
	tiles, err := hex.DecodeString(c.text(t, "tiles"))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPath(c.text(t, "name"), index, uint64(count), tiles, c.text(t, "root")); err != nil {
		return netRefused(err)
	}
	return netAccepted
}

// ---- regions, addresses, levels ----

func netRunRegion(t *testing.T, c netCase) any {
	switch {
	case c.has("text"):
		r, err := ParseRegion(c.text(t, "text"))
		if err != nil {
			return netRefused(err)
		}
		if r.String() != c.text(t, "text") {
			t.Error("written back as", r)
		}
		return netObject{"bits": r.Bits}
	case c.has("key"):
		var k Key
		if _, err := hex.Decode(k[:], []byte(c.text(t, "key"))); err != nil {
			t.Fatal(err)
		}
		return netObject{"region": OfKey(k).First(int(c.number(t, "bits")))}
	case c.has("own"):
		return netObject{"region": c.region(t, "own").Neighbour(int(c.number(t, "neighbour")))}
	default:
		a, b := *c.region(t, "a"), *c.region(t, "b")
		return netObject{"shared_bits": Shared(a, b), "a_inside_b": b.Contains(a)}
	}
}

func netRunAddress(t *testing.T, c netCase) any {
	binding := c.text(t, "binding")
	if !c.has("address") || string(c["address"]) == "null" {
		// A binding with no host is its own address group (section 2).
		return netObject{"group": Group(binding, "anything", netip.Addr{}), "allowed": true}
	}
	address := c.text(t, "address")
	ip := netip.MustParseAddr(address)
	literal := "https://" + netip.AddrPortFrom(ip, 8443).String() + "/x"
	named := Group(binding, literal, netip.Addr{})
	if used := Group(binding, "https://node.example", ip); used != named {
		t.Errorf("the group of the literal is %s, and of the used address %s", named, used)
	}
	allowed := MayConnect(ip, "public")
	if c.has("came_from") {
		// MSH-028, last row: the record came from this address, or over a connection this node opened to the same range.
		source := netip.MustParseAddr(c.text(t, "came_from"))
		allowed = MayConnectFrom(ip, source, c.boolean(t, "opened"), "public")
	}
	return netObject{"group": named, "allowed": allowed}
}

type netContact struct {
	ID       string
	Region   *Region
	Group    string
	Since    int64
	Answered int64
	Pin      bool
	Sources  []string
	Before   bool `json:"before_the_start"` // changes nothing for MSH-027
}

var netEpoch = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func netAt(seconds int64) time.Time { return netEpoch.Add(time.Duration(seconds) * time.Second) }

func (v netContact) contact() Contact {
	return Contact{ID: v.ID, Region: v.Region, Group: v.Group, Known: netAt(v.Since), Sources: v.Sources, PinMatched: v.Pin}
}

func netRunLevel(t *testing.T, c netCase) any {
	switch {
	case c.has("nodes"):
		return netRunOrder(t, c)
	case c.has("contacts"):
		return netRunNear(t, c)
	default:
		var regions []*Region
		c.read(t, "regions", &regions)
		return netObject{"reference_bits": ReferenceBits(c.region(t, "own"), regions)}
	}
}

func netRunOrder(t *testing.T, c netCase) any {
	var nodes []*Region
	c.read(t, "nodes", &nodes)
	target, ref := *c.region(t, "region"), int(c.number(t, "reference_bits"))
	fitting := []*Region{}
	for _, r := range nodes {
		if Fits(r, target, ref) {
			fitting = append(fitting, r)
		}
	}
	slices.SortStableFunc(nodes, func(a, b *Region) int { return Level(b, target, ref) - Level(a, target, ref) })
	var order [][]*Region
	last := -1
	for _, r := range nodes {
		level := Level(r, target, ref)
		if level != last {
			order = append(order, nil)
		}
		order[len(order)-1], last = append(order[len(order)-1], r), level
	}
	return netObject{"order": order, "fitting": fitting}
}

func netRunNear(t *testing.T, c netCase) any {
	var contacts []netContact
	var drawn []string
	c.read(t, "contacts", &contacts)
	c.read(t, "drawn", &drawn)
	table := NewTable("self", "public", nil, rand.New(rand.NewPCG(1, 1)))
	table.Now = true
	for i, v := range contacts {
		v.Since = int64(i)
		if !table.Proven(v.contact(), netAt(0)) {
			t.Fatal("no place for", v.ID)
		}
		table.Get(v.ID).Answered = netAt(-v.Answered)
	}
	ref := int(c.number(t, "reference_bits"))
	chosen := table.near(c.region(t, "region"), ref, netAt(0), func(rest []*Contact) {
		slices.SortFunc(rest, func(a, b *Contact) int { return slices.Index(drawn, a.ID) - slices.Index(drawn, b.ID) })
	})
	near := []string{}
	for _, c := range chosen {
		near = append(near, c.ID)
	}
	return netObject{"near": near}
}

// ---- contacts ----

func netRunContact(t *testing.T, c netCase) any {
	switch {
	case c.has("former_seconds"):
		var durations []int64
		c.read(t, "former_seconds", &durations)
		table := NewTable("self", "public", nil, netRnd())
		table.UseNow()
		for i, seconds := range durations {
			netDepart(t, table, i, seconds)
		}
		forgotten := []int{}
		for i := range durations {
			if table.former.get(strconv.Itoa(i)) == nil {
				forgotten = append(forgotten, i)
			}
		}
		return netObject{"forgotten": forgotten}
	case c.has("questions"):
		return netRunQuestions(t, c)
	case c.has("at"):
		return netRunLocal(t, c)
	case c.has("pins"):
		p := Proof{Verified: c.boolean(t, "records_verified"), InRecord: c.boolean(t, "address_in_record"),
			TLSKey: c.text(t, "tls_key"), SignedAnswer: c.boolean(t, "signed_fresh_nonce"), Answered: c.boolean(t, "answered")}
		c.read(t, "pins", &p.Pins)
		contact, private := p.Check()
		return netObject{"contact": contact, "private": private}
	case c.has("failed"):
		return netRunFailures(t, c)
	default:
		return netRunPlace(t, c)
	}
}

// netLocator is one address in a node record, with the pins that count there.
type netLocator struct {
	Binding string
	Address string
	Pins    []string
}

// netRunLocal builds the proof of a connection whose address came from the locators (MSH-026, MSH-030).
// On the local link every https locator counts, and the address counts as one of them.
func netRunLocal(t *testing.T, c netCase) any {
	var at []netLocator
	c.read(t, "at", &at)
	address, local := c.text(t, "address"), c.boolean(t, "local")
	var pins []string
	here := false
	for _, x := range at {
		if x.Binding == "https" && (local || x.Address == address) {
			here = true
			pins = append(pins, x.Pins...)
		}
	}
	p := Proof{Verified: true, InRecord: local || here, Pins: pins, TLSKey: c.text(t, "tls_key"),
		SignedAnswer: c.boolean(t, "signed_fresh_nonce"), Answered: true}
	contact, private := p.Check()
	return netObject{"contact": contact, "private": private}
}

// netRunQuestions plays the questions and the answers of another contact (MSH-032).
// A null reply is a failed question, a code is not, and "answer" is a well-formed answer.
func netRunQuestions(t *testing.T, c netCase) any {
	var questions [][]json.RawMessage
	var others []int64
	c.read(t, "questions", &questions)
	c.read(t, "another_answers", &others)
	table := NewTable("self", "public", nil, rand.New(rand.NewPCG(1, 1)))
	table.Now = true
	table.Proven(Contact{ID: "a", Group: "g1"}, netAt(-60))
	table.Proven(Contact{ID: "b", Group: "g2"}, netAt(-60))
	type ev struct {
		sec   int64
		other bool
		reply json.RawMessage
	}
	var line []ev
	for _, q := range questions {
		var sec int64
		if err := json.Unmarshal(q[0], &sec); err != nil {
			t.Fatal(err)
		}
		line = append(line, ev{sec, false, q[1]})
	}
	for _, sec := range others {
		line = append(line, ev{sec: sec, other: true})
	}
	slices.SortStableFunc(line, func(a, b ev) int { return int(a.sec - b.sec) })
	lost := false
	for _, e := range line {
		at := netAt(e.sec)
		if e.other {
			table.Answered("b", at)
			continue
		}
		if len(e.reply) == 0 || string(e.reply) == "null" {
			lost = table.Failed("a", at) || lost
			continue
		}
		var reply string
		if err := json.Unmarshal(e.reply, &reply); err != nil {
			t.Fatal(err)
		}
		if reply == "answer" {
			table.Answered("a", at)
		} else {
			table.Code("a")
		}
	}
	return netObject{"loses_place": lost}
}

func netRunFailures(t *testing.T, c netCase) any {
	var failed []int64
	c.read(t, "failed", &failed)
	table := NewTable("self", "public", nil, rand.New(rand.NewPCG(1, 1)))
	table.Now = true
	table.Proven(Contact{ID: "a", Group: "g1"}, netAt(-60))
	table.Proven(Contact{ID: "b", Group: "g2"}, netAt(-60))
	lost := false
	for _, second := range failed {
		if c.boolean(t, "another_answers") {
			table.Answered("b", netAt(second))
		}
		lost = table.Failed("a", netAt(second))
	}
	return netObject{"loses_place": lost}
}

func netRunPlace(t *testing.T, c netCase) any {
	var contacts []netContact
	var newcomer netContact
	c.read(t, "contacts", &contacts)
	c.read(t, "new", &newcomer)
	table := NewTable("self", "public", c.region(t, "own"), rand.New(rand.NewPCG(1, 1)))
	table.Now = true
	// These contacts already have places. Some may have arrived before
	// the group limit took effect, just like contacts read from disk.
	for _, v := range contacts {
		held := v.contact()
		held.Answered = netAt(v.Answered)
		table.put(table.listOf(held.Region), &held)
	}
	kept := table.Proven(newcomer.contact(), netAt(1000))
	dropped := []string{}
	for _, v := range contacts {
		if v.ID != newcomer.ID && table.Get(v.ID) == nil {
			dropped = append(dropped, v.ID)
		}
	}
	return netObject{"kept": kept, "dropped": dropped}
}

// ---- lookups ----

type netNode struct {
	Region    *Region
	Group     string
	Near      []string
	Revision  *uint64
	Listings  int
	LeavesOut bool            `json:"leaves_out"`
	Answers   json.RawMessage // true, false, or the only address label that answers
	Covers    *bool
	States    *Region // the region in the answer, when it is not the one that was named
	Reached   string  // the address group of the connection, when it is not the one named
}

// netWorld gives each group and each address label its own /16, so Group tells them apart.
// A bare name uses the group's address. A name with @ uses that label's address (MSH-033).
type netWorld struct {
	network map[string]netNode
	index   map[string]int
}

func (w *netWorld) address(key string) Address {
	if _, ok := w.index[key]; !ok {
		w.index[key] = len(w.index)
	}
	g := w.index[key]
	return Address{Binding: "https", Address: fmt.Sprintf("https://%d.%d.0.1:443", 20+g/200, g%200)}
}

func (w *netWorld) groupOf(key string) string {
	a := w.address(key)
	return Group(a.Binding, a.Address, netip.Addr{})
}

func (w *netWorld) peer(entry string) Peer {
	id, label, named := strings.Cut(entry, "@")
	n := w.network[id]
	key := "group:" + n.Group
	if named {
		key = "label:" + label
	}
	return Peer{ID: id, At: []Address{w.address(key)}, Region: n.Region}
}

// answersAt tells whether this node answers at the address that was asked.
// A missing answers means it answers. A label means only that address.
func (w *netWorld) answersAt(n netNode, asked Address) bool {
	if len(n.Answers) == 0 || string(n.Answers) == "null" {
		return true
	}
	var yes bool
	if json.Unmarshal(n.Answers, &yes) == nil {
		return yes
	}
	var label string
	if json.Unmarshal(n.Answers, &label) == nil {
		return asked == w.address("label:"+label)
	}
	return false
}

func netRunLookup(t *testing.T, c netCase) any {
	w := &netWorld{index: map[string]int{}}
	var starts []string
	c.read(t, "network", &w.network)
	c.read(t, "starts", &starts)
	target := *c.region(t, "region")
	var contacts []Contact
	for _, id := range starts {
		p := w.peer(id)
		contacts = append(contacts, Contact{ID: id, At: p.At, Used: p.At[0], Region: p.Region})
	}
	goal := Goal{Slot: true}
	if c.has("listings_wanted") {
		goal = Goal{Wanted: int(c.number(t, "listings_wanted"))}
	}
	l := NewLookup("self", target, contacts, int(c.number(t, "reference_bits")), goal)
	l.Now, l.EveryPath = true, true
	if c.has("proven") {
		var proven map[string]string
		c.read(t, "proven", &proven)
		l.proven = map[string]Address{}
		for id, label := range proven {
			l.proven[id] = w.address("label:" + label)
		}
	}
	asked := []string{}
	for p, ok := l.Next(); ok; p, ok = l.Next() {
		asked = append(asked, p.ID)
		n := w.network[p.ID]
		if len(p.At) == 0 || !w.answersAt(n, p.At[0]) {
			l.Silent(p.ID)
			continue
		}
		var near []Peer
		for _, entry := range n.Near {
			near = append(near, w.peer(entry))
		}
		region := n.Region
		if n.States != nil {
			region = n.States
		}
		covers := false
		switch {
		case n.Covers != nil:
			covers = *n.Covers
		case region != nil:
			covers = region.Contains(target)
		}
		key := "group:" + n.Group
		if n.Reached != "" {
			key = "group:" + n.Reached
		}
		// The group that counts is the one reached, or else the one that was named (MSH-033).
		l.Reached(p.ID, w.groupOf(key))
		var best uint64
		if n.Revision != nil {
			best = *n.Revision
		}
		if n.LeavesOut {
			l.MarkLeftOut(p.ID)
		}
		l.Answer(p.ID, covers, region, near, best, n.Listings)
	}
	n, g, _, _ := l.Result()
	var revision any
	// What the asking node holds belongs to the result and ends no lookup (MSH-033), so l never hears of it. In package
	// node, search takes it from localAnswer.
	if best := max(l.Best(), uint64(c.number(t, "own_revision"))); best > 0 {
		revision = best
	}
	out := netObject{"asked": asked, "end": l.End(), "covering": n, "groups": g, "others": l.Others(), "revision": revision}
	if count := l.LeaveOut(); count > 0 {
		out["leave_out"] = count
	}
	return out
}

// ---- states and the timer ----

func netRunState(t *testing.T, c netCase) any {
	var contacts []netContact
	c.read(t, "contacts", &contacts)
	var list []*Contact
	for _, v := range contacts {
		contact := v.contact()
		contact.Answered = netAt(-v.Answered)
		if v.Answered < 0 && c.has("confirmed") { // stored before the operator confirmed the time
			contact.confirmed(netAt(-c.number(t, "confirmed")))
		}
		list = append(list, &contact)
	}
	var readBack []time.Time
	if c.has("returned") {
		var ages map[string]int64
		c.read(t, "returned", &ages)
		for _, age := range ages {
			at := netAt(-age)
			if age < 0 {
				at = notAhead(at, netAt(-c.number(t, "confirmed")))
			}
			readBack = append(readBack, at)
		}
	} else {
		readBack = slices.Repeat([]time.Time{netAt(-60)}, int(c.number(t, "read_back")))
	}
	state, reasons := StateRecent(c.boolean(t, "on"), list, c.boolean(t, "own_record"), readBack, netAt(0))
	if reasons == nil {
		reasons = []string{}
	}
	return netObject{"state": state, "reasons": reasons}
}

func netRunTimer(t *testing.T, c netCase) any {
	if c.has("others_wait") {
		return netObject{"asks_for_notices": AskForNotices(int(c.number(t, "since")), c.boolean(t, "others_wait"))}
	}
	live := int(c.number(t, "live"))
	rnd := rand.New(rand.NewPCG(1, 1))
	if c.has("moved") {
		if c.boolean(t, "leaves") || c.boolean(t, "first") {
			t.Skip("node/leave.go publishes without a timer, and node/engine.go sets the wait before the first turn to 0")
		}
		if c.boolean(t, "new") {
			return netRunWaitNew(t, live, c.number(t, "moved"), rnd)
		}
		return netRunWait(t, live, c.number(t, "moved"), rnd)
	}
	if run := netWaitsOf(c); run != nil {
		return run(t, c)
	}
	var has []int
	c.read(t, "work", &has)
	work := map[int]bool{}
	for _, task := range has {
		work[task] = true
	}
	timer := Timer{Last: int(c.number(t, "last")), Odd: c.number(t, "done")%2 == 1}
	tasks := []any{}
	for turn := range c.number(t, "turns") {
		fresh := c.boolean(t, "new") && live > 0 && (!c.has("new_for") || turn < c.number(t, "new_for"))
		task := timer.Turn(work, live, fresh, turn == 0 && c.boolean(t, "first"), rnd)
		switch {
		case task == TaskCandidate && live == 0 && !timer.Odd:
			tasks = append(tasks, "contact")
		case task == TaskCandidate:
			tasks = append(tasks, "candidate")
		case fresh:
			tasks = append(tasks, "fewest copies")
		case task == TaskNone:
			tasks = append(tasks, nil)
		default:
			tasks = append(tasks, task)
		}
	}
	return netObject{"tasks": tasks}
}

// netRunWait measures the shortest and the longest wait.
func netRunWait(t *testing.T, live int, moved int64, rnd *rand.Rand) any {
	least, most := time.Hour, time.Duration(0)
	for range 20000 {
		wait := Wait(live, moved, rnd)
		least, most = min(least, wait), max(most, wait)
	}
	return netObject{"wait": []float64{least.Round(100 * time.Millisecond).Seconds(), most.Round(100 * time.Millisecond).Seconds()}}
}

// netRunWaitNew is the same measure for a new node (MSH-036): 1 to 3 seconds.
func netRunWaitNew(t *testing.T, live int, moved int64, rnd *rand.Rand) any {
	least, most := time.Hour, time.Duration(0)
	for range 20000 {
		wait := WaitNew(live, moved, rnd)
		least, most = min(least, wait), max(most, wait)
	}
	return netObject{"wait": []float64{least.Round(100 * time.Millisecond).Seconds(), most.Round(100 * time.Millisecond).Seconds()}}
}

// ---- repairs ----

// halfSource is the draw of Narrow: 0 or 1, the bit the case already drew.
type halfSource int64

func (h halfSource) Uint64() uint64 { return uint64(h) }

type netStoredRecord struct {
	ID       string
	Size     int64
	Keys     []string
	Mine     bool
	Replaces string
	Evidence int64
}

type netBuiltRecord struct {
	record obj
	name   string
	issuer string
	topic  string
}

func netStoreTopic(t *testing.T, inside Region, salt string) string {
	t.Helper()
	for i := 0; ; i++ {
		topic := fmt.Sprintf("/store/%s-%d", salt, i)
		if inside.Contains(OfKey(ListKey{Kind: "topic", Value: topic}.Key())) {
			return topic
		}
	}
}

func netStoreListing(t *testing.T, issuer, id, topic, key string, at time.Time, bytes int64) obj {
	t.Helper()
	m := formSigned(plainListing(issuer, id, topic, issuer, at), "AAAA")
	m["kind"], m["title"] = "a", "x"
	m["signatures"].([]any)[0].(obj)["key_id"] = key
	raw, err := wwap.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(raw)) <= bytes {
		n := int(4 + bytes - int64(len(raw)))
		if n%4 == 1 {
			n--
		}
		m["signatures"].([]any)[0].(obj)["value"] = strings.Repeat("A", n)
		m["summary"] = strings.Repeat("s", int(bytes-size(t, m)))
	}
	if _, err := wwap.CheckRecord(m, "wwap.listing"); err != nil {
		t.Fatal(err)
	}
	if have := size(t, m); have != max(bytes, int64(len(raw))) {
		t.Fatalf("the listing has %d bytes, want %d", have, max(bytes, int64(len(raw))))
	}
	return m
}

func netStoreEvidence(t *testing.T, id string) (obj, string, int64) {
	t.Helper()
	key := wwap.KeyID(formOnly, []byte{0, 0, 0})
	d := formSigned(obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": "d2", "identity": id, "identity_sequence": "0",
		"key": obj{"key_id": key, "suite": formOnly, "public_key": "AAAA"}, "purposes": []any{"mesh", "offer"}, "limits": []any{},
		"not_before": "2026-12-01T00:00:00Z", "expires_at": "2027-12-01T00:00:00Z"}, "AAAA")
	if _, err := wwap.CheckRecord(d, "wwap.delegation"); err != nil {
		t.Fatal(err)
	}
	evidence := newEvidence()
	evidence["delegations"] = []any{d}
	return evidence, key, size(t, d)
}

// netRunStore gives the abstract records real signatures and their stated sizes. When
// evidence is missing, the byte limit is translated by its real size minus the abstract
// one; every comparison of used and available room is then the same as in the case.
func netRunStore(t *testing.T, c netCase) any {
	h := openTest(t, countAsChecked)
	own := *c.region(t, "own")
	h.SetRegion(&own)
	foreign := nameFor("the common issuer of store vectors")
	for own.Contains(OfKey(ListKey{Kind: "id", Value: foreign}.Key())) {
		foreign = nameFor(foreign)
	}
	var stored []netStoredRecord
	c.read(t, "store", &stored)
	built := map[string]netBuiltRecord{}
	for i, x := range stored {
		issuer := foreign
		if x.Mine {
			issuer = holdNode
		}
		if !h.knows(issuer) {
			know(t, h, issuer, 0)
		}
		region := *c.region(t, "own")
		for _, text := range x.Keys {
			part, err := ParseRegion(text)
			if err != nil {
				t.Fatal(err)
			}
			region = part
		}
		topic := netStoreTopic(t, region, x.ID)
		m := netStoreListing(t, issuer, x.ID, topic, workingKey, testStart.Add(time.Duration(i)*time.Second), x.Size)
		name := member(t, m).Digest()
		built[x.ID] = netBuiltRecord{record: m, name: name, issuer: issuer, topic: topic}
		if got := offerFrom(h, "", testStart.Add(time.Duration(i)*time.Second), m)[0]; got.Status != "kept" {
			t.Fatalf("%s was not stored: %v", x.ID, got.JSON())
		}
	}
	gone := func(replaced string) []string {
		left := []string{}
		for _, x := range stored {
			if x.ID != replaced && h.items[built[x.ID].name] == nil {
				left = append(left, x.ID)
			}
		}
		return left
	}
	room := c.number(t, "room")
	if !c.has("offered_record") {
		h.Limits.Bytes = room
		h.Expire(testStart.Add(2 * time.Minute))
		return netObject{"leave": gone(""), "stops_copying": h.Full()}
	}
	var offered netStoredRecord
	c.read(t, "offered_record", &offered)
	issuer, id, topic := foreign, offered.ID, netStoreTopic(t, *c.region(t, "own"), offered.ID)
	if offered.Replaces != "" {
		old := built[offered.Replaces]
		issuer, id, topic = old.issuer, old.record["listing_id"].(string), old.topic
	} else {
		region, err := ParseRegion(offered.Keys[0])
		if err != nil {
			t.Fatal(err)
		}
		topic = netStoreTopic(t, region, offered.ID)
	}
	key, evidence, extra := workingKey, newEvidence(), int64(0)
	if offered.Evidence > 0 {
		evidence, key, extra = netStoreEvidence(t, issuer)
	}
	m := netStoreListing(t, issuer, id, topic, key, testStart.Add(time.Hour), offered.Size)
	h.Limits.Bytes = int64(justFull(int(room + size(t, m) + extra - offered.Size - offered.Evidence)))
	result := h.Offer(Put{Evidence: evidence, Records: []map[string]any{m}}, "", testStart.Add(time.Hour))[0]
	answer := result.Status
	if result.Code != nil {
		answer = *result.Code
	}
	return netObject{"answer": answer, "leave": gone(offered.Replaces)}
}

func netRunRepair(t *testing.T, c netCase) any {
	if c.has("known") {
		var regions []*Region
		c.read(t, "regions", &regions)
		var k Key
		if _, err := hex.Decode(k[:], []byte(c.text(t, "drawn"))); err != nil {
			t.Fatal(err)
		}
		return netObject{"region": firstRegion(int(c.number(t, "known")), ReferenceBits(nil, regions), k)}
	}
	if c.has("turns") {
		return netRunTurns(t, c)
	}
	switch {
	case c.has("own_records"), c.has("last"):
		t.Skip("in package node: offerFor and nextCopy")
	case c.has("store"):
		return netRunStore(t, c)
	case c.has("answered"):
		return netRunOffers(t, c)
	case c.has("passed"):
		return netRunNextNeighbour(t, c)
	}
	var contacts []netContact
	c.read(t, "contacts", &contacts)
	var list []*Contact
	for _, v := range contacts {
		contact := v.contact()
		list = append(list, &contact)
	}
	own := *c.region(t, "own")
	records, room := netStoreOf(t, c, own)
	if !c.has("neighbour") {
		if records >= 0 && records <= room {
			return netObject{"region": own} // as narrow in package node
		}
		if c.has("drawn_half") {
			region, _ := Narrow(own, list, own.Bits, rand.New(halfSource(c.number(t, "drawn_half"))))
			return netObject{"region": region}
		}
		region, _ := MayNarrow(own, list, own.Bits)
		return netObject{"region": region}
	}
	i := int(c.number(t, "neighbour"))
	widen, low := Check(i, own, list, c.number(t, "candidates") > 0, int(c.number(t, "low")))
	if widen && (records < 0 || MayWiden(records, own.Bits, i, room)) {
		return netObject{"count": CountIn(own.Neighbour(i), own.Bits, list), "low": low, "region": own.First(i)}
	}
	return netObject{"count": CountIn(own.Neighbour(i), own.Bits, list), "low": low, "region": own}
}

// netStoreOf gives the size of the records with a key in the own region, -1 when the case has none, and the room.
func netStoreOf(t *testing.T, c netCase, own Region) (int, int) {
	if !c.has("records") || !c.has("room") {
		return -1, 0
	}
	room := int(c.number(t, "room"))
	var whole int
	if json.Unmarshal(c["records"], &whole) == nil {
		return whole, room
	}
	var list []struct {
		Size int
		Keys []Region
	}
	c.read(t, "records", &list)
	inside := 0
	for _, r := range list {
		if slices.ContainsFunc(r.Keys, own.Contains) {
			inside += r.Size
		}
	}
	return inside, room
}

// netRunTurns asks Checks for the next neighbour as the own region changes (MSH-038).
func netRunTurns(t *testing.T, c netCase) any {
	var texts []string
	c.read(t, "turns", &texts)
	var checks Neighbours
	checked := []any{}
	for _, s := range texts {
		r, err := ParseRegion(s)
		if err != nil {
			t.Fatal(err)
		}
		i, ok := checks.Next(r, netEpoch)
		if !ok {
			checked = append(checked, nil)
			continue
		}
		checks.Checked(i, r, nil, true, 0, netEpoch)
		checked = append(checked, r.Neighbour(i).String())
	}
	return netObject{"checked": checked}
}

// ---- attempts ----

func netRunAttempt(t *testing.T, c netCase) any {
	switch {
	case c.has("steps"):
		return netRunSteps(t, c)
	case c.has("failures"):
		n := int(c.number(t, "failures"))
		rnd := rand.New(rand.NewPCG(1, 1))
		for range 1000 {
			if w := RetryWait(n, rnd); w < 0 || w > RetryLimit(n) {
				t.Errorf("a wait of %s is outside the limit", w)
			}
		}
		return netObject{"longest_wait": RetryLimit(n).Seconds()}
	case c.has("drawn_wait"):
		table := NewTable("self", "public", nil, rand.New(rand.NewPCG(1, 1)))
		table.Now = true
		ip := netip.MustParseAddr("198.51.100.7")
		table.Proven(Contact{ID: "a", Group: "g1", IP: ip}, netAt(0))
		table.WaitUntil("a", netAt(c.number(t, "drawn_wait")))
		passed := netAt(c.number(t, "passed"))
		if c.boolean(t, "it_connects") {
			table.Heard(ip.String(), passed)
		}
		if c.has("network_returned") && c.boolean(t, "network_returned") {
			table.Get("a").Fails = []time.Time{netAt(0)}
			if c.number(t, "live") == 0 {
				table.Get("a").Answered = passed.Add(-time.Hour)
			}
			table.NetworkReturned(passed)
		}
		return netObject{"tried": table.Get("a").Due(passed)}
	case c.has("attempts"):
		var raw [][2]*int64
		c.read(t, "attempts", &raw)
		spans := make([]AttemptSpan, len(raw))
		for i, a := range raw {
			spans[i] = AttemptSpan{First: a[0], End: *a[1]}
		}
		return netObject{"begins": AttemptBegins(spans)}
	default:
		var heard []int64
		c.read(t, "heard", &heard)
		var errorAt *int64
		if c.has("error") {
			e := c.number(t, "error")
			errorAt = &e
		}
		return netObject{"ends": AttemptEnds(heard, c.number(t, "wait"), errorAt)}
	}
}

// ---- stories in steps ----

// netStory is what the steps of one case share.
type netStory struct {
	table  *Table
	covers *Covers
	guard  *ClockGuard
	own    OwnGuard
	now    time.Time
	named  int
}

func netRunSteps(t *testing.T, c netCase) any {
	s := &netStory{table: NewTable("self", "public", nil, rand.New(rand.NewPCG(1, 1))), now: netAt(0)}
	s.table.Now = true
	if c.has("own") { // The store starts complete. Only a step can record a reply.
		s.covers = &Covers{Own: c.region(t, "own"), Now: true}
	}
	if c.has("wall") {
		s.guard = &ClockGuard{}
		if c.has("stored") && string(c["stored"]) != "null" {
			s.guard.Stored = time.Unix(c.number(t, "stored"), 0)
		}
		s.guard.Look(time.Unix(c.number(t, "wall"), 0), time.Duration(c.number(t, "forward"))*time.Second)
	}
	var steps []netCase
	c.read(t, "steps", &steps)
	for i, step := range steps {
		do := step.text(t, "do")
		run := netStepsOf[do]
		if run == nil {
			t.Fatalf("unknown step %q", do)
		}
		var at int64
		if err := json.Unmarshal(step["at"], &at); err == nil {
			s.now = netAt(at)
		}
		netSame(t, fmt.Sprintf("step %d, %s: ", i+1, do), step["expect"], run(t, s, step))
	}
	return nil
}

var netAccepted = netObject{"accepted": true}

var netStepsOf = map[string]func(t *testing.T, s *netStory, step netCase) any{
	"introduced": func(t *testing.T, s *netStory, step netCase) any {
		for _, id := range step.names(t) {
			if step.boolean(t, "pack") {
				s.table.IntroducePack(Peer{ID: id}, step.text(t, "source"), s.now)
			} else {
				s.table.Introduce(Peer{ID: id}, step.text(t, "source"), s.now)
			}
		}
		return s.sources(step.names(t))
	},
	"named-by": func(t *testing.T, s *netStory, step netCase) any {
		by := s.proven(step.text(t, "by"))
		for _, id := range step.names(t) {
			s.table.IntroduceBy(by, Peer{ID: id}, s.now)
		}
		return s.sources(step.names(t))
	},
	"named-many": func(t *testing.T, s *netStory, step netCase) any {
		by := s.proven(step.text(t, "by"))
		for i := range step.number(t, "count") {
			s.table.IntroduceBy(by, Peer{ID: fmt.Sprintf("%s-%d", by, i)}, s.now)
		}
		return netObject{"places": s.table.Candidates()}
	},
	"records-from": func(t *testing.T, s *netStory, step netCase) any {
		var from []string
		group := step.text(t, "group")
		if step.has("by") {
			by := s.proven(step.text(t, "by"))
			from = s.table.Sources(by)
		}
		for _, id := range step.names(t) {
			s.table.IntroduceRecordFrom(Peer{ID: id}, from, group, s.now)
		}
		return s.sources(step.names(t))
	},
	"records-of-strangers": func(t *testing.T, s *netStory, step netCase) any {
		groups := step.number(t, "groups")
		for i := range step.number(t, "count") {
			s.table.IntroduceRecordFrom(Peer{ID: fmt.Sprintf("stranger-%d", i)}, nil, fmt.Sprintf("g%d", i%groups), s.now)
		}
		return netObject{"places": s.table.Candidates()}
	},
	"next-candidate": func(t *testing.T, s *netStory, step netCase) any {
		var drawn, proves, waits, noPlace, busy []string
		step.read(t, "drawn", &drawn)
		step.read(t, "proves", &proves)
		step.read(t, "waits", &waits)
		step.read(t, "no_place", &noPlace)
		step.read(t, "busy", &busy)
		got, ok := s.table.Turn(drawn, proves, waits, noPlace, busy)
		if !ok {
			return netObject{"tried": nil}
		}
		return netObject{"tried": got}
	},
	"loses-its-place": func(t *testing.T, s *netStory, step netCase) any {
		if c := s.table.Get(step.text(t, "node")); c != nil {
			s.table.lose(c)
		}
		return netAccepted
	},
	"addresses": func(t *testing.T, s *netStory, step netCase) any {
		var raw []string
		step.read(t, "at", &raw)
		addrs := make([]Address, len(raw))
		for i, a := range raw {
			addrs[i] = Address{Binding: "https", Address: a}
		}
		ordered := s.table.OrderAddresses(step.text(t, "node"), addrs, step.boolean(t, "person"))
		tried := make([]string, len(ordered))
		for i, a := range ordered {
			tried[i] = a.Address
		}
		return netObject{"tried": tried}
	},
	"try-host": func(t *testing.T, s *netStory, step netCase) any {
		ip := netip.MustParseAddr(step.text(t, "address"))
		now, err := wwap.ParseInstant(step.text(t, "at"))
		if err != nil {
			t.Fatal(err)
		}
		s.now = now
		var given time.Time
		if step.has("given") {
			if given, err = wwap.ParseInstant(step.text(t, "given")); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.table.TryHost(ip, step.text(t, "name"), step.text(t, "node"), now, netip.Addr{}, false, given); err != nil {
			return netRefused(err)
		}
		return netAccepted
	},
	"failed": func(t *testing.T, s *netStory, step netCase) any {
		ip := netip.MustParseAddr(step.text(t, "address"))
		s.table.FailedHost(ip, step.text(t, "name"), step.text(t, "node"))
		return netAccepted
	},
	"answers-busy": func(t *testing.T, s *netStory, step netCase) any {
		ip := netip.MustParseAddr(step.text(t, "address"))
		var retry *int64
		if step.has("retry_after_seconds") {
			n := step.number(t, "retry_after_seconds")
			retry = &n
		}
		return netObject{"wait": s.table.AnswersBusyAt(s.table.hostKey(ip), step.text(t, "name"), step.text(t, "node"), retry)}
	},
	"proved": func(t *testing.T, s *netStory, step netCase) any {
		ip := netip.MustParseAddr(step.text(t, "address"))
		now := s.now
		if step.has("at") {
			var err error
			if now, err = wwap.ParseInstant(step.text(t, "at")); err != nil {
				t.Fatal(err)
			}
			s.now = now
		}
		s.table.ProvedHostAt(ip, step.text(t, "name"), step.text(t, "node"), now)
		return netAccepted
	},
	"asks-signed": func(t *testing.T, s *netStory, step netCase) any {
		ip := netip.MustParseAddr(step.text(t, "address"))
		now, err := wwap.ParseInstant(step.text(t, "at"))
		if err != nil {
			t.Fatal(err)
		}
		s.now = now
		if err := s.table.AsksSigned(ip, step.text(t, "name"), step.text(t, "node"), now); err != nil {
			return netRefused(err)
		}
		return netAccepted
	},
	"many-prove": func(t *testing.T, s *netStory, step netCase) any {
		ip := netip.MustParseAddr(step.text(t, "address"))
		now, err := wwap.ParseInstant(step.text(t, "at"))
		if err != nil {
			t.Fatal(err)
		}
		s.now = now
		opened := 0
		for range step.number(t, "count") {
			s.named++
			name := fmt.Sprintf("https://example.net/many/%d", s.named)
			node := fmt.Sprintf("many-%d", s.named)
			if s.table.TryHost(ip, name, node, now, netip.Addr{}, false, time.Time{}) == nil {
				opened++
				s.table.ProvedHostAt(ip, name, node, now)
			}
		}
		return netObject{"opened": opened}
	},
	"many-fail": func(t *testing.T, s *netStory, step netCase) any {
		ip := netip.MustParseAddr(step.text(t, "address"))
		now, err := wwap.ParseInstant(step.text(t, "at"))
		if err != nil {
			t.Fatal(err)
		}
		s.now = now
		opened := 0
		for range step.number(t, "count") {
			s.named++
			name := fmt.Sprintf("https://example.net/many/%d", s.named)
			node := fmt.Sprintf("many-%d", s.named)
			if s.table.TryHost(ip, name, node, now, netip.Addr{}, false, time.Time{}) == nil {
				opened++
				s.table.FailedHost(ip, name, node)
			}
		}
		return netObject{"opened": opened}
	},
	"clocks": func(t *testing.T, s *netStory, step netCase) any {
		wall := time.Unix(step.number(t, "wall"), 0)
		s.guard.Look(wall, time.Duration(step.number(t, "forward"))*time.Second)
		var contacts, others []int64
		step.read(t, "contacts", &contacts)
		step.read(t, "others", &others)
		// Live contacts decide, and only they end a doubt. Without one, the nodes
		// that answered show whether the clock differs (MSH-031).
		list := contacts
		differences := s.guard.Recent(func(string) bool { return true })
		live := len(list) > 0 || len(differences) > 0
		if !live {
			list = others
		}
		for _, asOf := range list {
			differences = append(differences, wall.Sub(time.Unix(asOf, 0)))
		}
		s.guard.Contacts(differences, live)
		return netObject{"tell": len(s.guard.Reasons()) > 0, "sign": s.guard.MaySign(), "delete": s.guard.MayDelete()}
	},
	"heard-from": func(t *testing.T, s *netStory, step netCase) any {
		var name string
		step.read(t, "name", &name)
		s.guard.Heard(name, time.Unix(step.number(t, "as_of"), 0), time.Unix(step.number(t, "wall"), 0), time.Duration(step.number(t, "forward"))*time.Second)
		return netAccepted
	},
	"confirm-time": func(t *testing.T, s *netStory, step netCase) any {
		s.guard.Confirm()
		return netAccepted
	},
	"question": func(t *testing.T, s *netStory, step netCase) any {
		// A signed answer is BUSY while the node must not sign, also after a small step back (MSH-031).
		if step.boolean(t, "sign") && (!s.guard.MaySign() || s.guard.wall.Before(s.guard.Stored)) {
			return netObject{"error": "BUSY"}
		}
		return netObject{"as_of": s.guard.wall.Unix()}
	},
	"starts-again": func(t *testing.T, s *netStory, step netCase) any {
		// The restart itself supplies the first reading of both clocks.
		s.guard = &ClockGuard{Stored: s.guard.Stored}
		s.guard.Look(time.Unix(step.number(t, "wall"), 0), time.Duration(step.number(t, "forward"))*time.Second)
		return netAccepted
	},
	"covers": func(t *testing.T, s *netStory, step netCase) any {
		var regions []*Region
		step.read(t, "regions", &regions)
		covers := []bool{}
		for _, r := range regions {
			covers = append(covers, s.covers.Covers(r, s.now))
		}
		return netObject{"covers": covers}
	},
	"started-new": func(t *testing.T, s *netStory, step netCase) any {
		s.covers = NewCovers(s.covers.Own, s.now)
		s.covers.Now = true
		return netAccepted
	},
	"started-from-old-copy": func(t *testing.T, s *netStory, step netCase) any {
		s.covers.HoldBack(s.now)
		return netAccepted
	},
	"contact-until": func(t *testing.T, s *netStory, step netCase) any {
		for second := step.number(t, "begin"); second <= step.number(t, "end"); second += 900 {
			s.now = netAt(second)
			s.covers.Answered(s.now)
			s.covers.Settle(s.now)
		}
		return netAccepted
	},
	"copied-from": func(t *testing.T, s *netStory, step netCase) any {
		node, part := step.text(t, "node"), *step.region(t, "region")
		s.now = netAt(step.number(t, "at"))
		// Match the live node. A long silence can start a new wait on this reply.
		s.covers.Answered(s.now)
		if !step.has("covers") || step.boolean(t, "covers") {
			s.covers.Source(node, part)
			if !step.boolean(t, "more") {
				s.covers.Copied(node, part)
			}
		}
		s.covers.Settle(s.now)
		return netAccepted
	},
	"widened": func(t *testing.T, s *netStory, step netCase) any {
		s.covers.SetRegion(step.region(t, "region"), s.now)
		return netAccepted
	},
	"store-full": func(t *testing.T, s *netStory, step netCase) any {
		s.covers.SetStoreFull(true, s.now)
		return netAccepted
	},
	"store-has-room": func(t *testing.T, s *netStory, step netCase) any {
		s.covers.SetStoreFull(false, s.now)
		return netAccepted
	},
	"contact-is-gone": func(t *testing.T, s *netStory, step netCase) any {
		node := step.text(t, "node")
		s.covers.DropSources(func(id string) bool { return id == node })
		return netAccepted
	},
	"own-record-seen": func(t *testing.T, s *netStory, step netCase) any {
		seen, _ := strconv.ParseUint(step.text(t, "revision"), 10, 64)
		remembered, _ := strconv.ParseUint(step.text(t, "remembered"), 10, 64)
		tell := s.own.Seen(seen, remembered, s.covers, s.now)
		return netObject{"tell": tell, "sign": s.own.MaySign()}
	},
}

func (c netCase) names(t *testing.T) (list []string) { c.read(t, "nodes", &list); return list }

// proven makes the naming node a contact first: only a contact gives `near`.
func (s *netStory) proven(id string) string {
	if s.table.Get(id) == nil {
		s.table.Proven(Contact{ID: id, Group: id}, s.now)
	}
	return id
}

func (s *netStory) sources(ids []string) any {
	all := map[string][]string{}
	for _, id := range ids {
		src := s.table.Sources(id)
		if src == nil {
			continue
		}
		slices.Sort(src)
		all[id] = src
	}
	return netObject{"sources": all}
}
