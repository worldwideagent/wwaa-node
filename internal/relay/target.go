package relay

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// Candidate is a relay that this node may ask. Dial gives a connection whose key was checked. It ends with ctx and with
// its own limits, and proved is called once when the attempt is over. An error that wraps ErrNotTried is no failure.
type Candidate struct {
	ID      string
	Address string
	IP      netip.Addr
	Pins    []string
	Dial    func(ctx context.Context) (conn net.Conn, proved func(), err error)
}

// TargetConfig is what a node behind a router gives. OnCircuit serves one circuit until its connection is closed. Start
// runs a task that the node waits for when it stops.
type TargetConfig struct {
	Mesh, ID   string
	Clock      Clock
	Start      func(func()) bool
	Sign       SignFunc
	Verify     VerifyFunc
	Evidence   func() []byte
	Candidates func() []Candidate
	OnCircuit  func(net.Conn)
	OnChange   func()
	Log        func(Event)
	Pick       func(n int64) int64 // a random number below n
}

// Reservation is a relay at which this node can be reached now.
type Reservation struct {
	Relay   string
	Address string
	Pins    []string
	Until   time.Time
}

const (
	relaysWanted = 2
	dialsAtOnce  = 2                        // of the 8 places of the node, for each relay
	firstGrant   = time.Minute + SilenceFor // the first attempt of a node may have to wait for 60 s
)

type link struct {
	Candidate
	group string
	until time.Time     // zero before the first grant
	slots chan struct{} // circuits
	dials chan struct{}
}

type failure struct {
	count int
	next  time.Time
}

// Target keeps reservations at two relays in different address groups.
type Target struct {
	mu     sync.Mutex
	cfg    TargetConfig
	ctx    context.Context
	cancel context.CancelFunc
	links  map[string]*link   // by address, from the dial to the end
	failed map[string]failure // by address
	wake   chan struct{}
}

// SwitchOn begins to look for relays. A Target is used once.
func (t *Target) SwitchOn(cfg TargetConfig) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx != nil {
		return errOff
	}
	if cfg.Pick == nil {
		cfg.Pick = rand.Int64N
	}
	t.cfg = cfg
	t.ctx, t.cancel = context.WithCancel(context.Background())
	t.links, t.failed, t.wake = map[string]*link{}, map[string]failure{}, make(chan struct{}, 1)
	if !cfg.Start(t.loop) {
		t.cancel()
		return errOff
	}
	return nil
}

// SwitchOff ends all connections. The tasks end soon after.
func (t *Target) SwitchOff() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx != nil {
		t.cancel()
	}
}

// Reservations gives those that live, sorted by address.
func (t *Target) Reservations() []Reservation {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx == nil || t.ctx.Err() != nil {
		return nil
	}
	var out []Reservation
	for _, lk := range t.links {
		if !lk.until.IsZero() {
			out = append(out, Reservation{Relay: lk.ID, Address: lk.Address, Pins: slices.Clone(lk.Pins), Until: lk.until})
		}
	}
	slices.SortFunc(out, func(a, b Reservation) int { return strings.Compare(a.Address, b.Address) })
	return out
}

// NetworkReturned ends the waits after failures, which may have come from the own network.
func (t *Target) NetworkReturned() {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.failed)
	t.look()
}

func (t *Target) look() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *Target) log(ev Event) {
	if t.cfg.Log != nil {
		t.cfg.Log(ev)
	}
}

func (t *Target) loop() {
	for {
		t.fill()
		poll := time.NewTimer(t.cfg.Clock.Real(PollEvery))
		select {
		case <-t.ctx.Done():
		case <-t.wake:
		case <-poll.C:
		}
		poll.Stop()
		if t.ctx.Err() != nil {
			return
		}
	}
}

// fill asks relays until there are enough reservations or attempts.
func (t *Target) fill() {
	t.mu.Lock()
	enough := len(t.links) >= relaysWanted
	t.mu.Unlock()
	if enough {
		return
	}
	candidates := t.cfg.Candidates()
	t.mu.Lock()
	defer t.mu.Unlock()
	maps.DeleteFunc(t.failed, func(address string, _ failure) bool {
		return !slices.ContainsFunc(candidates, func(c Candidate) bool { return c.Address == address })
	})
	for len(t.links) < relaysWanted {
		c := t.choose(candidates)
		if c == nil {
			return
		}
		lk := &link{Candidate: *c, group: mesh.Group("https", "", c.IP),
			slots: make(chan struct{}, MaxCircuitsPerTarget), dials: make(chan struct{}, dialsAtOnce)}
		t.links[c.Address] = lk
		if !t.cfg.Start(func() { t.serve(lk) }) {
			delete(t.links, c.Address)
			return
		}
	}
}

// choose gives the first relay in a group of its own. One that failed comes last, and not before its wait is over.
func (t *Target) choose(candidates []Candidate) *Candidate {
	var again *Candidate
	for i := range candidates {
		c, taken := &candidates[i], false
		for _, lk := range t.links {
			taken = taken || lk.ID == c.ID || lk.Address == c.Address || lk.group == mesh.Group("https", "", c.IP)
		}
		f, failed := t.failed[c.Address]
		switch {
		case taken:
		case !failed:
			return c
		case again == nil && !time.Now().Before(f.next):
			again = c
		}
	}
	return again
}

// serve holds one reservation from the dial to its end.
func (t *Target) serve(lk *link) {
	err := t.hold(lk)
	t.mu.Lock()
	action := "refused"
	if !lk.until.IsZero() {
		action = "ended"
	}
	delete(t.links, lk.Address)
	t.failLocked(lk.Address, err)
	t.look()
	t.mu.Unlock()
	if t.ctx.Err() != nil || errors.Is(err, ErrNotTried) {
		return
	}
	t.log(Event{Action: action, Code: cmp.Or(CodeOf(err), CodeNotReachable), Relay: lk.Address})
	if action == "ended" {
		t.cfg.OnChange()
	}
}

// failLocked sets the wait before the next attempt: random up to 30 s, and the limit doubles up to 3,600 s (MSH-028).
func (t *Target) failLocked(address string, err error) {
	f, wait := t.failed[address], RetryMin
	if !errors.Is(err, ErrNotTried) {
		limit := min(RetryMin<<min(f.count, 7), RetryMax)
		wait = time.Duration(t.cfg.Pick(int64(limit/time.Second)+1)) * time.Second
		f.count++
	}
	f.next = in(t.cfg.Clock, wait)
	t.failed[address] = f
}

func (t *Target) hold(lk *link) error {
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	s, err := t.reserve(ctx, lk)
	if err != nil {
		return err
	}
	t.log(Event{Action: "reserved", Relay: lk.Address})
	t.cfg.OnChange()

	s.control(16 * ControlBytes) // strangers cause the pending lines, so there is room for many
	due, end := t.times(lk)
	var asked time.Time // the end that a renewal asked for
	for {
		line, err := s.next(due)
		switch {
		case err == errDue && asked.IsZero():
			if asked, err = t.ask(s, lk, nil); err != nil {
				return err
			}
			due = end
		case err != nil:
			return err
		case t.pending(lk, line):
		default:
			if err := t.granted(lk, line, asked); err != nil {
				return err
			}
			due, end = t.times(lk)
			asked = time.Time{}
			t.mu.Lock()
			delete(t.failed, lk.Address)
			t.mu.Unlock()
		}
	}
}

// times gives the moment of the next renewal, random between 1,800 and 2,250 s, and the end of the present grant.
func (t *Target) times(lk *link) (renew, end time.Time) {
	wait := RenewMin + time.Duration(t.cfg.Pick(int64((RenewMax-RenewMin)/time.Second)+1))*time.Second
	return in(t.cfg.Clock, wait), in(t.cfg.Clock, lk.until.Sub(t.cfg.Clock.Now()))
}

// reserve asks for the first grant on a new connection, which ends with ctx.
func (t *Target) reserve(ctx context.Context, lk *link) (*stream, error) {
	early, stop := context.WithTimeout(ctx, t.cfg.Clock.Real(firstGrant))
	defer stop()
	s, proved, err := t.open(ctx, early, lk, PathReserve)
	if err != nil {
		return nil, err
	}
	defer proved()
	asked, err := t.ask(s, lk, append(t.cfg.Evidence(), '\n'))
	if err != nil {
		return nil, err
	}
	line, err := s.line(MaxLine)
	if err != nil {
		return nil, err
	}
	return s, t.granted(lk, line, asked)
}

// open dials a relay and asks for one of its paths. early ends the attempt, ctx the connection.
func (t *Target) open(ctx, early context.Context, lk *link, path string) (*stream, func(), error) {
	address, err := url.Parse(lk.Address)
	if err != nil {
		return nil, nil, err
	}
	conn, proved, err := lk.Dial(early)
	if err != nil {
		return nil, nil, err
	}
	context.AfterFunc(ctx, func() { closeNow(conn) })
	s := newStream(conn, t.cfg.Clock)
	limit := in(t.cfg.Clock, SilenceFor)
	if end, _ := early.Deadline(); end.Before(limit) {
		limit = end
	}
	_ = s.SetDeadline(limit)
	if err := s.upgrade(address.EscapedPath() + path); err != nil {
		proved()
		return nil, nil, err
	}
	return s, proved, nil
}

// ask sends a reserve line, with the evidence of this node after the first one, and gives the end that it asked for.
func (t *Target) ask(s *stream, lk *link, evidence []byte) (time.Time, error) {
	expires := GrantExpiry(t.cfg.Clock.Now())
	body, err := signedLine("reserve", t.cfg.Mesh, lk.ID, t.cfg.ID, expires, t.cfg.Sign)
	if err != nil {
		return time.Time{}, err
	}
	return expires, s.send(append(body, evidence...))
}

// granted takes the answer of the relay, which must grant what this node asked for.
func (t *Target) granted(lk *link, line []byte, asked time.Time) error {
	if err := refusal(line); err != nil {
		return err
	}
	target, expires, signature, err := parseSigned(line, "reserved", t.cfg.Mesh, lk.ID)
	if err != nil {
		return err
	}
	if target != t.cfg.ID || !expires.Equal(asked) {
		return errCode(CodeMalformed)
	}
	if err := t.cfg.Verify(lk.ID, SignedPayload(t.cfg.Mesh, lk.ID, target, expires), signature, nil); err != nil {
		return withCode(err, CodeSignature)
	}
	t.mu.Lock()
	lk.until = expires
	t.mu.Unlock()
	return nil
}

// pending starts the end of a circuit on this side when the line asks for one. Beyond the slots of this relay it is
// left out, whatever the relay says.
func (t *Target) pending(lk *link, line []byte) bool {
	m, err := parse(line, "pending", "circuit")
	if err != nil || !validCircuit(m["circuit"]) {
		return false
	}
	select {
	case lk.slots <- struct{}{}:
		if !t.cfg.Start(func() {
			defer func() { <-lk.slots }()
			t.circuit(lk, m["circuit"])
		}) {
			<-lk.slots
		}
	default:
	}
	return true
}

func (t *Target) circuit(lk *link, number string) {
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	s, err := t.accept(ctx, lk, number)
	if err != nil {
		return
	}
	defer closeNow(s)
	defer time.AfterFunc(t.cfg.Clock.Real(CircuitFor)+1, cancel).Stop()
	t.cfg.OnCircuit(s)
}

func (t *Target) accept(ctx context.Context, lk *link, number string) (*stream, error) {
	early, stop := context.WithTimeout(ctx, t.cfg.Clock.Real(AcceptWithin))
	defer stop()
	select {
	case lk.dials <- struct{}{}:
		defer func() { <-lk.dials }()
	case <-early.Done():
		return nil, early.Err()
	}
	s, proved, err := t.open(ctx, early, lk, PathAccept)
	if err != nil {
		return nil, err
	}
	defer proved()
	if _, err := s.Conn.Write(message{Op: "accept", Circuit: number}.line()); err != nil {
		return nil, err
	}
	return s, s.SetDeadline(time.Time{})
}

type machine struct{}

func (machine) Now() time.Time                     { return time.Now() }
func (machine) Real(d time.Duration) time.Duration { return d }

// ConnectAt asks a relay for a circuit to target, on a connection that was proven to be this relay. prefix is the path
// of its address. The result carries the bytes of the target. After an error conn is closed.
func ConnectAt(ctx context.Context, conn net.Conn, mesh, target, prefix string) (net.Conn, error) {
	stop := context.AfterFunc(ctx, func() { closeNow(conn) })
	s := newStream(conn, machine{})
	// The relay waits 10 s for the target, and its answer needs some time.
	_ = s.SetDeadline(time.Now().Add(AcceptWithin + 5*time.Second))
	err := s.connect(mesh, target, prefix)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = s.SetDeadline(time.Time{})
	}
	if err != nil {
		closeNow(conn)
		return nil, err
	}
	return s, nil
}

func (s *stream) connect(mesh, target, prefix string) error {
	if err := s.upgrade(prefix + PathConnect); err != nil {
		return err
	}
	if _, err := s.Conn.Write(message{Op: "connect", Mesh: mesh, Target: target}.line()); err != nil {
		return err
	}
	line, err := s.line(MaxLine)
	if err != nil {
		return err
	}
	if err := refusal(line); err != nil {
		return err
	}
	_, err = parse(line, "open", "circuit")
	return err
}
