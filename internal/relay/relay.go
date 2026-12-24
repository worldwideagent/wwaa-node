package relay

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// Config is what a relay needs from its node.
type Config struct {
	Mesh, ID string
	Clock    Clock
	Sign     SignFunc
	Verify   VerifyFunc
	Log      func(Event)
}

// Stats are numbers for the operator. Bytes are those of circuits that have ended.
type Stats struct {
	On           bool
	Reservations int
	Circuits     int
	Bytes        int64
}

type reservation struct {
	ip    string
	s     *stream
	until time.Time
	ready bool // the grant was written
}

type circuit struct {
	target, ip string
	caller     *stream
	taken      bool          // the number was used
	accepted   chan *stream  // the end of the target
	open       chan struct{} // closed when the caller has its answer
	back       chan int64    // bytes from the target to the caller, at the end
	over       chan struct{} // closed when the caller is through
}

// Relay is the side that passes bytes on. It starts no goroutine: all work runs in those that call ServeConn.
type Relay struct {
	mu           sync.Mutex
	on           bool
	off          chan struct{}
	cfg          Config
	conns        map[net.Conn]struct{}
	reservations map[string]*reservation // by target
	circuits     map[string]*circuit     // by number
	bytes        int64
}

// SwitchOn begins to serve. A Relay is used once.
func (r *Relay) SwitchOn(cfg Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.off != nil {
		return errOff
	}
	r.on, r.off, r.cfg = true, make(chan struct{}), cfg
	r.conns, r.reservations, r.circuits = map[net.Conn]struct{}{}, map[string]*reservation{}, map[string]*circuit{}
	return nil
}

// SwitchOff closes every connection. Each call of ServeConn ends soon after.
func (r *Relay) SwitchOff() {
	r.mu.Lock()
	if r.on {
		close(r.off)
	}
	r.on = false
	conns := slices.Collect(maps.Keys(r.conns))
	r.mu.Unlock()
	for _, c := range conns {
		closeNow(c)
	}
}

func (r *Relay) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Stats{On: r.on, Reservations: len(r.reservations), Circuits: len(r.circuits), Bytes: r.bytes}
}

func (r *Relay) log(ev Event) {
	if r.cfg.Log != nil {
		r.cfg.Log(ev)
	}
}

// IsUpgrade tells whether a request asks for a stream of the relay and brings no body.
func IsUpgrade(q *http.Request) bool {
	names := func(header, token string) bool {
		return slices.ContainsFunc(strings.Split(strings.Join(q.Header.Values(header), ","), ","),
			func(s string) bool { return strings.EqualFold(strings.TrimSpace(s), token) })
	}
	return q.ProtoMajor == 1 && q.ProtoMinor == 1 && q.ContentLength == 0 && len(q.TransferEncoding) == 0 &&
		names("Connection", "Upgrade") && names("Upgrade", UpgradeToken)
}

// ServeConn answers an upgrade request on the connection that was taken over from the HTTP server, and returns when the
// connection is closed. over is true for a request that came through a relay: relays do not chain (MSH-056).
func (r *Relay) ServeConn(conn net.Conn, method, path, remote string, over bool) error {
	if conn == nil {
		return errOff
	}
	defer closeNow(conn)
	r.mu.Lock()
	on := r.on
	if on {
		r.conns[conn] = struct{}{}
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.conns, conn)
		r.mu.Unlock()
	}()
	_ = conn.SetDeadline(time.Now().Add(AcceptWithin))
	path = endpoint(path)
	answer := "101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + UpgradeToken
	switch {
	case !on || path == "":
		answer = "404 Not Found\r\nConnection: close\r\nContent-Length: 0"
	case method != http.MethodGet && method != http.MethodPost:
		answer = "405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0"
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 "+answer+"\r\n\r\n"); err != nil {
		return err
	}
	if !strings.HasPrefix(answer, "101") {
		return errOff
	}

	s := newStream(conn, r.cfg.Clock)
	_ = s.SetDeadline(in(r.cfg.Clock, AcceptWithin))
	var err error
	switch {
	case over:
		err = errCode(CodeNotWanted)
	case path == PathReserve:
		err = r.serveReserve(s, callerKey(remote))
	case path == PathConnect:
		err = r.serveConnect(s, callerKey(remote))
	default:
		err = r.serveAccept(s)
	}
	if code := CodeOf(err); code != "" {
		r.log(Event{Action: "refuse", Code: code})
		_ = s.send([]byte(code + "\n"))
	}
	return err
}

// endpoint gives the path without the prefix that the address of the relay may have, or "".
func endpoint(path string) string {
	for _, e := range []string{PathReserve, PathConnect, PathAccept} {
		if prefix, ok := strings.CutSuffix(path, e); ok && (prefix == "" || prefix[0] == '/' && !strings.HasSuffix(prefix, "/")) {
			return e
		}
	}
	return ""
}

// callerKey is the host of a caller (MSH-028): many ports, and many addresses of one IPv6 network, are one caller.
func callerKey(remote string) string {
	ap, _ := netip.ParseAddrPort(remote)
	return mesh.HostSpan(ap.Addr())
}

// serveReserve holds one reservation from the first line of the target to its end.
func (r *Relay) serveReserve(s *stream, ip string) error {
	_ = s.SetReadDeadline(in(r.cfg.Clock, SilenceFor))
	line, err := s.line(MaxLine)
	if err != nil {
		return err
	}
	evidence, err := s.line(MaxEvidence)
	if err != nil {
		return err
	}
	target, expires, err := r.checkReserve(line, evidence)
	if err != nil {
		return err
	}
	res := &reservation{ip: ip, s: s, until: r.until(expires)}
	old, err := r.enter(target, res)
	if err != nil {
		return err
	}
	defer r.leave(target, res)
	if old != nil {
		closeNow(old.s)
	}
	for action := "reserve"; ; action = "refresh" {
		body, err := signedLine("reserved", r.cfg.Mesh, r.cfg.ID, target, expires, r.cfg.Sign)
		if err != nil {
			return err
		}
		if err := s.send(body); err != nil {
			return err
		}
		granted := time.Now()
		r.mu.Lock()
		res.ready = true
		r.mu.Unlock()
		r.log(Event{Action: action})

		s.control(ControlBytes)
		line, err := s.next(res.until)
		if err != nil {
			return err
		}
		if time.Since(granted) < r.cfg.Clock.Real(RenewMin/2) {
			return errCode(CodeBusy)
		}
		again, later, err := r.checkReserve(line, evidence)
		if err != nil {
			return err
		}
		if again != target {
			return errCode(CodeNotWanted)
		}
		expires = later
		r.mu.Lock()
		res.until = r.until(expires)
		r.mu.Unlock()
	}
}

// until is the end of a reservation on the clock that only runs forward.
func (r *Relay) until(expires time.Time) time.Time {
	return in(r.cfg.Clock, expires.Sub(r.cfg.Clock.Now()))
}

func (r *Relay) checkReserve(line, evidence []byte) (target string, expires time.Time, err error) {
	target, expires, signature, err := parseSigned(line, "reserve", r.cfg.Mesh, r.cfg.ID)
	if err != nil {
		return "", time.Time{}, err
	}
	if err := expiryWindow(r.cfg.Clock.Now(), expires); err != nil {
		return "", time.Time{}, err
	}
	if err := r.cfg.Verify(target, SignedPayload(r.cfg.Mesh, r.cfg.ID, target, expires), signature, evidence); err != nil {
		return "", time.Time{}, withCode(err, CodeSignature)
	}
	return target, expires, nil
}

func expiryWindow(now, expires time.Time) error {
	if !expires.After(now) {
		return errCode(CodeNotCurrent)
	}
	if expires.After(now.UTC().Truncate(time.Second).Add(ReservationLife)) {
		return errCode(CodeMalformed)
	}
	return nil
}

// enter gives the target its one place, and the reservation that had it before.
func (r *Relay) enter(target string, res *reservation) (*reservation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	same := 0
	for t, other := range r.reservations {
		if t != target && other.ip == res.ip {
			same++
		}
	}
	old := r.reservations[target]
	if same >= MaxPerCaller || old == nil && len(r.reservations) >= MaxReservations {
		return nil, errCode(CodeBusy)
	}
	r.reservations[target] = res
	return old, nil
}

func (r *Relay) leave(target string, res *reservation) {
	r.mu.Lock()
	if r.reservations[target] == res {
		delete(r.reservations, target)
	}
	r.mu.Unlock()
	r.log(Event{Action: "release"})
}

// serveConnect holds one circuit from the question of the caller to its end.
func (r *Relay) serveConnect(s *stream, ip string) error {
	line, err := s.line(MaxLine)
	if err != nil {
		return err
	}
	m, err := parse(line, "connect", "mesh", "target")
	if err != nil {
		return err
	}
	if m["mesh"] != r.cfg.Mesh {
		return errCode(CodeNotWanted)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id) // it never fails
	number := hex.EncodeToString(id)
	c := &circuit{target: m["target"], ip: ip, caller: s, accepted: make(chan *stream, 1),
		open: make(chan struct{}), back: make(chan int64, 1), over: make(chan struct{})}
	control, err := r.begin(number, c)
	if err != nil {
		return err
	}
	defer r.end(number, c)

	// A target that answers exactly at the limit is still in time.
	late := time.NewTimer(r.cfg.Clock.Real(AcceptWithin) + 1)
	defer late.Stop()
	if control.send(message{Op: "pending", Circuit: number}.line()) != nil {
		return errCode(CodeNotReachable)
	}
	var target *stream
	select {
	case target = <-c.accepted:
	case <-late.C:
		return errCode(CodeNotReachable)
	case <-r.off:
		return errOff
	}

	// One deadline for all: a direction that is silent does not end the circuit.
	began, end := time.Now(), in(r.cfg.Clock, CircuitFor).Add(1)
	_ = s.SetDeadline(end)
	_ = target.SetDeadline(end)
	if _, err := s.Conn.Write(message{Op: "open", Circuit: number}.line()); err != nil {
		return err
	}
	close(c.open)
	n := pass(target, s) + <-c.back
	r.mu.Lock()
	r.bytes += n
	r.mu.Unlock()
	r.log(Event{Action: "circuit", Bytes: n, Millis: time.Since(began).Milliseconds()})
	return nil
}

// begin enters a circuit and gives the control stream of its target.
func (r *Relay) begin(number string, c *circuit) (*stream, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	res := r.reservations[c.target]
	if res == nil || !res.ready || !time.Now().Before(res.until) {
		return nil, errCode(CodeNotReachable)
	}
	toTarget, fromCaller := 0, 0
	for _, other := range r.circuits {
		if other.target == c.target {
			toTarget++
		}
		if other.ip == c.ip {
			fromCaller++
		}
	}
	if len(r.circuits) >= MaxCircuits || toTarget >= MaxCircuitsPerTarget || fromCaller >= MaxCircuitsPerCaller {
		return nil, errCode(CodeBusy)
	}
	r.circuits[number] = c
	return res.s, nil
}

func (r *Relay) end(number string, c *circuit) {
	r.mu.Lock()
	delete(r.circuits, number)
	r.mu.Unlock()
	close(c.over)
}

// serveAccept is the end of the target. It carries the bytes to the caller.
func (r *Relay) serveAccept(s *stream) error {
	line, err := s.line(MaxLine)
	if err != nil {
		return err
	}
	m, err := parse(line, "accept", "circuit")
	if err != nil {
		return err
	}
	if !validCircuit(m["circuit"]) {
		return errCode(CodeMalformed)
	}
	r.mu.Lock()
	c := r.circuits[m["circuit"]]
	fresh := c != nil && !c.taken
	if fresh {
		c.taken = true
	}
	r.mu.Unlock()
	if !fresh {
		return errCode(CodeNotWanted)
	}
	c.accepted <- s
	select {
	case <-c.open:
		c.back <- pass(c.caller, s)
	case <-c.over:
	}
	return nil
}

// pass copies one direction of a circuit, and then closes both ends.
func pass(to, from *stream) int64 {
	n, _ := io.Copy(to, io.LimitReader(from, MaxCircuitBytes))
	if n == MaxCircuitBytes {
		_, _ = from.Read(make([]byte, 1)) // one byte more ends the circuit and goes nowhere
	}
	closeNow(to)
	closeNow(from)
	return n
}
