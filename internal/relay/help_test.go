package relay

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The tests run in bubbles of synctest: time moves only when everything waits, and a goroutine that is left over fails
// the test.

func keySign(id string) SignFunc {
	return func(payload []byte) ([]byte, error) {
		m := hmac.New(sha256.New, []byte("key-"+id))
		m.Write(payload)
		return m.Sum(nil), nil
	}
}

func keyVerify(id string, payload, signature, _ []byte) error {
	want, _ := keySign(id)(payload)
	if !hmac.Equal(signature, want) {
		return errors.New("wrong signature")
	}
	return nil
}

// nodeConn is a connection as the node hands it over: the HTTP library has read from it, and a read without a deadline
// gets one of 60 s.
type nodeConn struct {
	net.Conn
	r     *bufio.Reader
	mu    sync.Mutex
	fixed bool
}

func (c *nodeConn) NetConn() net.Conn { return c.Conn }

func (c *nodeConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if !c.fixed {
		_ = c.Conn.SetReadDeadline(time.Now().Add(time.Minute))
	}
	c.mu.Unlock()
	return c.r.Read(p)
}

func (c *nodeConn) SetDeadline(t time.Time) error {
	_ = c.Conn.SetWriteDeadline(t)
	return c.SetReadDeadline(t)
}

func (c *nodeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fixed = !t.IsZero()
	return c.Conn.SetReadDeadline(t)
}

// request reads an upgrade request as the node does.
func request(conn net.Conn) (*http.Request, *nodeConn, bool) {
	c := &nodeConn{Conn: conn, r: bufio.NewReader(conn)}
	q, err := http.ReadRequest(c.r)
	if err != nil || !IsUpgrade(q) {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\n\r\n")
		conn.Close()
		return nil, nil, false
	}
	return q, c, true
}

func serve(r *Relay, conn net.Conn, remote string, over bool) {
	if q, c, ok := request(conn); ok {
		_ = r.ServeConn(c, q.Method, q.URL.Path, remote, over)
	}
}

func connTo(r *Relay, remote string) net.Conn {
	c, s := pipe()
	go serve(r, s, remote, false)
	return c
}

// tight is a connection to the relay without a buffer: a write waits until the other side reads.
func tight(r *Relay, remote string) net.Conn {
	c, s := net.Pipe()
	go serve(r, s, remote, false)
	return c
}

// socket is one end of a connection that has a buffer in each direction, as a real one.
type socket struct {
	net.Conn
	in, out *flow
}

func pipe() (net.Conn, net.Conn) {
	a, b := &flow{changed: make(chan struct{})}, &flow{changed: make(chan struct{})}
	return &socket{in: a, out: b}, &socket{in: b, out: a}
}

func (s *socket) Read(p []byte) (int, error)  { return s.in.read(p) }
func (s *socket) Write(p []byte) (int, error) { return s.out.write(p) }

func (s *socket) Close() error {
	s.in.change(func() { s.in.noReader = true })
	s.out.change(func() { s.out.noWriter = true })
	return nil
}

func (s *socket) SetReadDeadline(t time.Time) error {
	s.in.change(func() { s.in.readBy = t })
	return nil
}

func (s *socket) SetWriteDeadline(t time.Time) error {
	s.out.change(func() { s.out.writeBy = t })
	return nil
}

func (s *socket) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

type flow struct {
	mu                 sync.Mutex
	data               []byte
	noReader, noWriter bool
	readBy, writeBy    time.Time
	changed            chan struct{} // closed at each change, and then a new one
}

func (f *flow) change(set func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	set()
	close(f.changed)
	f.changed = make(chan struct{})
}

// step repeats try until it has a result or the deadline is over.
func (f *flow) step(by *time.Time, try func() (int, error, bool)) (int, error) {
	for {
		f.mu.Lock()
		if !by.IsZero() && !time.Now().Before(*by) {
			f.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		n, err, done := try()
		if done {
			close(f.changed)
			f.changed = make(chan struct{})
			f.mu.Unlock()
			return n, err
		}
		changed, limit := f.changed, *by
		f.mu.Unlock()
		if limit.IsZero() {
			<-changed
			continue
		}
		late := time.NewTimer(time.Until(limit))
		select {
		case <-changed:
		case <-late.C:
		}
		late.Stop()
	}
}

func (f *flow) read(p []byte) (int, error) {
	return f.step(&f.readBy, func() (int, error, bool) {
		switch {
		case f.noReader:
			return 0, net.ErrClosed, true
		case len(f.data) > 0:
			n := copy(p, f.data)
			f.data = f.data[n:]
			return n, nil, true
		case f.noWriter:
			return 0, io.EOF, true
		}
		return 0, nil, false
	})
}

func (f *flow) write(p []byte) (n int, err error) {
	const room = 65536
	for len(p) > 0 && err == nil {
		var k int
		k, err = f.step(&f.writeBy, func() (int, error, bool) {
			if f.noReader || f.noWriter {
				return 0, net.ErrClosed, true
			}
			k := min(len(p), room-len(f.data))
			f.data = append(f.data, p[:k]...)
			return k, nil, k > 0
		})
		p, n = p[k:], n+k
	}
	return n, err
}

func newRelay(t *testing.T, id string, change func(*Config)) *Relay {
	t.Helper()
	cfg := Config{Mesh: "public", ID: id, Clock: machine{}, Sign: keySign(id), Verify: keyVerify}
	if change != nil {
		change(&cfg)
	}
	r := &Relay{}
	if err := r.SwitchOn(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.SwitchOff)
	return r
}

// candidate is relay r in the address group n, as the target at the address remote sees it.
func candidate(r *Relay, n int, remote string) Candidate {
	return played(r.cfg.ID, n, func(ctx context.Context) (net.Conn, func(), error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		return connTo(r, remote), func() {}, nil
	})
}

func played(id string, n int, dial func(context.Context) (net.Conn, func(), error)) Candidate {
	ip := fmt.Sprintf("198.%d.0.1", n)
	return Candidate{ID: id, Address: "https://" + ip + "/r", IP: netip.MustParseAddr(ip), Pins: []string{"pin-" + id}, Dial: dial}
}

// playedBy is a relay that the test plays. play has the stream after the upgrade.
func playedBy(id string, n int, play func(path string, s *stream)) Candidate {
	return played(id, n, func(context.Context) (net.Conn, func(), error) {
		c, conn := pipe()
		go func() {
			defer conn.Close()
			if q, nc, ok := request(conn); ok {
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
				play(q.URL.Path, newStream(nc, machine{}))
			}
		}()
		return c, func() {}, nil
	})
}

// grant answers a first reserve line as relay id.
func grant(s *stream, id string) {
	line, _ := s.line(MaxLine)
	_, _ = s.line(MaxEvidence)
	target, expires, _, err := parseSigned(line, "reserve", "public", id)
	if err != nil {
		return
	}
	body, _ := signedLine("reserved", "public", id, target, expires, keySign(id))
	_, _ = s.Conn.Write(body)
}

func newTarget(t *testing.T, id string, list []Candidate, change func(*TargetConfig)) *Target {
	t.Helper()
	cfg := TargetConfig{Mesh: "public", ID: id, Clock: machine{}, Start: func(f func()) bool { go f(); return true },
		Sign: keySign(id), Verify: keyVerify, Evidence: func() []byte { return []byte("evidence of " + id) },
		Candidates: func() []Candidate { return list },
		OnCircuit:  func(c net.Conn) { _, _ = io.Copy(c, c) }, OnChange: func() {}}
	if change != nil {
		change(&cfg)
	}
	tg := &Target{}
	if err := tg.SwitchOn(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tg.SwitchOff)
	synctest.Wait()
	return tg
}

// at gives the relays where a target can be reached.
func at(tg *Target) []string {
	out := []string{}
	for _, x := range tg.Reservations() {
		out = append(out, x.Relay)
	}
	return out
}

// open sends the request for a path in the place of a node that the test plays.
func open(t *testing.T, r *Relay, path, remote string) *stream {
	t.Helper()
	return openOn(t, connTo(r, remote), path)
}

func openOn(t *testing.T, c net.Conn, path string) *stream {
	t.Helper()
	s := newStream(c, machine{})
	t.Cleanup(func() { s.Conn.Close() })
	if err := s.upgrade(path); err != nil {
		t.Fatal(path, err)
	}
	return s
}

// say sends bytes and gives the line that comes back, which is not empty. The relay may answer before it has read all.
func say(t *testing.T, s *stream, b []byte) string {
	t.Helper()
	_ = s.SetDeadline(time.Time{})
	go s.Conn.Write(b)
	for {
		line, err := s.line(MaxLine)
		if err != nil {
			t.Fatalf("no answer to %.60q: %v", b, err)
		}
		if len(line) > 0 {
			return string(line)
		}
	}
}

func reserveLine(target string, expires time.Time) []byte {
	b, _ := signedLine("reserve", "public", "relay-a", target, expires, keySign(target))
	return b
}

func firstReserve(target string) []byte {
	return append(reserveLine(target, GrantExpiry(time.Now())), "evidence\n"...)
}

// hold reserves at relay-a and gives the control stream, or the code of the refusal.
func hold(t *testing.T, r *Relay, target, remote string) (*stream, string) {
	t.Helper()
	return holdOn(t, connTo(r, remote), target)
}

func holdOn(t *testing.T, c net.Conn, target string) (*stream, string) {
	t.Helper()
	s := openOn(t, c, PathReserve)
	answer := say(t, s, firstReserve(target))
	synctest.Wait()
	if err := refusal([]byte(answer)); err != nil {
		return nil, CodeOf(err)
	}
	if _, _, _, err := parseSigned([]byte(answer), "reserved", "public", "relay-a"); err != nil {
		t.Fatal(answer, err)
	}
	s.control(0)
	return s, ""
}

func mustHold(t *testing.T, r *Relay, target, remote string) *stream {
	t.Helper()
	s, code := hold(t, r, target, remote)
	if code != "" {
		t.Fatal("reserve refused: ", code)
	}
	return s
}

func connect(r *Relay, target, remote string) (net.Conn, error) {
	return ConnectAt(context.Background(), connTo(r, remote), "public", target, "")
}

func mustConnect(t *testing.T, r *Relay, target, remote string) net.Conn {
	t.Helper()
	c, err := connect(r, target, remote)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// echo sends a word through a circuit and waits until it comes back.
func echo(t *testing.T, c net.Conn, word string) {
	t.Helper()
	if _, err := io.WriteString(c, word); err != nil {
		t.Fatal(err)
	}
	back := make([]byte, len(word))
	if _, err := io.ReadFull(c, back); err != nil || string(back) != word {
		t.Fatalf("got %q, %v", back, err)
	}
}

// handOver gives the end of the target to the test and stays in the circuit until the test has closed it.
func handOver(got chan<- net.Conn) func(net.Conn) {
	return func(c net.Conn) {
		h := &handed{Conn: c, closed: make(chan struct{})}
		got <- h
		<-h.closed
	}
}

type handed struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (h *handed) Close() error {
	h.once.Do(func() { close(h.closed) })
	return h.Conn.Close()
}

// events collects what goes to the log.
type events struct {
	mu   sync.Mutex
	list []Event
}

func (e *events) add(ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, ev)
}

func (e *events) count(action string) (n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.list {
		if ev.Action == action {
			n++
		}
	}
	return n
}
