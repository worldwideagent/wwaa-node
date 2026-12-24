package onion

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

var (
	ErrOff            = errors.New("Tor transport is off")
	ErrListener       = errors.New("SOCKS listener must be a numeric loopback address and port")
	ErrRecordCheck    = errors.New("current signed wwap.node record check is required")
	ErrInvalidPin     = errors.New("TLS pins must contain at most four 64-byte SHAKE256 digests")
	ErrNotCurrent     = errors.New("Tor locator is not in the current signed wwap.node record")
	ErrPinRequired    = errors.New("public Tor locator requires a TLS pin")
	ErrIdleTimeout    = errors.New("Tor attempt: 120 seconds without a byte from the node")
	ErrAttemptTimeout = errors.New("Tor attempt: 600-second limit reached")
	ErrIsolation      = errors.New("SOCKS server refused stream-isolating authentication")
	ErrMalformedSOCKS = errors.New("malformed SOCKS5 reply")
	ErrTask           = errors.New("Tor attempt cannot start a tracked task")
	ErrLocal          = errors.New("local Tor proxy failed")
)

func localError(err error) error { return fmt.Errorf("%w: %w", ErrLocal, err) }

// Clock permits tests to advance attempt timers without sleeping.
type Clock interface {
	After(time.Duration) <-chan time.Time
}

type realClock struct{}

func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

type waitKey struct{}

// WithWait carries the time for which the remote node may hold a question open.
func WithWait(ctx context.Context, wait time.Duration) context.Context {
	return context.WithValue(ctx, waitKey{}, wait)
}

// DialContextFunc is the operator's local network dialer.
type DialContextFunc func(context.Context, string, string) (net.Conn, error)

// RecordCheckFunc returns pins only for an exact address in a verified current record.
type RecordCheckFunc func(context.Context, string) (pins [][]byte, current bool, err error)

// Dialer contains no running Tor client; Enabled only permits use of an existing one.
type Dialer struct {
	Enabled     bool
	Listener    string
	Context     context.Context
	Public      bool
	CheckRecord RecordCheckFunc
	DialLocal   DialContextFunc
	Random      io.Reader
	Clock       Clock
	StartTask   func(func()) bool
}

// SOCKSError preserves both standard and Tor extended reply codes.
type SOCKSError struct{ Code byte }

func (e *SOCKSError) Error() string {
	return fmt.Sprintf("SOCKS reply 0x%02x: %s", e.Code, ErrorText(e.Code))
}

// ErrorText gives standard SOCKS and Tor extended failures in clear text.
func ErrorText(code byte) string {
	texts := map[byte]string{
		0x01: "general SOCKS server failure",
		0x02: "connection not allowed by ruleset",
		0x03: "network unreachable",
		0x04: "host unreachable",
		0x05: "connection refused",
		0x06: "TTL expired",
		0x07: "command not supported",
		0x08: "address type not supported",
		0xf0: "onion service descriptor cannot be found",
		0xf1: "onion service descriptor is invalid",
		0xf2: "onion service introduction failed",
		0xf3: "onion service rendezvous failed",
		0xf4: "onion service missing client authorization",
		0xf5: "onion service wrong client authorization",
		0xf6: "onion service invalid address",
		0xf7: "onion service introduction timed out",
	}
	if text := texts[code]; text != "" {
		return text
	}
	return "unknown error"
}

// CheckListener validates the operator's local SOCKS endpoint.
func CheckListener(address string) error {
	if !loopbackListener(address) {
		return ErrListener
	}
	return nil
}

// DialContext opens a bounded raw stream through Tor.
func (d *Dialer) DialContext(ctx context.Context, address string) (net.Conn, error) {
	_, _, conn, err := d.dial(ctx, address)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (d *Dialer) dial(ctx context.Context, address string) (Locator, [][]byte, *attempt, error) {
	loc, err := Parse(address)
	if err != nil {
		return loc, nil, nil, err
	}
	if !d.Enabled {
		return loc, nil, nil, ErrOff
	}
	if !loopbackListener(d.Listener) {
		return loc, nil, nil, ErrListener
	}
	if d.CheckRecord == nil {
		return loc, nil, nil, ErrRecordCheck
	}
	if ctx == nil {
		ctx = context.Background()
	}
	clock := d.Clock
	if clock == nil {
		clock = realClock{}
	}
	attemptCtx, cancel := context.WithCancelCause(ctx)
	a := &attempt{
		ctx:         attemptCtx,
		cancel:      cancel,
		clock:       clock,
		bytes:       make(chan struct{}, 1),
		done:        make(chan struct{}),
		attemptDone: make(chan struct{}),
	}
	a.start = d.startTask
	if d.Context != nil {
		a.nodeDone = d.Context.Done()
	}
	if !a.start(func() { a.watch(attemptCtx) }) {
		a.closeWith(ErrTask)
		return loc, nil, nil, ErrTask
	}
	pins, current, err := a.check(d.CheckRecord, address)
	if err != nil {
		return loc, nil, nil, a.fail(err)
	}
	if !current {
		a.closeWith(ErrNotCurrent)
		return loc, nil, nil, ErrNotCurrent
	}
	pins, err = checkedPins(pins)
	if err != nil {
		a.closeWith(err)
		return loc, nil, nil, err
	}
	if d.Public && len(pins) == 0 {
		a.closeWith(ErrPinRequired)
		return loc, nil, nil, ErrPinRequired
	}
	dial := d.DialLocal
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	raw, err := a.dialLocal(dial, d.Listener)
	if err != nil {
		return loc, nil, nil, a.fail(localError(err))
	}
	if !a.attach(raw) {
		raw.Close()
		return loc, nil, nil, a.failure(net.ErrClosed)
	}
	random := d.Random
	if random == nil {
		random = rand.Reader
	}
	if err := a.negotiate(loc, random); err != nil {
		return loc, nil, nil, a.fail(err)
	}
	a.mu.Lock()
	a.node = true
	a.mu.Unlock()
	return loc, pins, a, nil
}

func (d *Dialer) startTask(f func()) bool {
	if d.StartTask != nil {
		return d.StartTask(f)
	}
	go f()
	return true
}

func loopbackListener(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0 && strconv.Itoa(int(n)) == port
}

func checkedPins(pins [][]byte) ([][]byte, error) {
	if len(pins) > 4 {
		return nil, ErrInvalidPin
	}
	result := make([][]byte, len(pins))
	for i, pin := range pins {
		if len(pin) != 64 {
			return nil, ErrInvalidPin
		}
		result[i] = append([]byte(nil), pin...)
	}
	return result, nil
}

type checkResult struct {
	pins    [][]byte
	current bool
	err     error
}

func (a *attempt) check(check RecordCheckFunc, address string) ([][]byte, bool, error) {
	result := make(chan checkResult, 1)
	if !a.start(func() {
		pins, current, err := check(a.ctx, address)
		result <- checkResult{pins, current, err}
	}) {
		return nil, false, ErrTask
	}
	select {
	case r := <-result:
		return r.pins, r.current, r.err
	case <-a.done:
		return nil, false, a.failure(net.ErrClosed)
	}
}

type dialResult struct {
	conn net.Conn
	err  error
}

func (a *attempt) dialLocal(dial DialContextFunc, listener string) (net.Conn, error) {
	result := make(chan dialResult)
	if !a.start(func() {
		conn, err := dial(a.ctx, "tcp", listener)
		select {
		case result <- dialResult{conn, err}:
		case <-a.done:
			if conn != nil {
				conn.Close()
			}
		}
	}) {
		return nil, ErrTask
	}
	select {
	case r := <-result:
		if r.err != nil && r.conn != nil {
			r.conn.Close()
		}
		return r.conn, r.err
	case <-a.done:
		return nil, a.failure(net.ErrClosed)
	}
}

func (a *attempt) readRandom(random io.Reader, password []byte) error {
	result := make(chan error, 1)
	if !a.start(func() {
		_, err := io.ReadFull(random, password)
		result <- err
	}) {
		return ErrTask
	}
	select {
	case err := <-result:
		return err
	case <-a.done:
		return a.failure(net.ErrClosed)
	}
}

func (a *attempt) negotiate(loc Locator, random io.Reader) error {
	password := make([]byte, 32)
	if err := a.readRandom(random, password); err != nil {
		return localError(fmt.Errorf("Tor stream isolation randomness: %w", err))
	}
	if err := writeAll(a, []byte{5, 1, 2}); err != nil {
		return localError(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(a, method); err != nil {
		return localError(err)
	}
	if method[0] != 5 {
		return localError(ErrMalformedSOCKS)
	}
	if method[1] == 0xff {
		return localError(ErrIsolation)
	}
	if method[1] != 2 {
		return localError(ErrMalformedSOCKS)
	}
	username := []byte("<torS0X>0")
	auth := []byte{1, byte(len(username))}
	auth = append(auth, username...)
	auth = append(auth, byte(len(password)))
	auth = append(auth, password...)
	if err := writeAll(a, auth); err != nil {
		return localError(err)
	}
	status := make([]byte, 2)
	if _, err := io.ReadFull(a, status); err != nil {
		return localError(err)
	}
	if status[0] != 1 || status[1] != 0 {
		return localError(fmt.Errorf("%w: username/password authentication failed", ErrMalformedSOCKS))
	}
	request := []byte{5, 1, 0, 3, byte(len(loc.Host))}
	request = append(request, loc.Host...)
	request = binary.BigEndian.AppendUint16(request, loc.Port)
	if err := writeAll(a, request); err != nil {
		return err
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(a, header); err != nil {
		return err
	}
	if header[0] != 5 || header[2] != 0 {
		return ErrMalformedSOCKS
	}
	if header[1] != 0 {
		return &SOCKSError{Code: header[1]}
	}
	var length int
	switch header[3] {
	case 1:
		length = net.IPv4len
	case 4:
		length = net.IPv6len
	case 3:
		one := make([]byte, 1)
		if _, err := io.ReadFull(a, one); err != nil {
			return err
		}
		length = int(one[0])
	default:
		return ErrMalformedSOCKS
	}
	bound := make([]byte, length+2)
	if _, err := io.ReadFull(a, bound); err != nil {
		return err
	}
	return nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) != 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

type attempt struct {
	ctx         context.Context
	cancel      context.CancelCauseFunc
	start       func(func()) bool
	nodeDone    <-chan struct{}
	clock       Clock
	bytes       chan struct{}
	done        chan struct{}
	attemptDone chan struct{}
	once        sync.Once
	attemptOnce sync.Once
	mu          sync.Mutex
	conn        net.Conn
	node        bool
	closed      bool
	err         error
}

// AttemptDone ends the timers of the opening attempt, not the pooled connection.
func (a *attempt) AttemptDone() { a.attemptOnce.Do(func() { close(a.attemptDone) }) }

func (a *attempt) watch(ctx context.Context) {
	wait, _ := ctx.Value(waitKey{}).(time.Duration)
	idle := a.clock.After(IdleTimeout + wait)
	hard := a.clock.After(AttemptTimeout)
	cancelled := ctx.Done()
	for {
		select {
		case <-idle:
			a.closeWith(ErrIdleTimeout)
			return
		case <-hard:
			a.closeWith(ErrAttemptTimeout)
			return
		case <-cancelled:
			a.closeWith(context.Cause(ctx))
			return
		case <-a.nodeDone:
			a.closeWith(net.ErrClosed)
			return
		case <-a.bytes:
			idle = a.clock.After(IdleTimeout + wait)
		case <-a.attemptDone:
			idle, hard, cancelled = nil, nil, nil
		case <-a.done:
			return
		}
	}
}

func (a *attempt) attach(conn net.Conn) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return false
	}
	a.conn = conn
	return true
}

func (a *attempt) failure(fallback error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	return fallback
}

func (a *attempt) fail(err error) error {
	err = a.failure(err)
	a.closeWith(err)
	return err
}

func (a *attempt) streamError(err error) error {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() && a.failure(nil) == nil {
		return err
	}
	reason := a.failure(err)
	a.closeWith(reason)
	return reason
}

func (a *attempt) closeWith(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	a.once.Do(func() {
		a.mu.Lock()
		a.err = err
		a.closed = true
		conn := a.conn
		close(a.done)
		a.mu.Unlock()
		if conn != nil {
			conn.Close()
		}
		a.cancel(err)
	})
}

func (a *attempt) Read(p []byte) (int, error) {
	a.mu.Lock()
	conn := a.conn
	node := a.node
	a.mu.Unlock()
	if conn == nil {
		return 0, net.ErrClosed
	}
	n, err := conn.Read(p)
	if node && n > 0 {
		select {
		case a.bytes <- struct{}{}:
		default:
		}
	}
	if err != nil {
		return n, a.streamError(err)
	}
	return n, nil
}

func (a *attempt) Write(p []byte) (int, error) {
	a.mu.Lock()
	conn := a.conn
	a.mu.Unlock()
	if conn == nil {
		return 0, net.ErrClosed
	}
	n, err := conn.Write(p)
	if err != nil {
		return n, a.streamError(err)
	}
	return n, nil
}

func (a *attempt) Close() error {
	a.closeWith(net.ErrClosed)
	return nil
}

func (a *attempt) LocalAddr() net.Addr {
	if conn := a.connection(); conn != nil {
		return conn.LocalAddr()
	}
	return nil
}

func (a *attempt) RemoteAddr() net.Addr {
	if conn := a.connection(); conn != nil {
		return conn.RemoteAddr()
	}
	return nil
}

func (a *attempt) connection() net.Conn {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.conn
}

func (a *attempt) SetDeadline(t time.Time) error {
	if conn := a.connection(); conn != nil {
		return conn.SetDeadline(t)
	}
	return net.ErrClosed
}

func (a *attempt) SetReadDeadline(t time.Time) error {
	if conn := a.connection(); conn != nil {
		return conn.SetReadDeadline(t)
	}
	return net.ErrClosed
}

func (a *attempt) SetWriteDeadline(t time.Time) error {
	if conn := a.connection(); conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return net.ErrClosed
}
