package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	silence    = 10 * time.Second // MSH-028: without a byte from the other side
	attempt    = 600 * time.Second
	maxClients = 256
)

var errPin = errors.New("the TLS key matches no pin")

// Counters are added up by the lab.
type Counters struct {
	BytesIn, BytesOut, MsgsIn, MsgsOut, Dials, DialErrors, Errors, Finds, Puts, Gets, Busy, Signed atomic.Int64
}

// Client opens connections from one own address and checks pins before it sends.
type Client struct {
	local netip.Addr
	mesh  string
	n     *Counters
	node  *Node
	peaks *peaks
	tor   *onion.Dialer
	// opening counts one attempt. The caller calls the result when the connection is there, or not.
	opening func(ctx context.Context, ip netip.Addr, waited time.Duration) (ended func())
	mu      sync.Mutex
	pool    map[string]*pooled
	// places are the connection attempts at once, for all clients of a node (MSH-028).
	places chan struct{}
	yield  bool    // an attempt without an answer gives its place back after a second
	now    bool    // each byte gives the other side the wait of the question again (MSH-028)
	speed  float64 // of the lab. Idle connections end so much earlier
}

type pooled struct {
	c    *http.Client
	used time.Time
}

func NewClient(local netip.Addr, meshName string, n *Counters, p *peaks) *Client {
	return &Client{local: local, mesh: meshName, n: n, peaks: p, places: make(chan struct{}, mesh.AttemptsAtOnce), pool: map[string]*pooled{}}
}

// reply is one answer, with the facts about the connection on which it came.
type reply struct {
	status int
	body   []byte
	pin    string // digest of the TLS key of the other side
	ip     netip.Addr
}

type counted struct {
	net.Conn
	n *Counters
}

func (c counted) Read(b []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(silence + 50*time.Second))
	k, err := c.Conn.Read(b)
	c.n.BytesIn.Add(int64(k))
	return k, err
}

func (c counted) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(silence))
	k, err := c.Conn.Write(b)
	c.n.BytesOut.Add(int64(k))
	return k, err
}

// dialSlot holds one of the 8 global attempt places until the other side has
// proven itself as a node or the attempt ends (MSH-028). An attempt that brought
// no byte within 1 second yields its place and goes on without one.
type dialSlot struct {
	places   chan struct{}
	mu       sync.Mutex
	held     bool
	yielded  bool
	gotByte  bool
	timer    *time.Timer
	openDone func()
	over     chan struct{} // closed when the attempt has ended
}

type slotKey struct{}

// withAttempt attaches one attempt slot to ctx so the place is held across the
// whole MSH-026 proof rather than ending at TCP dial.
func (c *Client) withAttempt(ctx context.Context) (context.Context, func()) {
	slot := &dialSlot{places: c.places, over: make(chan struct{})}
	return context.WithValue(ctx, slotKey{}, slot), sync.OnceFunc(slot.end)
}

// end gives the place back for good. The HTTP library goes on with a dial after its request has ended, and such a late
// dial must not take a place that nobody would give back.
func (s *dialSlot) end() {
	s.mu.Lock()
	close(s.over)
	s.mu.Unlock()
	s.release()
}

func (s *dialSlot) ended() bool {
	select {
	case <-s.over:
		return true
	default:
		return false
	}
}

func slotOf(ctx context.Context) *dialSlot {
	s, _ := ctx.Value(slotKey{}).(*dialSlot)
	return s
}

func (s *dialSlot) acquire(ctx context.Context) error {
	s.mu.Lock()
	if s.ended() {
		s.mu.Unlock()
		return context.Canceled
	}
	if s.held || s.yielded {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	select {
	case s.places <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.over:
		return context.Canceled
	}
	s.mu.Lock()
	if s.ended() {
		s.mu.Unlock()
		<-s.places
		return context.Canceled
	}
	if s.held || s.yielded {
		s.mu.Unlock()
		<-s.places
		return nil
	}
	s.held = true
	if !s.gotByte {
		s.timer = time.AfterFunc(slow, s.yieldIfSilent)
	}
	s.mu.Unlock()
	return nil
}

func (s *dialSlot) yieldIfSilent() {
	s.mu.Lock()
	if !s.held || s.gotByte {
		s.mu.Unlock()
		return
	}
	s.held = false
	s.yielded = true
	s.timer = nil
	s.mu.Unlock()
	<-s.places
}

func (s *dialSlot) onByte() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.gotByte = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.mu.Unlock()
}

func (s *dialSlot) setOpenDone(done func()) {
	s.mu.Lock()
	old := s.openDone
	if s.openDone = done; s.ended() {
		s.openDone = nil
		defer done()
	}
	s.mu.Unlock()
	if old != nil {
		old()
	}
}

func (s *dialSlot) release() {
	if s == nil {
		return
	}
	s.mu.Lock()
	wasHeld := s.held
	s.held = false
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	done := s.openDone
	s.openDone = nil
	s.mu.Unlock()
	if wasHeld {
		<-s.places
	}
	if done != nil {
		done()
	}
}

func (c *Client) dial(ctx context.Context, network, address string) (net.Conn, error) {
	slot := slotOf(ctx)
	owned := false
	if slot == nil {
		slot = &dialSlot{places: c.places, over: make(chan struct{})}
		owned = true
	}
	if err := slot.acquire(ctx); err != nil {
		return nil, err
	}
	kept := false
	defer func() {
		if !kept {
			slot.release()
		}
	}()
	begin := time.Now()
	ap, err := behind(ctx, address)
	waited := time.Since(begin)
	if c.peaks.worst("dial_delayed_by_dns_ms", waited.Milliseconds()); err != nil {
		return nil, err
	}
	var local net.Addr
	if ip := c.address(); ip.IsValid() {
		local = &net.TCPAddr{IP: ip.AsSlice()}
	}
	d := net.Dialer{Timeout: silence, LocalAddr: local, Control: func(_, remote string, _ syscall.RawConn) error {
		// The address after the name was resolved decides (MSH-028).
		ap, err := netip.ParseAddrPort(remote)
		if err != nil {
			return err
		}
		if !mesh.MayConnect(ap.Addr(), c.mesh) {
			return errors.New("address not allowed")
		}
		return nil
	}}
	c.n.Dials.Add(1)
	address = ap.String()
	c.peaks.dial(address)
	if c.opening != nil {
		slot.setOpenDone(c.opening(ctx, ap.Addr(), waited))
	}
	begin = time.Now()
	k, err := d.DialContext(ctx, "tcp", address)
	c.peaks.worst("attempt_silent_ms", time.Since(begin).Milliseconds())
	if err != nil {
		c.n.DialErrors.Add(1)
		return nil, err
	}
	c.peaks.answered(address)
	kept = true
	return c.lineTo(ctx, k, slot, owned), nil
}

// behind gives the address to which an attempt goes. mayTry has put it into the context, because a name is looked up
// beside the attempts, before one of their places is taken (MSH-028).
func behind(ctx context.Context, address string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ip := purposeOf(ctx).ip
	if !ip.IsValid() {
		if ip, err = netip.ParseAddr(host); err != nil {
			return netip.AddrPort{}, errNoAddress
		}
	}
	return netip.ParseAddrPort(net.JoinHostPort(ip.String(), port))
}

func (c *Client) address() netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.local
}

// http returns a client for one address and one set of pins. Connections are
// never shared between different pins, so a pin is checked before anything is sent.
func (c *Client) http(ctx context.Context, base string, pins []string) *http.Client {
	_, parseErr := onion.Parse(base)
	tor := c.tor != nil && purposeOf(ctx).tor && parseErr == nil
	key := base + " " + strings.Join(pins, " ")
	if tor {
		key += " tor"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.pool[key]; p != nil {
		p.used = time.Now()
		return p.c
	}
	_, most, idle := share()
	if idle == 0 {
		idle = 30 * time.Second
	}
	if c.speed > 1 { // the lab shortens the times of the protocol, so these connections would live for hours of node time
		idle = max(time.Duration(float64(idle)/c.speed), 200*time.Millisecond)
	}
	for len(c.pool) >= most {
		oldest := ""
		for k, p := range c.pool {
			if oldest == "" || p.used.Before(c.pool[oldest].used) {
				oldest = k
			}
		}
		c.pool[oldest].c.CloseIdleConnections()
		delete(c.pool, oldest)
	}
	dialContext := c.dial
	handshakeTimeout := silence
	if tor {
		dialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dialTor(ctx, base) }
		handshakeTimeout = onion.IdleTimeout
	}
	t := &http.Transport{DialContext: dialContext, MaxConnsPerHost: 4, MaxIdleConnsPerHost: 1, IdleConnTimeout: idle,
		TLSHandshakeTimeout: handshakeTimeout, DisableCompression: true, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 32768,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, // names and issuers say nothing here (MSH-009)
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(pins) == 0 {
					return nil
				}
				if len(s.PeerCertificates) == 0 {
					return errPin
				}
				if p, err := pinOf(s.PeerCertificates[0].PublicKey); err != nil || !slices.Contains(pins, p) {
					return errPin
				}
				return nil
			}}}
	h := &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.pool[key] = &pooled{h, time.Now()}
	return h
}

// do sends one request. wait is the time that the other side may hold the question open.
func (c *Client) do(ctx context.Context, method, base, path string, pins []string, body []byte, wait time.Duration) (*reply, error) {
	if u, err := url.Parse(base); err != nil || u.Scheme != "https" || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("not an https locator")
	}
	_, torErr := onion.Parse(base)
	said := purposeOf(ctx)
	tor := c.tor != nil && said.tor && torErr == nil
	said.tor = tor
	ctx = withPurpose(ctx, said)
	ctx, cancel := context.WithTimeout(ctx, attempt)
	defer cancel()
	if slotOf(ctx) == nil {
		var release func()
		ctx, release = c.withAttempt(ctx)
		defer release()
	}
	ctx, early, done := watchLine(ctx)
	defer done()
	lineSilence := silence
	if tor {
		lineSilence = onion.IdleTimeout
		ctx = onion.WithWait(ctx, wait)
	}
	quiet := time.AfterFunc(lineSilence+wait, func() { early(); cancel() })
	defer quiet.Stop()
	out, load, room := &reply{}, purposeOf(ctx).load, purposeOf(ctx).room
	load.add(len(body))
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		if tor {
			quiet.Reset(lineSilence + wait)
		} else {
			if ap, err := netip.ParseAddrPort(i.Conn.RemoteAddr().String()); err == nil {
				out.ip = ap.Addr().Unmap()
			}
		}
	}})
	r, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
	}
	c.n.MsgsOut.Add(1)
	resp, err := c.http(ctx, base, pins).Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out.status = resp.StatusCode
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		out.pin, _ = pinOf(resp.TLS.PeerCertificates[0].PublicKey)
	}
	var b bytes.Buffer
	part := make([]byte, 32768)
	if room > 0 && load.left() < math.MaxInt64 {
		part = part[:4096] // so that little is read above the limit
	}
	more := lineSilence
	if c.now {
		more += wait
	}
	for {
		quiet.Reset(more)
		k, err := resp.Body.Read(part)
		load.add(k)
		b.Write(part[:k])
		if b.Len() > wwap.MaxMessageBytes {
			return nil, &wwap.Error{Code: wwap.TooLarge, Msg: "answer"}
		}
		if room > 0 && int64(b.Len()) > room && load.left() < 0 { // MSH-036
			return nil, errLimit
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	out.body = b.Bytes()
	return out, nil
}

// call sends a JSON body and reads the JSON answer. An error object of the other
// side comes back as an error with its code.
func (c *Client) call(ctx context.Context, base, path string, pins []string, body obj, wait time.Duration) (obj, *reply, error) {
	b, err := wwap.Canonical(body)
	if err != nil {
		return nil, nil, err
	}
	c.sending(base, pins, body)
	r, err := c.do(ctx, http.MethodPost, base, path, pins, b, wait)
	if err != nil {
		return nil, nil, err
	}
	var v any
	if foreign(c.node, "answer/parse", mesh.Group("https", base, r.ip), r.body, false, func() {
		v, err = wwap.ParseStrictDepth(r.body, wwap.MaxDepth+wwap.MessageLevels)
	}) {
		err = wwap.Refuse(wwap.Malformed, "the answer panicked its reader")
	}
	if err != nil {
		return nil, r, err
	}
	o, ok := v.(obj)
	if !ok {
		return nil, r, &wwap.Error{Code: wwap.Malformed, Msg: "answer is not an object"}
	}
	if _, ok := o["code"]; ok || r.status != http.StatusOK {
		return nil, r, refused(o)
	}
	return o, r, nil
}

// refused reads the error object of the other side. A code that nobody knows is like no readable reply (WIR-046).
func refused(o obj) error {
	code, _ := o["code"].(string)
	if _, ok := wwap.ErrorStatus(code); !ok {
		return &wwap.Error{Msg: "no readable reply"}
	}
	after, _ := o["retry_after_seconds"].(int64)
	return &refusal{&wwap.Error{Code: code, Msg: "answered by the other side"}, time.Duration(min(max(after, 0), 3600)) * time.Second}
}

// refusal is an error code of the other side. It is an answer, so the question has not failed (MSH-032).
type refusal struct {
	said  *wwap.Error
	after time.Duration // the other side is busy for so long
}

func (r *refusal) Error() string { return r.said.Error() }
func (r *refusal) Unwrap() error { return r.said }

func isBusy(err error) (r *refusal, ok bool) {
	ok = errors.As(err, &r) && r.said.Code == wwap.Busy
	return r, ok
}

func isRefusal(err error) bool { var r *refusal; return errors.As(err, &r) }

// fresh gives a client that shares no connection with this one.
func (c *Client) fresh() *Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &Client{local: c.local, mesh: c.mesh, n: c.n, node: c.node, peaks: c.peaks, tor: c.tor, opening: c.opening, places: c.places, yield: c.yield, now: c.now, speed: c.speed, pool: map[string]*pooled{}}
}

func (c *Client) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, p := range c.pool {
		p.c.CloseIdleConnections()
		delete(c.pool, k)
	}
}

// moveTo changes the own address. Nothing from the old one is used again, because
// a connection or an `after` from there would connect the two (MSH-058).
func (c *Client) moveTo(host string) {
	c.close()
	if a, err := netip.ParseAddr(host); err == nil {
		c.mu.Lock()
		c.local = a
		c.mu.Unlock()
	}
}
