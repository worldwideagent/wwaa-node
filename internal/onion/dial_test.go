package onion

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeTimer struct {
	at time.Time
	ch chan time.Time
}

type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	timers  []fakeTimer
	created int
	notify  chan struct{}
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Unix(0, 0), notify: make(chan struct{}, 128)}
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	at := c.now.Add(d)
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- c.now
	} else {
		c.timers = append(c.timers, fakeTimer{at: at, ch: ch})
	}
	c.created++
	c.mu.Unlock()
	c.notify <- struct{}{}
	return ch
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	kept := c.timers[:0]
	var fire []fakeTimer
	for _, timer := range c.timers {
		if !timer.at.After(c.now) {
			fire = append(fire, timer)
		} else {
			kept = append(kept, timer)
		}
	}
	c.timers = kept
	now := c.now
	c.mu.Unlock()
	for _, timer := range fire {
		timer.ch <- now
	}
}

func (c *fakeClock) waitTimers(t *testing.T, count int) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		c.mu.Lock()
		n := c.created
		c.mu.Unlock()
		if n >= count {
			return
		}
		select {
		case <-c.notify:
		case <-deadline:
			t.Fatalf("only %d created timers, want %d", n, count)
		}
	}
}

type exchange struct {
	username string
	password string
	host     string
	port     uint16
}

func serverNegotiate(conn net.Conn, reply byte) (exchange, error) {
	var got exchange
	header := make([]byte, 3)
	if _, err := io.ReadFull(conn, header); err != nil {
		return got, err
	}
	if !bytes.Equal(header, []byte{5, 1, 2}) {
		return got, fmt.Errorf("greeting = %v", header)
	}
	if _, err := conn.Write([]byte{5, 2}); err != nil {
		return got, err
	}
	authHeader := make([]byte, 2)
	if _, err := io.ReadFull(conn, authHeader); err != nil {
		return got, err
	}
	if authHeader[0] != 1 {
		return got, fmt.Errorf("auth version = %d", authHeader[0])
	}
	username := make([]byte, int(authHeader[1]))
	if _, err := io.ReadFull(conn, username); err != nil {
		return got, err
	}
	length := []byte{0}
	if _, err := io.ReadFull(conn, length); err != nil {
		return got, err
	}
	password := make([]byte, int(length[0]))
	if _, err := io.ReadFull(conn, password); err != nil {
		return got, err
	}
	got.username, got.password = string(username), string(password)
	if _, err := conn.Write([]byte{1, 0}); err != nil {
		return got, err
	}
	request := make([]byte, 5)
	if _, err := io.ReadFull(conn, request); err != nil {
		return got, err
	}
	if request[0] != 5 || request[1] != 1 || request[2] != 0 || request[3] != 3 {
		return got, fmt.Errorf("request = %v", request)
	}
	host := make([]byte, int(request[4]))
	if _, err := io.ReadFull(conn, host); err != nil {
		return got, err
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return got, err
	}
	got.host, got.port = string(host), binary.BigEndian.Uint16(port)
	if _, err := conn.Write([]byte{5, reply, 0, 1}); err != nil {
		return got, err
	}
	if reply == 0 {
		if _, err := conn.Write([]byte{127, 0, 0, 1, 0, 80}); err != nil {
			return got, err
		}
	}
	return got, nil
}

func pipeDialer(clock Clock, server func(net.Conn) error) (*Dialer, <-chan error) {
	serverResult := make(chan error, 1)
	d := &Dialer{
		Enabled:  true,
		Listener: "127.0.0.1:9050",
		Clock:    clock,
		CheckRecord: func(_ context.Context, address string) ([][]byte, bool, error) {
			return nil, address == testURL, nil
		},
		DialLocal: func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != "127.0.0.1:9050" {
				return nil, fmt.Errorf("local dial = %s %s", network, address)
			}
			client, peer := net.Pipe()
			go func() {
				defer peer.Close()
				serverResult <- server(peer)
			}()
			return client, nil
		},
	}
	return d, serverResult
}

func goodServer(exchanges chan<- exchange) func(net.Conn) error {
	return func(conn net.Conn) error {
		got, err := serverNegotiate(conn, 0)
		if exchanges != nil {
			exchanges <- got
		}
		return err
	}
}

func waitError(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for test result")
		return nil
	}
}

func TestSOCKSNormalDomainAndIsolation(t *testing.T) {
	random := make([]byte, 64)
	for i := range random {
		random[i] = byte(i)
	}
	exchanges := make(chan exchange, 2)
	d, serverResult := pipeDialer(nil, goodServer(exchanges))
	d.Random = bytes.NewReader(random)
	var passwords []string
	for range 2 {
		conn, err := d.DialContext(context.Background(), testURL)
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		got := <-exchanges
		if got.username != "<torS0X>0" || len(got.password) != 32 {
			t.Fatalf("isolation credentials = %q and %d bytes", got.username, len(got.password))
		}
		if got.host != testOnion || got.port != 443 {
			t.Fatalf("SOCKS destination = %q:%d", got.host, got.port)
		}
		passwords = append(passwords, got.password)
		conn.Close()
		if err := waitError(t, serverResult); err != nil {
			t.Fatalf("server: %v", err)
		}
	}
	if passwords[0] == passwords[1] {
		t.Fatal("two contacts shared SOCKS isolation credentials")
	}
}

func TestSOCKSRefusedClearText(t *testing.T) {
	for _, code := range []byte{1, 5, 8, 0xf0, 0xf2, 0xf7} {
		t.Run(fmt.Sprintf("0x%02x", code), func(t *testing.T) {
			d, serverResult := pipeDialer(nil, func(conn net.Conn) error {
				_, err := serverNegotiate(conn, code)
				return err
			})
			_, err := d.DialContext(context.Background(), testURL)
			var socksErr *SOCKSError
			if !errors.As(err, &socksErr) || socksErr.Code != code {
				t.Fatalf("error = %#v", err)
			}
			if !strings.Contains(err.Error(), ErrorText(code)) {
				t.Fatalf("unclear error = %q", err)
			}
			if serverErr := waitError(t, serverResult); serverErr != nil {
				t.Fatalf("server: %v", serverErr)
			}
		})
	}
}

func TestSOCKSCutAndExcessBytes(t *testing.T) {
	t.Run("cut in reply", func(t *testing.T) {
		d, _ := pipeDialer(nil, func(conn net.Conn) error {
			if _, err := serverNegotiate(conn, 0); err != nil {
				return err
			}
			_, err := conn.Write([]byte("ignored"))
			return err
		})
		// Replace the successful server with one that cuts the next fixed reply.
		d.DialLocal = func(_ context.Context, _, _ string) (net.Conn, error) {
			client, peer := net.Pipe()
			go func() {
				defer peer.Close()
				header := make([]byte, 3)
				io.ReadFull(peer, header)
				peer.Write([]byte{5, 2})
				auth := make([]byte, 44)
				io.ReadFull(peer, auth)
				peer.Write([]byte{1, 0})
				request := make([]byte, 69)
				io.ReadFull(peer, request)
				peer.Write([]byte{5, 0, 0, 1, 127})
			}()
			return client, nil
		}
		_, err := d.DialContext(context.Background(), testURL)
		if err == nil || (!errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF)) {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("extra authentication byte", func(t *testing.T) {
		d, _ := pipeDialer(nil, func(conn net.Conn) error {
			header := make([]byte, 3)
			if _, err := io.ReadFull(conn, header); err != nil {
				return err
			}
			if _, err := conn.Write([]byte{5, 2}); err != nil {
				return err
			}
			auth := make([]byte, 44)
			if _, err := io.ReadFull(conn, auth); err != nil {
				return err
			}
			status := make(chan error, 1)
			go func() {
				_, err := conn.Write([]byte{1, 0, 0})
				status <- err
			}()
			request := make([]byte, 69)
			if _, err := io.ReadFull(conn, request); err != nil {
				return err
			}
			<-status
			conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
			return nil
		})
		_, err := d.DialContext(context.Background(), testURL)
		if !errors.Is(err, ErrMalformedSOCKS) {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestAttemptSilenceBoundary(t *testing.T) {
	clock := newFakeClock()
	d, _ := pipeDialer(clock, func(conn net.Conn) error {
		header := make([]byte, 3)
		if _, err := io.ReadFull(conn, header); err != nil {
			return err
		}
		_, err := conn.Read(make([]byte, 1))
		return err
	})
	result := make(chan error, 1)
	go func() {
		_, err := d.DialContext(context.Background(), testURL)
		result <- err
	}()
	clock.waitTimers(t, 2)
	clock.Advance(IdleTimeout - time.Second)
	runtime.Gosched()
	select {
	case err := <-result:
		t.Fatalf("attempt ended before 120 seconds: %v", err)
	default:
	}
	clock.Advance(time.Second)
	if err := <-result; !errors.Is(err, ErrIdleTimeout) {
		t.Fatalf("error = %v", err)
	}
}

func TestListenerBytesDoNotResetSilence(t *testing.T) {
	clock := newFakeClock()
	requestSeen := make(chan struct{})
	d, _ := pipeDialer(clock, func(conn net.Conn) error {
		header := make([]byte, 3)
		if _, err := io.ReadFull(conn, header); err != nil {
			return err
		}
		clock.Advance(100 * time.Second)
		if _, err := conn.Write([]byte{5, 2}); err != nil {
			return err
		}
		auth := make([]byte, 44)
		if _, err := io.ReadFull(conn, auth); err != nil {
			return err
		}
		clock.Advance(19 * time.Second)
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			return err
		}
		request := make([]byte, 69)
		if _, err := io.ReadFull(conn, request); err != nil {
			return err
		}
		close(requestSeen)
		_, err := conn.Read(make([]byte, 1))
		return err
	})
	result := make(chan error, 1)
	go func() {
		_, err := d.DialContext(context.Background(), testURL)
		result <- err
	}()
	clock.waitTimers(t, 2)
	select {
	case <-requestSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS request was not sent")
	}
	clock.Advance(time.Second)
	if err := <-result; !errors.Is(err, ErrIdleTimeout) {
		t.Fatalf("error = %v", err)
	}
}

func TestAbsoluteAttemptBoundaryWithNodeBytes(t *testing.T) {
	clock := newFakeClock()
	send := make(chan struct{})
	d, serverResult := pipeDialer(clock, func(conn net.Conn) error {
		if _, err := serverNegotiate(conn, 0); err != nil {
			return err
		}
		for range 6 {
			if _, ok := <-send; !ok {
				return nil
			}
			if _, err := conn.Write([]byte{1}); err != nil {
				return err
			}
		}
		_, err := conn.Read(make([]byte, 1))
		return err
	})
	conn, err := d.DialContext(context.Background(), testURL)
	if err != nil {
		t.Fatal(err)
	}
	clock.waitTimers(t, 2)
	for i := 1; i <= 5; i++ {
		clock.Advance(100 * time.Second)
		send <- struct{}{}
		if _, err := conn.Read(make([]byte, 1)); err != nil {
			t.Fatalf("read at %d00 seconds: %v", i, err)
		}
		clock.waitTimers(t, i+2)
	}
	clock.Advance(99 * time.Second)
	send <- struct{}{}
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatalf("read at 599 seconds: %v", err)
	}
	clock.waitTimers(t, 8)
	clock.Advance(time.Second)
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, ErrAttemptTimeout) {
		t.Fatalf("error at 600 seconds = %v", err)
	}
	close(send)
	<-serverResult
}

func TestDialerRulesAndLimits(t *testing.T) {
	var zero Dialer
	if _, err := zero.DialContext(context.Background(), testURL); !errors.Is(err, ErrOff) {
		t.Fatalf("zero Dialer error = %v", err)
	}
	d, _ := pipeDialer(nil, goodServer(nil))
	d.CheckRecord = nil
	if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrRecordCheck) {
		t.Fatalf("missing record checker error = %v", err)
	}
	d.CheckRecord = func(context.Context, string) ([][]byte, bool, error) { return nil, false, nil }
	if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrNotCurrent) {
		t.Fatalf("old record error = %v", err)
	}
	d.CheckRecord = func(context.Context, string) ([][]byte, bool, error) { return nil, true, nil }
	d.Public = true
	if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrPinRequired) {
		t.Fatalf("missing public pin error = %v", err)
	}
	for _, tt := range []struct {
		count int
		want  error
	}{{4, nil}, {5, ErrInvalidPin}} {
		pins := make([][]byte, tt.count)
		for i := range pins {
			pins[i] = make([]byte, 64)
		}
		d.CheckRecord = func(context.Context, string) ([][]byte, bool, error) { return pins, true, nil }
		conn, err := d.DialContext(context.Background(), testURL)
		if conn != nil {
			conn.Close()
		}
		if tt.want != nil {
			if !errors.Is(err, tt.want) {
				t.Fatalf("%d pins error = %v", tt.count, err)
			}
		} else if err != nil {
			t.Fatalf("four pins: %v", err)
		}
	}
}

func TestListenerMustBeLoopback(t *testing.T) {
	invalid := []string{"localhost:9050", "192.168.1.1:9050", "0.0.0.0:9050", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1"}
	for _, listener := range invalid {
		d, _ := pipeDialer(nil, goodServer(nil))
		d.Listener = listener
		if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrListener) {
			t.Errorf("listener %q error = %v", listener, err)
		}
	}
	for _, listener := range []string{"127.0.0.1:1", "[::1]:65535"} {
		d, _ := pipeDialer(nil, goodServer(nil))
		d.Listener = listener
		d.DialLocal = func(_ context.Context, _, address string) (net.Conn, error) {
			if address != listener {
				return nil, fmt.Errorf("address = %q", address)
			}
			client, peer := net.Pipe()
			go func() {
				defer peer.Close()
				serverNegotiate(peer, 0)
			}()
			return client, nil
		}
		conn, err := d.DialContext(context.Background(), testURL)
		if err != nil {
			t.Errorf("listener %q: %v", listener, err)
		} else {
			conn.Close()
		}
	}
}

func TestErrorText(t *testing.T) {
	for code := byte(1); code <= 8; code++ {
		if ErrorText(code) == "unknown error" || ErrorText(code) == "" {
			t.Errorf("missing standard error 0x%02x", code)
		}
	}
	for code := byte(0xf0); code <= 0xf7; code++ {
		if ErrorText(code) == "unknown error" || ErrorText(code) == "" {
			t.Errorf("missing extended error 0x%02x", code)
		}
	}
	if ErrorText(0x42) != "unknown error" {
		t.Fatal("unknown code did not remain explicit")
	}
}
