package onion

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestReviewNoDNSLookup verifies SPEC.md item 7 ("a test that no name lookup happens").
func TestReviewNoDNSLookup(t *testing.T) {
	origPreferGo := net.DefaultResolver.PreferGo
	origDial := net.DefaultResolver.Dial
	var lookups atomic.Int32
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		lookups.Add(1)
		return nil, errors.New("unexpected DNS lookup")
	}
	t.Cleanup(func() {
		net.DefaultResolver.PreferGo = origPreferGo
		net.DefaultResolver.Dial = origDial
	})

	if _, err := Parse(testURL); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	d, serverResult := pipeDialer(nil, func(conn net.Conn) error {
		if _, err := serverNegotiate(conn, 0); err != nil {
			return err
		}
		_, err := conn.Write([]byte("ok"))
		return err
	})
	var dialedAddrs []string
	origLocal := d.DialLocal
	d.DialLocal = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialedAddrs = append(dialedAddrs, address)
		return origLocal(ctx, network, address)
	}
	conn, err := d.DialContext(context.Background(), testURL)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	conn.Close()
	<-serverResult

	if len(dialedAddrs) != 1 || dialedAddrs[0] != "127.0.0.1:9050" {
		t.Fatalf("DialLocal saw %v, want [127.0.0.1:9050]", dialedAddrs)
	}
	if lookups.Load() != 0 {
		t.Fatalf("DNS lookups = %d, want 0", lookups.Load())
	}
}

// TestReviewSOCKSMalformedAndAddressTypes covers mutations M6-M11 (canonical listener port,
// SOCKS5 bad VER/method/auth-status/RSV, ATYP=3/4/invalid, excess bytes after method, short random).
func TestReviewSOCKSMalformedAndAddressTypes(t *testing.T) {
	t.Run("listener leading zero and non-loopback rejected", func(t *testing.T) {
		for _, listener := range []string{"127.0.0.1:09050", "[::1]:00443", "[fe80::1]:9050", "[::1%lo0]:9050"} {
			d, _ := pipeDialer(nil, goodServer(nil))
			d.Listener = listener
			if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrListener) {
				t.Errorf("listener %q error = %v, want ErrListener", listener, err)
			}
		}
	})

	t.Run("bad method reply version", func(t *testing.T) {
		d, _ := pipeDialer(nil, func(conn net.Conn) error {
			io.ReadFull(conn, make([]byte, 3))
			_, err := conn.Write([]byte{4, 2})
			return err
		})
		if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrMalformedSOCKS) {
			t.Fatalf("error = %v, want ErrMalformedSOCKS", err)
		}
	})

	t.Run("server refuses all methods (0xff)", func(t *testing.T) {
		d, _ := pipeDialer(nil, func(conn net.Conn) error {
			io.ReadFull(conn, make([]byte, 3))
			_, err := conn.Write([]byte{5, 0xff})
			return err
		})
		if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrIsolation) {
			t.Fatalf("error = %v, want ErrIsolation", err)
		}
	})

	t.Run("auth reply bad version and nonzero status", func(t *testing.T) {
		for _, reply := range [][]byte{{2, 0}, {1, 1}} {
			d, _ := pipeDialer(nil, func(conn net.Conn) error {
				io.ReadFull(conn, make([]byte, 3))
				conn.Write([]byte{5, 2})
				io.ReadFull(conn, make([]byte, 44))
				_, err := conn.Write(reply)
				return err
			})
			if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrMalformedSOCKS) {
				t.Errorf("auth reply %v error = %v, want ErrMalformedSOCKS", reply, err)
			}
		}
	})

	t.Run("connect reply bad version, bad RSV, bad ATYP", func(t *testing.T) {
		cases := []struct {
			name  string
			reply []byte
		}{
			{"bad VER", []byte{4, 0, 0, 1}},
			{"nonzero RSV", []byte{5, 0, 1, 1}},
			{"ATYP 0", []byte{5, 0, 0, 0}},
			{"ATYP 2", []byte{5, 0, 0, 2}},
			{"ATYP 5", []byte{5, 0, 0, 5}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				d, _ := pipeDialer(nil, func(conn net.Conn) error {
					io.ReadFull(conn, make([]byte, 3))
					conn.Write([]byte{5, 2})
					io.ReadFull(conn, make([]byte, 44))
					conn.Write([]byte{1, 0})
					io.ReadFull(conn, make([]byte, 69))
					_, err := conn.Write(tc.reply)
					return err
				})
				if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrMalformedSOCKS) {
					t.Fatalf("error = %v, want ErrMalformedSOCKS", err)
				}
			})
		}
	})

	t.Run("connect reply ATYP=4 IPv6 and ATYP=3 domain", func(t *testing.T) {
		replies := [][]byte{
			// ATYP=4: 16-byte IPv6 + 2-byte port
			append([]byte{5, 0, 0, 4}, append(make([]byte, 16), 0, 80)...),
			// ATYP=3: 0-length domain + 2-byte port
			{5, 0, 0, 3, 0, 0, 80},
			// ATYP=3: max 255-byte domain + 2-byte port
			append(append([]byte{5, 0, 0, 3, 255}, bytes.Repeat([]byte("a"), 255)...), 0, 80),
		}
		for _, reply := range replies {
			d, serverResult := pipeDialer(nil, func(conn net.Conn) error {
				io.ReadFull(conn, make([]byte, 3))
				conn.Write([]byte{5, 2})
				io.ReadFull(conn, make([]byte, 44))
				conn.Write([]byte{1, 0})
				io.ReadFull(conn, make([]byte, 69))
				if _, err := conn.Write(reply); err != nil {
					return err
				}
				_, err := conn.Write([]byte("X"))
				return err
			})
			conn, err := d.DialContext(context.Background(), testURL)
			if err != nil {
				t.Fatalf("DialContext reply len %d: %v", len(reply), err)
			}
			b := make([]byte, 1)
			if _, err := io.ReadFull(conn, b); err != nil || b[0] != 'X' {
				t.Fatalf("post-reply byte = %q, %v", b, err)
			}
			conn.Close()
			<-serverResult
		}
	})

	t.Run("extra byte after method reply", func(t *testing.T) {
		d, _ := pipeDialer(nil, func(conn net.Conn) error {
			io.ReadFull(conn, make([]byte, 3))
			done := make(chan struct{})
			go func() {
				conn.Write([]byte{5, 2, 0})
				close(done)
			}()
			io.ReadFull(conn, make([]byte, 44))
			<-done
			conn.Write([]byte{1, 0})
			return nil
		})
		if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrMalformedSOCKS) {
			t.Fatalf("error = %v, want ErrMalformedSOCKS", err)
		}
	})

	t.Run("short random reader fails cleanly", func(t *testing.T) {
		d, _ := pipeDialer(nil, goodServer(nil))
		d.Random = bytes.NewReader(make([]byte, 10))
		if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("error = %v, want io.ErrUnexpectedEOF", err)
		}
	})
}

// TestReviewSOCKSMethodSelectionRFC1928 requires stream isolation and rejects
// methods that the greeting did not offer.
func TestReviewSOCKSMethodSelectionRFC1928(t *testing.T) {
	t.Run("only stream-isolating authentication is offered", func(t *testing.T) {
		d, serverResult := pipeDialer(nil, func(conn net.Conn) error {
			hdr := make([]byte, 2)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return err
			}
			methods := make([]byte, int(hdr[1]))
			if _, err := io.ReadFull(conn, methods); err != nil {
				return err
			}
			if hdr[0] != 5 || !bytes.Equal(methods, []byte{2}) {
				return errors.New("SOCKS greeting does not offer only username/password authentication")
			}
			_, err := conn.Write([]byte{5, 0xff})
			return err
		})
		if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrIsolation) {
			t.Errorf("error = %v, want ErrIsolation", err)
		}
		if err := waitError(t, serverResult); err != nil {
			t.Errorf("server: %v", err)
		}
	})

	t.Run("unoffered method bytes are malformed", func(t *testing.T) {
		for _, method := range []byte{0, 5} {
			d, _ := pipeDialer(nil, func(conn net.Conn) error {
				io.ReadFull(conn, make([]byte, 3))
				_, err := conn.Write([]byte{5, method})
				return err
			})
			if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrMalformedSOCKS) {
				t.Errorf("unoffered method 0x%02x error = %v, want ErrMalformedSOCKS", method, err)
			}
		}
	})
}

// TestReviewDeadlineTimeoutDoesNotKillConn verifies that a caller-set read
// deadline can be cleared without losing the connection.
func TestReviewDeadlineTimeoutDoesNotKillConn(t *testing.T) {
	release := make(chan struct{})
	d, serverResult := pipeDialer(nil, func(conn net.Conn) error {
		if _, err := serverNegotiate(conn, 0); err != nil {
			return err
		}
		<-release
		_, err := conn.Write([]byte("hi"))
		return err
	})
	conn, err := d.DialContext(context.Background(), testURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 2)
	_, err = conn.Read(buf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("first Read error = %v, want os.ErrDeadlineExceeded", err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear SetReadDeadline: %v", err)
	}
	close(release)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("Read after clearing deadline failed: buf=%q err=%v (connection was killed by deadline timeout)", buf, err)
	}
	<-serverResult
}

// TestReviewAttachCloseRaceNoHangOrLeak exercises DialLocal returning a
// connection concurrently with attempt closure.
func TestReviewAttachCloseRaceNoHangOrLeak(t *testing.T) {
	for i := range 20 {
		clock := newFakeClock()
		entered := make(chan struct{})
		var peerConn net.Conn
		var cancels []context.CancelFunc
		var mu sync.Mutex
		d := &Dialer{
			Enabled:  true,
			Listener: "127.0.0.1:9050",
			Clock:    clock,
			CheckRecord: func(context.Context, string) ([][]byte, bool, error) {
				return nil, true, nil
			},
			DialLocal: func(ctx context.Context, _, _ string) (net.Conn, error) {
				// Derived contexts lengthen a.cancel(err) slightly, exposing the window
				// between a.mu.Unlock()+a.cancel(err) and close(a.done).
				localCancels := make([]context.CancelFunc, 0, 2000)
				for range 2000 {
					_, cancel := context.WithCancel(ctx)
					localCancels = append(localCancels, cancel)
				}
				c, p := net.Pipe()
				mu.Lock()
				peerConn = p
				cancels = localCancels
				mu.Unlock()
				close(entered)
				<-ctx.Done()
				return c, nil
			},
		}
		done := make(chan error, 1)
		go func() {
			_, err := d.DialContext(context.Background(), testURL)
			done <- err
		}()
		clock.waitTimers(t, 2)
		<-entered
		clock.Advance(IdleTimeout)
		cleanup := func() {
			mu.Lock()
			p := peerConn
			cs := cancels
			mu.Unlock()
			if p != nil {
				p.Close()
			}
			for _, cancel := range cs {
				cancel()
			}
		}
		select {
		case <-done:
			cleanup()
		case <-time.After(300 * time.Millisecond):
			cleanup()
			<-done
			t.Fatalf("iteration %d: DialContext hung because attach raced with closeWith", i)
		}
	}
}

// TestReviewTimeoutDuringDialLocalReturnsIdleTimeout requires the attempt timer
// to take precedence over DialLocal's derived-context error.
func TestReviewTimeoutDuringDialLocalReturnsIdleTimeout(t *testing.T) {
	for i := range 20 {
		clock := newFakeClock()
		entered := make(chan struct{})
		var cancels []context.CancelFunc
		var mu sync.Mutex
		d := &Dialer{
			Enabled:  true,
			Listener: "127.0.0.1:9050",
			Clock:    clock,
			CheckRecord: func(context.Context, string) ([][]byte, bool, error) {
				return nil, true, nil
			},
			DialLocal: func(ctx context.Context, _, _ string) (net.Conn, error) {
				localCancels := make([]context.CancelFunc, 0, 2000)
				for range 2000 {
					_, cancel := context.WithCancel(ctx)
					localCancels = append(localCancels, cancel)
				}
				mu.Lock()
				cancels = localCancels
				mu.Unlock()
				close(entered)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		done := make(chan error, 1)
		go func() {
			_, err := d.DialContext(context.Background(), testURL)
			done <- err
		}()
		clock.waitTimers(t, 2)
		<-entered
		clock.Advance(IdleTimeout)
		err := <-done
		mu.Lock()
		cs := cancels
		mu.Unlock()
		for _, cancel := range cs {
			cancel()
		}
		if !errors.Is(err, ErrIdleTimeout) {
			t.Fatalf("iteration %d: error = %v, want ErrIdleTimeout", i, err)
		}
	}
}

// TestReviewConcurrentDialAndNoGoroutineLeak checks for data races under -race
// and verifies watcher goroutines exit cleanly after Close and cancellation.
func TestReviewConcurrentDialAndNoGoroutineLeak(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()

	d := &Dialer{
		Enabled:  true,
		Listener: "127.0.0.1:9050",
		CheckRecord: func(context.Context, string) ([][]byte, bool, error) {
			return nil, true, nil
		},
		DialLocal: func(_ context.Context, _, _ string) (net.Conn, error) {
			client, peer := net.Pipe()
			go func() {
				defer peer.Close()
				_, _ = serverNegotiate(peer, 0)
			}()
			return client, nil
		},
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := d.DialContext(context.Background(), testURL)
			if err != nil {
				errs <- err
				return
			}
			conn.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent DialContext: %v", err)
	}

	// Pre-cancelled context must fail fast without leaking a watcher.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.DialContext(canceled, testURL); !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("canceled DialContext error = %v", err)
	}

	// Allow goroutines a short moment to settle.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+2 {
			return
		}
		runtime.Gosched()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine count grew from %d to %d", before, runtime.NumGoroutine())
}
