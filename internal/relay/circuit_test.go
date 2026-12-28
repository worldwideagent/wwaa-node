package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestReserveAndReach(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		tg := newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.5:4000")}, nil)
		got := tg.Reservations()
		if len(got) != 1 || got[0].Relay != "relay-a" || got[0].Address != "https://198.1.0.1/r" || len(got[0].Pins) != 1 ||
			got[0].Pins[0] != "pin-relay-a" || !got[0].Until.Equal(GrantExpiry(time.Now())) {
			t.Fatalf("%+v", got)
		}
		c := mustConnect(t, r, "ta", "198.51.100.1:1")
		echo(t, c, "ping")
		if n := r.Stats().Circuits; n != 1 {
			t.Fatal(n)
		}
		if _, err := connect(r, "tb", "198.51.100.1:1"); CodeOf(err) != CodeNotReachable {
			t.Fatal(err)
		}
		tg.SwitchOff()
		synctest.Wait()
		if tg.Reservations() != nil || r.Stats().Reservations != 0 {
			t.Fatal(tg.Reservations(), r.Stats())
		}
	})
}

// The address of a relay may have a path, which stands before the paths of the relay.
func TestPathPrefix(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		var paths []string
		dial := func(context.Context) (net.Conn, func(), error) {
			c, conn := pipe()
			go func() {
				if q, nc, ok := request(conn); ok {
					paths = append(paths, q.URL.Path)
					_ = r.ServeConn(nc, q.Method, q.URL.Path, "203.0.113.80:1", false)
				}
			}()
			return c, func() {}, nil
		}
		newTarget(t, "ta", []Candidate{played("relay-a", 1, dial)}, nil)
		conn, _, _ := dial(context.Background())
		c, err := ConnectAt(context.Background(), conn, "public", "ta", "/x/y")
		if err != nil {
			t.Fatal(err)
		}
		echo(t, c, "ping")
		synctest.Wait()
		if got := fmt.Sprint(paths); got != "[/r"+PathReserve+" /x/y"+PathConnect+" /r"+PathAccept+"]" {
			t.Fatal(got)
		}
	})
}

func TestCircuitBytes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		ends := make(chan net.Conn, 1)
		newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.5:1")}, func(c *TargetConfig) { c.OnCircuit = handOver(ends) })
		for _, back := range []bool{false, true} {
			caller := mustConnect(t, r, "ta", "198.51.100.10:1")
			target := <-ends
			from, to := caller, target
			if back {
				from, to = target, caller
			}
			go from.Write(bytes.Repeat([]byte("x"), MaxCircuitBytes))
			if _, err := io.ReadFull(to, make([]byte, MaxCircuitBytes)); err != nil {
				t.Fatal(back, err)
			}
			synctest.Wait()
			if n := r.Stats().Circuits; n != 1 {
				t.Fatal(back, " ended at the limit")
			}
			if _, err := from.Write([]byte("y")); err != nil {
				t.Fatal(back, err)
			}
			if rest, _ := io.ReadAll(to); len(rest) != 0 {
				t.Fatal(back, " passed on more than the limit: ", len(rest))
			}
			synctest.Wait()
			if n := r.Stats().Circuits; n != 0 {
				t.Fatal(back, " did not end above the limit")
			}
			caller.Close()
			target.Close()
		}
	})
}

func TestCircuitsForOneCallerAndTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.5:1")}, nil)
		var open []net.Conn
		for range MaxCircuitsPerCaller {
			open = append(open, mustConnect(t, r, "ta", "198.51.100.50:100"))
		}
		if _, err := connect(r, "ta", "198.51.100.50:200"); CodeOf(err) != CodeBusy {
			t.Fatal("one more for the caller: ", err)
		}
		for i := MaxCircuitsPerCaller; i < MaxCircuitsPerTarget; i++ {
			open = append(open, mustConnect(t, r, "ta", fmt.Sprintf("198.0.%d.1:1", i)))
		}
		if _, err := connect(r, "ta", "198.9.9.9:1"); CodeOf(err) != CodeBusy {
			t.Fatal("one more for the target: ", err)
		}
		for _, c := range open {
			c.Close()
		}
		synctest.Wait()
		if n := r.Stats().Circuits; n != 0 {
			t.Fatal(n)
		}
		mustConnect(t, r, "ta", "198.51.100.50:300")
	})
}

func TestCircuitsOfAllTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		const targets = MaxCircuits/MaxCircuitsPerTarget + 1
		for i := range targets {
			newTarget(t, fmt.Sprint("t", i), []Candidate{candidate(r, 1, fmt.Sprintf("203.0.113.%d:1", i+1))}, nil)
		}
		for i := range MaxCircuits {
			mustConnect(t, r, fmt.Sprint("t", i%targets), fmt.Sprintf("198.0.%d.1:1", i))
		}
		if _, err := connect(r, "t0", "198.9.9.9:1"); CodeOf(err) != CodeBusy {
			t.Fatal(err)
		}
	})
}

func TestNothingIsLeftOfFinishedCircuits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.61:1")}, nil)
		for range 20 {
			c := mustConnect(t, r, "ta", "198.51.100.61:1")
			echo(t, c, "ping")
			c.Close()
			synctest.Wait()
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.circuits) != 0 || len(r.conns) != 1 {
			t.Fatal(len(r.circuits), len(r.conns))
		}
	})
}

func TestAcceptInTimeAndOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		control := mustHold(t, r, "ta", "203.0.113.90:1")
		call := func() (chan error, string) {
			done := make(chan error, 1)
			go func() {
				_, err := connect(r, "ta", "198.51.100.90:1")
				done <- err
			}()
			line, err := control.next(time.Now().Add(time.Second))
			if err != nil {
				t.Fatal(err)
			}
			m, err := parse(line, "pending", "circuit")
			if err != nil || !validCircuit(m["circuit"]) {
				t.Fatal(m, err)
			}
			return done, m["circuit"]
		}
		accept := func(number string) *stream {
			s := open(t, r, PathAccept, "203.0.113.90:2")
			if _, err := s.Conn.Write(message{Op: "accept", Circuit: number}.line()); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			return s
		}

		done, _ := call()
		synctest.Sleep(AcceptWithin)
		select {
		case err := <-done:
			t.Fatal("ended at its limit and not after it: ", err)
		default:
		}
		synctest.Sleep(1)
		select {
		case err := <-done:
			if CodeOf(err) != CodeNotReachable {
				t.Fatal(err)
			}
		default:
			t.Fatal("did not end after its limit")
		}

		done, number := call()
		synctest.Sleep(AcceptWithin)
		accept(number)
		if err := <-done; err != nil {
			t.Fatal("accept at the limit: ", err)
		}
		if line, err := accept(number).line(MaxLine); err != nil || string(line) != CodeNotWanted {
			t.Fatalf("second accept: %q, %v", line, err)
		}
	})
}

func TestCallerDoesNotWaitForAStalledTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		if _, code := holdOn(t, tight(r, "203.0.113.64:1"), "ta"); code != "" {
			t.Fatal(code)
		}
		begin := time.Now()
		_, err := connect(r, "ta", "198.51.100.64:1")
		if waited := time.Since(begin); CodeOf(err) != CodeNotReachable || waited > AcceptWithin+time.Second {
			t.Fatal(err, waited)
		}
	})
}

func TestCircuitEndsAfterItsTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.80:1")}, nil)
		c := mustConnect(t, r, "ta", "198.51.100.9:1")
		synctest.Sleep(CircuitFor)
		if n := r.Stats().Circuits; n != 1 {
			t.Fatal("ended at its limit and not after it")
		}
		synctest.Sleep(1)
		if n := r.Stats().Circuits; n != 0 {
			t.Fatal(n)
		}
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("still open")
		}
	})
}

// A direction that is silent, or a reader that pauses, does not end a circuit before its time.
func TestSilentDirectionDoesNotEndACircuit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		ends := make(chan net.Conn, 1)
		newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.65:1")}, func(c *TargetConfig) { c.OnCircuit = handOver(ends) })
		caller := mustConnect(t, r, "ta", "198.51.100.65:1")
		target := <-ends
		defer target.Close()
		if _, err := caller.Write([]byte("question")); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(CircuitFor - 10*time.Second)
		got := make([]byte, 8)
		if _, err := io.ReadFull(target, got); err != nil || string(got) != "question" {
			t.Fatalf("%q, %v", got, err)
		}
		if _, err := target.Write([]byte("answer")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(caller, got[:6]); err != nil || string(got[:6]) != "answer" {
			t.Fatalf("%q, %v", got, err)
		}
	})
}

func TestConnectEndsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		silent := func() net.Conn {
			c, conn := pipe()
			go func() {
				_, _ = io.Copy(io.Discard, conn)
				conn.Close()
			}()
			return c
		}
		begin := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := ConnectAt(ctx, silent(), "public", "ta", ""); err == nil || time.Since(begin) != 3*time.Second {
			t.Fatal(err, time.Since(begin))
		}
		begin = time.Now()
		if _, err := ConnectAt(context.Background(), silent(), "public", "ta", ""); err == nil || time.Since(begin) != 15*time.Second {
			t.Fatal(err, time.Since(begin))
		}

		// A circuit that stands does not end with the context, and has no deadline.
		r := newRelay(t, "relay-a", nil)
		newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.70:1")}, nil)
		ctx, cancel = context.WithCancel(context.Background())
		c, err := ConnectAt(ctx, connTo(r, "198.51.100.71:1"), "public", "ta", "")
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		synctest.Sleep(time.Minute)
		echo(t, c, "ping")
	})
}

// The HTTP server of a relay may refuse before the stream begins.
func TestRefusedUpgrade(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for status, want := range map[string]string{"429 Too Many Requests": CodeBusy, "503 Service Unavailable": CodeBusy, "404 Not Found": CodeNotWanted, "200 OK": CodeNotWanted} {
			c, conn := pipe()
			go func() {
				defer conn.Close()
				if _, _, ok := request(conn); ok {
					_, _ = io.WriteString(conn, "HTTP/1.1 "+status+"\r\nContent-Length: 2\r\n\r\n{}")
				}
			}()
			if _, err := ConnectAt(context.Background(), c, "public", "ta", ""); CodeOf(err) != want {
				t.Errorf("%s: %v", status, err)
			}
		}
	})
}

// recorded keeps what passes through a connection, and can change one byte of what comes in.
type recorded struct {
	net.Conn
	mu     sync.Mutex
	seen   []byte
	change atomic.Bool
}

func (c *recorded) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.seen = append(c.seen, p...)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *recorded) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	if n > 0 && c.change.Swap(false) {
		p[n-1] ^= 0xff
	}
	c.seen = append(c.seen, p[:n]...)
	return n, err
}

// The relay sees no plain text, and a byte that it changes ends the connection.
func TestTLSAndTamper(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cert := leaf(t)
		wrong := errors.New("other key")
		r := newRelay(t, "relay-a", nil)
		newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.5:1")}, func(c *TargetConfig) {
			c.OnCircuit = func(conn net.Conn) {
				s := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
				_, _ = io.Copy(s, s)
			}
		})
		line := &recorded{Conn: connTo(r, "198.51.100.9:1")}
		raw, err := ConnectAt(context.Background(), line, "public", "ta", "")
		if err != nil {
			t.Fatal(err)
		}
		client := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
			VerifyConnection: func(s tls.ConnectionState) error {
				if !bytes.Equal(s.PeerCertificates[0].Raw, cert.Certificate[0]) {
					return wrong
				}
				return nil
			}})
		echo(t, client, "a secret question")
		line.mu.Lock()
		if bytes.Contains(line.seen, []byte("secret")) || !bytes.Contains(line.seen, []byte("connect")) {
			t.Error("plain text on the way")
		}
		line.mu.Unlock()
		line.change.Store(true)
		if _, err := io.WriteString(client, "x"); err != nil {
			t.Fatal(err)
		}
		if n, err := client.Read(make([]byte, 1)); err == nil {
			t.Fatal("a changed byte was accepted: ", n)
		}
	})
}

func leaf(t *testing.T) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	form := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(nil, form, form, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
}
