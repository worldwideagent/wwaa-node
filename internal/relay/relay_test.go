package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestOffAndZero(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r Relay
		r.SwitchOff()
		if r.Stats() != (Stats{}) {
			t.Fatal(r.Stats())
		}
		if got := status(t, &r, "GET /wwap/relay/reserve HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: wwap-relay\r\n\r\n"); !strings.Contains(got, "404") {
			t.Fatal(got)
		}
		var tg Target
		tg.NetworkReturned()
		tg.SwitchOff()
		if tg.Reservations() != nil {
			t.Fatal(tg.Reservations())
		}
	})
}

// status sends one request and gives the first line of the answer.
func status(t *testing.T, r *Relay, request string) string {
	t.Helper()
	c := connTo(r, "198.51.100.1:1")
	defer c.Close()
	return say(t, newStream(c, machine{}), []byte(request))
}

func TestUpgradeRequired(t *testing.T) {
	const up = "Connection: keep-alive, Upgrade\r\nUpgrade: wwap-relay\r\n"
	for name, tc := range map[string][2]string{
		"good":                  {"GET /wwap/relay/reserve HTTP/1.1\r\nHost: x\r\n" + up + "\r\n", "101"},
		"prefix":                {"POST /a/b/wwap/relay/connect HTTP/1.1\r\nHost: x\r\n" + up + "\r\n", "101"},
		"no upgrade":            {"GET /wwap/relay/reserve HTTP/1.1\r\nHost: x\r\n\r\n", "400"},
		"other upgrade":         {"GET /wwap/relay/reserve HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", "400"},
		"old version":           {"GET /wwap/relay/reserve HTTP/1.0\r\nHost: x\r\n" + up + "\r\n", "400"},
		"body":                  {"GET /wwap/relay/connect HTTP/1.1\r\nHost: x\r\n" + up + "Content-Length: 50\r\n\r\n", "400"},
		"two lengths":           {"GET /wwap/relay/connect HTTP/1.1\r\nHost: x\r\n" + up + "Content-Length: 0\r\nContent-Length: 50\r\n\r\n", "400"},
		"two transfer encoding": {"GET /wwap/relay/connect HTTP/1.1\r\nHost: x\r\n" + up + "Transfer-Encoding:\r\nTransfer-Encoding: chunked\r\n\r\n", "400"},
		"method":                {"PUT /wwap/relay/reserve HTTP/1.1\r\nHost: x\r\n" + up + "\r\n", "405"},
		"other path":            {"GET /wwap/relay/other HTTP/1.1\r\nHost: x\r\n" + up + "\r\n", "404"},
		"empty prefix":          {"GET /a//wwap/relay/reserve HTTP/1.1\r\nHost: x\r\n" + up + "\r\n", "404"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				if got := status(t, newRelay(t, "relay-a", nil), tc[0]); !strings.HasPrefix(got, "HTTP/1.1 "+tc[1]) {
					t.Fatalf("got %q, want %s", got, tc[1])
				}
			})
		})
	}
}

func TestLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		n := 0
		take := func(remote string) string {
			n++
			_, code := hold(t, r, fmt.Sprint("t", n), remote)
			return code
		}
		for i := range MaxPerCaller {
			if code := take(fmt.Sprint("203.0.113.9:", 1000+i)); code != "" {
				t.Fatal(i, code)
			}
		}
		if code := take("203.0.113.9:2000"); code != CodeBusy {
			t.Fatal("one more from the same address: ", code)
		}
		for i := MaxPerCaller; i < MaxReservations; i++ {
			if code := take(fmt.Sprintf("198.0.%d.1:9", i)); code != "" {
				t.Fatal(i, code)
			}
		}
		if st := r.Stats(); st.Reservations != MaxReservations {
			t.Fatal(st)
		}
		if code := take("198.50.1.1:9"); code != CodeBusy {
			t.Fatal("one more in all: ", code)
		}
	})
}

// A host with an IPv6 network has as many addresses as it likes.
func TestOneNetworkIsOneCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		for i := range MaxPerCaller {
			mustHold(t, r, fmt.Sprint("t", i), fmt.Sprintf("[2001:db8:0:1::%x]:1", i+1))
		}
		if _, code := hold(t, r, "tx", "[2001:db8:0:1:ffff::1]:1"); code != CodeBusy {
			t.Fatal("same network: ", code)
		}
		mustHold(t, r, "ty", "[2001:db8:0:2::1]:1")
	})
}

func TestLimitHoldsForANewAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		for i := range MaxPerCaller {
			mustHold(t, r, fmt.Sprint("t", i), "203.0.113.82:1000")
		}
		mustHold(t, r, "tx", "203.0.113.83:1000")
		if _, code := hold(t, r, "tx", "203.0.113.82:2000"); code != CodeBusy {
			t.Fatal("moved to a full address: ", code)
		}
	})
}

func TestOneReservationPerTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		first := mustHold(t, r, "ta", "203.0.113.91:1")
		mustHold(t, r, "ta", "203.0.113.92:1")
		if n := r.Stats().Reservations; n != 1 {
			t.Fatal(n)
		}
		if _, err := first.line(MaxLine); err == nil {
			t.Fatal("the replaced reservation stayed open")
		}
	})
}

func TestExpiryBounds(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 500_000_000, time.UTC)
	second := now.Truncate(time.Second)
	for name, tc := range map[string]struct {
		expires time.Time
		want    string
	}{
		"as asked":       {GrantExpiry(now), ""},
		"next second":    {second.Add(time.Second), ""},
		"longest":        {second.Add(ReservationLife), ""},
		"too long":       {second.Add(ReservationLife + time.Second), CodeMalformed},
		"past":           {second.Add(-time.Second), CodeNotCurrent},
		"in this second": {second, CodeNotCurrent},
	} {
		if got := CodeOf(expiryWindow(now, tc.expires)); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
	for pick, want := range map[int64]time.Duration{0: RenewMin, 450: RenewMax} {
		synctest.Test(t, func(t *testing.T) {
			tg := &Target{cfg: TargetConfig{Clock: machine{}, Pick: func(n int64) int64 {
				if n != 451 {
					t.Error("range of the renewal: ", n)
				}
				return pick
			}}}
			if renew, _ := tg.times(&link{}); time.Until(renew) != want {
				t.Error(time.Until(renew), want)
			}
		})
	}
}

func TestLineCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		letters := func(n int) []byte { return append(bytes.Repeat([]byte("a"), n-1), '\n') }
		for _, path := range []string{PathReserve, PathConnect, PathAccept} {
			// The second line is the evidence of a reserve.
			if got := say(t, open(t, r, path, "203.0.113.1:1"), append(letters(MaxLine), "x\n"...)); got != CodeMalformed {
				t.Fatal(path, " at the limit: ", got)
			}
			if got := say(t, open(t, r, path, "203.0.113.1:1"), letters(MaxLine+1)); got != CodeTooLarge {
				t.Fatal(path, " above: ", got)
			}
		}
		evidence := func(n int) string {
			return say(t, open(t, r, PathReserve, "203.0.113.1:1"), append(reserveLine("ta", GrantExpiry(time.Now())), letters(n)...))
		}
		if got := evidence(MaxEvidence); refusal([]byte(got)) != nil {
			t.Fatal("evidence at the limit: ", got)
		}
		if got := evidence(MaxEvidence + 1); got != CodeTooLarge {
			t.Fatal("evidence above: ", got)
		}
	})
}

// Many short lines at once cost no more than their bytes, and a long line behind a short one is seen.
func TestLinesInOneBuffer(t *testing.T) {
	c, conn := pipe()
	defer c.Close()
	defer conn.Close()
	const lines = 200_000
	go func() {
		_, _ = c.Write(bytes.Repeat([]byte("\n"), lines))
		_, _ = c.Write(bytes.Repeat([]byte("a"), 2*MaxLine))
	}()
	s := newStream(conn, machine{})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range lines {
		if line, err := s.line(MaxLine); err != nil || len(line) != 0 {
			t.Fatal(line, err)
		}
	}
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 100*lines {
		t.Fatal("bytes of memory for the lines: ", n)
	}
	if line, err := s.line(MaxLine); CodeOf(err) != CodeTooLarge {
		t.Fatal(len(line), err)
	}
}

func TestBadInputs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		control := mustHold(t, r, "ta", "203.0.113.30:1")
		line := func(op, mesh, more string) string {
			return `{"op":"` + op + `","mesh":"` + mesh + `","relay":"relay-a","target":"tb","expires_at":"` +
				wwap.FormatInstant(GrantExpiry(time.Now())) + `","signature":"YQ"` + more + "}"
		}
		connected := make(chan error, 1)
		go func() {
			_, err := connect(r, "ta", "198.51.100.31:1")
			connected <- err
		}()
		pending, err := control.next(time.Now().Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		m, err := parse(pending, "pending", "circuit")
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ path, line, want string }{
			{PathReserve, line("reserve", "public", ""), CodeSignature},
			{PathReserve, line("reserve", "other", ""), CodeNotWanted},
			{PathReserve, line("reserve", "public", `,"address":"1.2.3.4"`), CodeNotWanted},
			{PathReserve, line("reserved", "public", ""), CodeMalformed},
			{PathReserve, `{"op":"reserve"}`, CodeMalformed},
			{PathConnect, `{"op":"connect","mesh":"public","target":"ta","address":"1.2.3.4"}`, CodeNotWanted},
			{PathConnect, `{"op":"connect","mesh":"public","target":{"nested":"x"}}`, CodeMalformed},
			{PathConnect, `{"op":"connect","mesh":"public","target":"ta"}}}`, CodeMalformed},
			{PathConnect, `{"op":"connect","mesh":"other","target":"ta"}`, CodeNotWanted},
			{PathConnect, `{"op":"connect","mesh":"public","target":"unknown"}`, CodeNotReachable},
			{PathAccept, `{"op":"accept","circuit":"` + m["circuit"] + `","address":"1.2.3.4"}`, CodeNotWanted},
			{PathAccept, `{"op":"accept","circuit":"short"}`, CodeMalformed},
			{PathAccept, `{"op":"accept","circuit":"0123456789abcdef0123456789abcdef0"}`, CodeMalformed},
			{PathAccept, `{"op":"accept","circuit":"0123456789abcdef0123456789abcdef"}`, CodeNotWanted},
		} {
			if got := say(t, open(t, r, tc.path, "198.51.100.30:1"), []byte(tc.line+"\nevidence\n")); got != tc.want {
				t.Errorf("%s %s: got %q, want %q", tc.path, tc.line, got, tc.want)
			}
		}
		control.Conn.Close()
		if err := <-connected; CodeOf(err) != CodeNotReachable {
			t.Error("connect without accept: ", err)
		}
	})
}

func TestNoPanicOnGarbage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		for _, path := range []string{PathReserve, PathConnect, PathAccept, ""} {
			for _, garbage := range []string{"", "\n\n", "\x00\x00\n\xff\n", strings.Repeat("A", 90_000), "{{{{\n{\n", "null\nnull\n",
				"[]\n[]\n", `{"op":null}` + "\n\n", `{"op":"reserve"` + "\n\n"} {
				c, conn := pipe()
				done := make(chan error, 1)
				go func() { done <- r.ServeConn(conn, "GET", path, "not-an-ip", false) }()
				go io.Copy(io.Discard, c)
				go io.WriteString(c, garbage)
				synctest.Sleep(time.Second)
				c.Close()
				if err := <-done; err == nil {
					t.Errorf("%s %.20q: no error", path, garbage)
				}
			}
		}
		if r.ServeConn(nil, "GET", PathReserve, "x", false) == nil {
			t.Error("nil conn: no error")
		}
	})
}

func TestOverRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		for _, path := range []string{PathReserve, PathConnect, PathAccept} {
			c, conn := pipe()
			go serve(r, conn, "203.0.113.3:1", true)
			s := newStream(c, machine{})
			if err := s.upgrade(path); err != nil {
				t.Fatal(err)
			}
			if line, err := s.line(MaxLine); err != nil || string(line) != CodeNotWanted {
				t.Fatal(path, string(line), err)
			}
		}
	})
}

// A connect that comes while the grant is being signed must not reach the target before the grant.
func TestConnectWhileGrantIsSigned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sign := make(chan struct{})
		r := newRelay(t, "relay-a", func(c *Config) {
			c.Sign = func(payload []byte) ([]byte, error) { <-sign; return keySign("relay-a")(payload) }
		})
		s := open(t, r, PathReserve, "203.0.113.5:1")
		go s.Conn.Write(firstReserve("ta"))
		synctest.Wait()
		if n := r.Stats().Reservations; n != 1 {
			t.Fatal(n)
		}
		if _, err := connect(r, "ta", "198.51.100.5:1"); CodeOf(err) != CodeNotReachable {
			t.Fatal(err)
		}
		close(sign)
		line, err := s.line(MaxLine)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := parseSigned(line, "reserved", "public", "relay-a"); err != nil {
			t.Fatalf("first line is no grant: %q", line)
		}
		synctest.Wait()
		go connect(r, "ta", "198.51.100.5:1")
		if line, err := s.line(MaxLine); err != nil {
			t.Fatal(err)
		} else if _, err := parse(line, "pending", "circuit"); err != nil {
			t.Fatalf("no circuit after the grant: %q", line)
		}
	})
}

func TestRenewalHasALimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var signed, checked atomic.Int32
		r := newRelay(t, "relay-a", func(c *Config) {
			c.Sign = func(payload []byte) ([]byte, error) { signed.Add(1); return keySign("relay-a")(payload) }
			c.Verify = func(id string, payload, signature, evidence []byte) error {
				checked.Add(1)
				if string(evidence) != "evidence" {
					t.Errorf("evidence %q", evidence)
				}
				return keyVerify(id, payload, signature, evidence)
			}
		})
		s := mustHold(t, r, "ta", "203.0.113.7:1")
		if _, err := s.next(time.Now().Add(RenewMin / 2)); err != errDue {
			t.Fatal(err)
		}
		// At the earliest moment, and with a line at its limit.
		line := reserveLine("ta", GrantExpiry(time.Now()))
		line = append(bytes.TrimRight(line, "\n"), bytes.Repeat([]byte(" "), MaxLine-len(line))...)
		if got := say(t, s, append(line, '\n')); refusal([]byte(got)) != nil {
			t.Fatal("renewal after RenewMin/2: ", got)
		}
		if _, err := s.next(time.Now().Add(RenewMin/2 - time.Second)); err != errDue {
			t.Fatal(err)
		}
		if got := say(t, s, reserveLine("ta", GrantExpiry(time.Now()))); got != CodeBusy {
			t.Fatal("renewal before: ", got)
		}
		synctest.Wait()
		if signed.Load() != 2 || checked.Load() != 2 {
			t.Fatal("signatures and checks: ", signed.Load(), checked.Load())
		}
		if n := r.Stats().Reservations; n != 0 {
			t.Fatal("the stream did not end")
		}
	})
}

func TestControlStreamLimits(t *testing.T) {
	for name, tc := range map[string]struct {
		send string
		want string
	}{
		"line without an end": {strings.Repeat("a", 2*MaxLine), CodeTooLarge},
		"other target":        {"", CodeNotWanted},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRelay(t, "relay-a", nil)
				s := mustHold(t, r, "ta", "203.0.113.7:1")
				if _, err := s.next(time.Now().Add(RenewMin)); err != errDue {
					t.Fatal(err)
				}
				if tc.send == "" {
					tc.send = string(reserveLine("tb", GrantExpiry(time.Now())))
				}
				if got := say(t, s, []byte(tc.send)); got != tc.want {
					t.Fatal(got)
				}
				synctest.Wait()
				if n := r.Stats().Reservations; n != 0 {
					t.Fatal(n)
				}
			})
		})
	}
}

func TestControlBytesInAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		s := mustHold(t, r, "ta", "203.0.113.7:1")
		empty := bytes.Repeat([]byte("\n"), ControlBytes/2+1)
		if _, err := s.Conn.Write(empty); err != nil {
			t.Fatal(err)
		}
		if _, err := s.next(time.Now().Add(61 * time.Second)); err != errDue {
			t.Fatal(err)
		}
		_ = s.SetDeadline(time.Time{})
		if _, err := s.Conn.Write(empty); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if n := r.Stats().Reservations; n != 1 {
			t.Fatal("ended although both parts lie in different minutes")
		}
		if got := say(t, s, empty); got != CodeBusy {
			t.Fatal(got)
		}
		synctest.Wait()
		if n := r.Stats().Reservations; n != 0 {
			t.Fatal(n)
		}
	})
}

func TestSilenceAndKeepalive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		s := mustHold(t, r, "ta", "203.0.113.7:1")
		var got atomic.Int32
		go func() {
			one := make([]byte, 1)
			for {
				if _, err := s.Conn.Read(one); err != nil {
					return
				}
				got.Add(1)
			}
		}()
		for _, step := range []struct {
			wait         time.Duration
			lines        int32
			reservations int
		}{{19 * time.Second, 0, 1}, {time.Second, 1, 1}, {20 * time.Second, 2, 1}, {4 * time.Second, 2, 1}, {time.Second, 2, 0}} {
			synctest.Sleep(step.wait)
			if got.Load() != step.lines || r.Stats().Reservations != step.reservations {
				t.Fatal(step, got.Load(), r.Stats())
			}
		}
	})
}

// A peer that reads nothing blocks the empty line of the relay, and the reservation still ends in time.
func TestStalledPeerEndsInTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		if _, code := holdOn(t, tight(r, "203.0.113.63:1"), "ta"); code != "" {
			t.Fatal(code)
		}
		synctest.Sleep(SilenceFor)
		if n := r.Stats().Reservations; n != 0 {
			t.Fatal(n)
		}
	})
}

func TestReservationEndsAtItsExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		s := open(t, r, PathReserve, "203.0.113.20:1")
		expires := time.Now().Add(ReservationLife)
		if got := say(t, s, append(reserveLine("ta", expires), '\n')); refusal([]byte(got)) != nil {
			t.Fatal(got)
		}
		s.control(0)
		if _, err := s.next(expires.Add(-time.Second)); err != errDue {
			t.Fatal(err)
		}
		synctest.Wait()
		if n := r.Stats().Reservations; n != 1 {
			t.Fatal("ended early")
		}
		synctest.Sleep(time.Second)
		if n := r.Stats().Reservations; n != 0 {
			t.Fatal("still there")
		}
		// Also when the entry has not gone yet.
		r.mu.Lock()
		r.reservations["tb"] = &reservation{s: s, until: time.Now(), ready: true}
		r.mu.Unlock()
		if _, err := connect(r, "tb", "198.51.100.20:1"); CodeOf(err) != CodeNotReachable {
			t.Fatal(err)
		}
	})
}

// shifted is a wall clock that is wrong by a duration.
type shifted struct {
	machine
	by *atomic.Int64
}

func (s shifted) Now() time.Time { return time.Now().Add(time.Duration(s.by.Load())) }

// The length of a reservation is measured with the clock that only runs forward.
func TestWallClockJump(t *testing.T) {
	for _, jump := range []time.Duration{time.Hour, -time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			var by atomic.Int64
			r := newRelay(t, "relay-a", func(c *Config) { c.Clock = shifted{by: &by} })
			s := mustHold(t, r, "ta", "203.0.113.68:1")
			by.Store(int64(jump))
			life := ReservationLife - 300*time.Second
			if _, err := s.next(time.Now().Add(life - time.Second)); err != errDue {
				t.Fatal(jump, err)
			}
			synctest.Wait()
			if n := r.Stats().Reservations; n != 1 {
				t.Fatal(jump, " ended early")
			}
			synctest.Sleep(time.Second)
			if n := r.Stats().Reservations; n != 0 {
				t.Fatal(jump, " still there")
			}
		})
	}
}

func TestLogOmitsIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log events
		r := newRelay(t, "relay-secret", func(c *Config) { c.Mesh, c.Log = "mesh-secret", log.add })
		tg := newTarget(t, "target-secret", []Candidate{candidate(r, 1, "203.0.113.50:1")}, func(c *TargetConfig) { c.Mesh = "mesh-secret" })
		call := func(target string) (net.Conn, error) {
			return ConnectAt(context.Background(), connTo(r, "198.51.100.50:1"), "mesh-secret", target, "")
		}
		c, err := call("target-secret")
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if _, err := call("unknown-secret"); CodeOf(err) != CodeNotReachable {
			t.Fatal(err)
		}
		tg.SwitchOff()
		synctest.Wait()
		for _, action := range []string{"reserve", "circuit", "refuse", "release"} {
			if log.count(action) != 1 {
				t.Error("events ", action, ": ", log.count(action))
			}
		}
		if text := fmt.Sprintf("%+v", log.list); strings.Contains(text, "secret") || strings.Contains(text, "198.") || strings.Contains(text, "203.") {
			t.Fatal(text)
		}
	})
}

// The goodbye of TLS waits up to 5 s for each silent peer. SwitchOff does not.
func TestSwitchOffDoesNotWaitForSilentPeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		cert := leaf(t)
		var ends []*stream
		for range 3 {
			c, conn := net.Pipe()
			server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true})
			go serve(r, server, "203.0.113.74:1", false)
			client := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
			s := newStream(client, machine{})
			if err := s.upgrade(PathReserve); err != nil {
				t.Fatal(err)
			}
			// It stalls in the middle of a line.
			if _, err := io.WriteString(client, `{"op":`); err != nil {
				t.Fatal(err)
			}
			ends = append(ends, s)
		}
		synctest.Wait()
		begin := time.Now()
		r.SwitchOff()
		for _, s := range ends {
			if _, err := s.line(MaxLine); err == nil {
				t.Fatal("still open")
			}
		}
		if waited := time.Since(begin); waited != 0 {
			t.Fatal("waited ", waited)
		}
		synctest.Wait()
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.conns) != 0 {
			t.Fatal(len(r.conns))
		}
	})
}

func TestUsedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		tg := newTarget(t, "ta", nil, nil)
		tg.SwitchOff()
		r.SwitchOff()
		if r.SwitchOn(r.cfg) == nil || tg.SwitchOn(tg.cfg) == nil {
			t.Fatal("switched on again")
		}
	})
}

func TestCodes(t *testing.T) {
	if !slices.Contains(codes, CodeBusy) || CodeOf(refusal([]byte(CodeBusy))) != CodeBusy || refusal([]byte("ANYTHING")) != nil {
		t.Fatal("codes")
	}
	if CodeOf(withCode(&Error{CodeBusy}, CodeSignature)) != CodeBusy || CodeOf(withCode(io.EOF, CodeSignature)) != CodeSignature {
		t.Fatal("withCode")
	}
}
