package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func most(n int64) int64 { return n - 1 }

func failing(id string, n int, dials *atomic.Int32, err error) Candidate {
	return played(id, n, func(context.Context) (net.Conn, func(), error) {
		dials.Add(1)
		return nil, nil, err
	})
}

func TestTwoRelaysAndAReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r1, r2, r3 := newRelay(t, "r1", nil), newRelay(t, "r2", nil), newRelay(t, "r3", nil)
		var log events
		var changes atomic.Int32
		tg := newTarget(t, "ta", []Candidate{candidate(r1, 1, "203.0.113.80:1"), candidate(r2, 2, "203.0.113.80:1"), candidate(r3, 3, "203.0.113.80:1")},
			func(c *TargetConfig) { c.Log, c.OnChange = log.add, func() { changes.Add(1) } })
		if got := at(tg); !slices.Equal(got, []string{"r1", "r2"}) || changes.Load() != 2 {
			t.Fatal(got, changes.Load())
		}
		begin := time.Now()
		r1.SwitchOff()
		synctest.Wait()
		if got := at(tg); !slices.Equal(got, []string{"r2", "r3"}) || time.Since(begin) != 0 {
			t.Fatal(got, time.Since(begin))
		}
		if log.count("reserved") != 3 || log.count("ended") != 1 || changes.Load() != 4 {
			t.Fatal(log.list, changes.Load())
		}
		echo(t, mustConnect(t, r3, "ta", "198.51.100.1:1"), "ping")
	})
}

// A relay that ended is not asked first again, also when it now takes connections and stays silent.
func TestReplacementDoesNotWaitForTheDeadRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r1, r2, r3 := newRelay(t, "r1", nil), newRelay(t, "r2", nil), newRelay(t, "r3", nil)
		var dead atomic.Bool
		c1 := candidate(r1, 1, "203.0.113.62:1")
		dial := c1.Dial
		c1.Dial = func(ctx context.Context) (net.Conn, func(), error) {
			if dead.Load() {
				<-ctx.Done()
				return nil, nil, ctx.Err()
			}
			return dial(ctx)
		}
		tg := newTarget(t, "ta", []Candidate{c1, candidate(r2, 2, "203.0.113.62:1"), candidate(r3, 3, "203.0.113.62:1")},
			func(c *TargetConfig) { c.Pick = func(int64) int64 { return 0 } })
		dead.Store(true)
		r1.SwitchOff()
		synctest.Wait()
		if got := at(tg); !slices.Equal(got, []string{"r2", "r3"}) {
			t.Fatal(got)
		}
	})
}

func TestRelaysInDifferentGroups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r1, r2, r3 := newRelay(t, "r1", nil), newRelay(t, "r2", nil), newRelay(t, "r3", nil)
		again := candidate(r1, 4, "203.0.113.41:1") // r1 at another address
		tg := newTarget(t, "ta", []Candidate{candidate(r1, 1, "203.0.113.41:1"), candidate(r2, 1, "203.0.113.41:1"), again, candidate(r3, 3, "203.0.113.41:1")}, nil)
		if got := at(tg); !slices.Equal(got, []string{"r1", "r3"}) || r2.Stats().Reservations != 0 {
			t.Fatal(got, r2.Stats())
		}
	})
}

func TestStartAndStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRelay(t, "relay-a", nil)
		for i := range 20 {
			tg := newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.60:1")}, nil)
			if i%2 == 0 {
				synctest.Sleep(time.Millisecond)
			}
			tg.SwitchOff()
		}
		// A dial that hangs ends too.
		hangs := played("relay-b", 2, func(ctx context.Context) (net.Conn, func(), error) { <-ctx.Done(); return nil, nil, ctx.Err() })
		var changes atomic.Int32
		newTarget(t, "tb", []Candidate{hangs}, func(c *TargetConfig) { c.OnChange = func() { changes.Add(1) } }).SwitchOff()
		synctest.Wait()
		if r.Stats().Reservations != 0 || changes.Load() != 0 {
			t.Fatal(r.Stats(), changes.Load())
		}
	})
}

// When the node stops, Start refuses. Nothing is left open then, and a slot that was taken comes back.
func TestStartRefuses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		if err := new(Target).SwitchOn(TargetConfig{Clock: machine{}, Start: func(func()) bool { return false }}); err == nil {
			t.Fatal("no error")
		}
		r := newRelay(t, "relay-a", nil)
		var closing atomic.Bool
		newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.5:1")}, func(c *TargetConfig) {
			c.Start = func(f func()) bool {
				if closing.Load() {
					return false
				}
				go f()
				return true
			}
		})
		closing.Store(true)
		for range MaxCircuitsPerTarget + 1 {
			if _, err := connect(r, "ta", "198.51.100.1:1"); CodeOf(err) != CodeNotReachable {
				t.Fatal(err)
			}
		}
		closing.Store(false)
		echo(t, mustConnect(t, r, "ta", "198.51.100.1:1"), "ping")
	})
}

func TestRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log events
		var relayLog events
		r := newRelay(t, "relay-a", func(c *Config) {
			c.Log = relayLog.add
			c.Verify = func(id string, payload, signature, evidence []byte) error {
				if id != "ta" || string(evidence) != "evidence of ta" {
					t.Errorf("evidence of %s: %q", id, evidence)
				}
				return keyVerify(id, payload, signature, evidence)
			}
		})
		tg := newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.11:1")}, func(c *TargetConfig) { c.Log = log.add })
		begin := time.Now()
		synctest.Sleep(5 * ReservationLife)
		got := tg.Reservations()
		if len(got) != 1 || r.Stats().Reservations != 1 || !got[0].Until.After(time.Now().Add(ReservationLife-300*time.Second-RenewMax-time.Second)) {
			t.Fatal(got, r.Stats())
		}
		if n := relayLog.count("refresh"); n < int(time.Since(begin)/RenewMax) || n > int(time.Since(begin)/RenewMin) {
			t.Fatal("renewals: ", n)
		}
		if relayLog.count("reserve") != 1 || relayLog.count("release") != 0 || log.count("reserved") != 1 || log.count("ended") != 0 {
			t.Fatal(relayLog.list, log.list)
		}
	})
}

// The clocks of the target and the relay may differ by 300 s in both directions.
func TestClocksThatDiffer(t *testing.T) {
	for _, by := range []time.Duration{2 * time.Second, 299 * time.Second, -299 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			var ahead atomic.Int64
			ahead.Store(int64(by))
			r := newRelay(t, "relay-a", nil)
			var log events
			tg := newTarget(t, "ta", []Candidate{candidate(r, 1, "203.0.113.11:1")}, func(c *TargetConfig) {
				c.Clock, c.Pick, c.Log = shifted{by: &ahead}, most, log.add
			})
			synctest.Sleep(3 * ReservationLife)
			if len(tg.Reservations()) != 1 || log.count("reserved") != 1 || log.count("ended")+log.count("refused") != 0 {
				t.Fatal(by, log.list)
			}
		})
	}
}

func TestTargetChecksTheGrant(t *testing.T) {
	answer := func(change func(*message)) func(string, *stream) {
		return func(_ string, s *stream) {
			line, _ := s.line(MaxLine)
			_, _ = s.line(MaxEvidence)
			_, expires, _, err := parseSigned(line, "reserve", "public", "relay-a")
			if err != nil {
				return
			}
			body, _ := signedLine("reserved", "public", "relay-a", "ta", expires, keySign("relay-a"))
			fields, _ := parse(body, "reserved", "mesh", "relay", "target", "expires_at", "signature")
			m := message{"reserved", fields["mesh"], fields["relay"], fields["target"], fields["expires_at"], fields["signature"], ""}
			change(&m)
			_, _ = s.Conn.Write(m.line())
			_, _ = io.Copy(io.Discard, s)
		}
	}
	text := func(line string) func(string, *stream) {
		return func(_ string, s *stream) {
			_, _ = s.line(MaxLine)
			_, _ = s.line(MaxEvidence)
			_, _ = io.WriteString(s.Conn, line)
		}
	}
	for name, tc := range map[string]struct {
		play func(string, *stream)
		want string
	}{
		"good":      {answer(func(*message) {}), ""},
		"signature": {answer(func(m *message) { m.Signature = "Zm9yZ2Vk" }), CodeSignature},
		"target":    {answer(func(m *message) { m.Target = "tb" }), CodeMalformed},
		"relay":     {answer(func(m *message) { m.Relay = "relay-b" }), CodeNotWanted},
		"end":       {answer(func(m *message) { m.ExpiresAt = "2030-01-01T00:00:00Z" }), CodeMalformed},
		"code":      {text(CodeBusy + "\n"), CodeBusy},
		"text":      {text("SOMETHING ELSE\n"), CodeMalformed},
		"nothing":   {text(""), CodeNotReachable},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var log events
				var changes atomic.Int32
				tg := newTarget(t, "ta", []Candidate{playedBy("relay-a", 1, tc.play)}, func(c *TargetConfig) {
					c.Pick, c.Log, c.OnChange = most, log.add, func() { changes.Add(1) }
				})
				if tc.want == "" {
					if len(tg.Reservations()) != 1 || changes.Load() != 1 {
						t.Fatal(tg.Reservations(), changes.Load())
					}
					return
				}
				// The code of a refusal goes to the log, and nothing is published.
				if want := (Event{Action: "refused", Code: tc.want, Relay: "https://198.1.0.1/r"}); len(log.list) != 1 || log.list[0] != want {
					t.Fatalf("log %+v, want %+v", log.list, want)
				}
				if len(tg.Reservations()) != 0 || changes.Load() != 0 {
					t.Fatal(tg.Reservations(), changes.Load())
				}
			})
		})
	}
}

// The relay cannot make a reservation longer than the target asked for.
func TestGrantThatNobodyAskedFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		push := make(chan struct{})
		var log events
		tg := newTarget(t, "ta", []Candidate{playedBy("relay-a", 1, func(_ string, s *stream) {
			grant(s, "relay-a")
			<-push
			body, _ := signedLine("reserved", "public", "relay-a", "ta", time.Now().Add(10*365*24*time.Hour), keySign("relay-a"))
			_, _ = s.Conn.Write(body)
			_, _ = io.Copy(io.Discard, s)
		})}, func(c *TargetConfig) { c.Log, c.Pick = log.add, most })
		if len(tg.Reservations()) != 1 {
			t.Fatal(log.list)
		}
		close(push)
		synctest.Wait()
		if len(tg.Reservations()) != 0 || log.count("ended") != 1 || log.list[1].Code != CodeMalformed {
			t.Fatal(tg.Reservations(), log.list)
		}
	})
}

func TestTargetKeepaliveAndSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		var lines []string
		tg := newTarget(t, "ta", []Candidate{playedBy("relay-a", 1, func(_ string, s *stream) {
			grant(s, "relay-a")
			for {
				line, err := s.line(MaxLine)
				if err != nil {
					return
				}
				lines = append(lines, fmt.Sprintf("%q at %s", line, time.Since(begin)))
			}
		})}, func(c *TargetConfig) { c.Pick = most })
		synctest.Sleep(SilenceFor - time.Second)
		if got := strings.Join(lines, ", "); got != `"" at 20s, "" at 40s` {
			t.Fatal(got)
		}
		if len(tg.Reservations()) != 1 {
			t.Fatal("ended early")
		}
		synctest.Sleep(time.Second)
		if len(tg.Reservations()) != 0 {
			t.Fatal("a silent relay stayed")
		}
	})
}

func TestWaitsAfterFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		var dials atomic.Int32
		list := []Candidate{failing("relay-a", 1, &dials, errors.New("no answer"))}
		var asked atomic.Int32
		var gone atomic.Bool
		tg := newTarget(t, "ta", nil, func(c *TargetConfig) {
			c.Pick, c.Candidates = most, func() []Candidate {
				asked.Add(1)
				if gone.Load() {
					return nil
				}
				return list
			}
		})
		// 30 s, then 60 s, 120 s and so on, up to 3,600 s.
		for _, step := range []struct {
			at    time.Duration
			dials int32
		}{{0, 1}, {29 * time.Second, 1}, {30 * time.Second, 2}, {89 * time.Second, 2}, {90 * time.Second, 3}, {209 * time.Second, 3}, {210 * time.Second, 4}} {
			synctest.Sleep(step.at - time.Since(begin))
			if dials.Load() != step.dials {
				t.Fatal("after ", step.at, ": ", dials.Load())
			}
		}
		// The return of the network ends the waits.
		tg.NetworkReturned()
		synctest.Wait()
		if dials.Load() != 5 {
			t.Fatal(dials.Load())
		}
		if f := tg.failed["https://198.1.0.1/r"]; f.count != 1 {
			t.Fatal(f)
		}
		for range 20 {
			tg.mu.Lock()
			tg.failLocked("x", io.EOF)
			tg.mu.Unlock()
		}
		if wait := time.Until(tg.failed["x"].next); wait != RetryMax {
			t.Fatal(wait)
		}
		// What is no candidate any more is forgotten.
		gone.Store(true)
		before := asked.Load()
		synctest.Sleep(5 * time.Minute)
		if len(tg.failed) != 0 {
			t.Fatal(tg.failed)
		}
		if n := asked.Load() - before; n != 10 {
			t.Fatal("candidates read in 5 minutes: ", n)
		}
	})
}

func TestNotTriedIsNoFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		var log events
		tg := newTarget(t, "ta", []Candidate{failing("relay-a", 1, &dials, fmt.Errorf("limit: %w", ErrNotTried))},
			func(c *TargetConfig) { c.Log = log.add })
		synctest.Sleep(5 * time.Minute)
		if f := tg.failed["https://198.1.0.1/r"]; f.count != 0 || dials.Load() != 11 || len(log.list) != 0 {
			t.Fatal(f, dials.Load(), log.list)
		}
	})
}

// A relay that grants and then ends the connection keeps its failures. The first renewal clears them.
func TestFailuresLastUntilARenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const address = "https://198.1.0.1/r"
		r := newRelay(t, "relay-a", nil)
		good := candidate(r, 1, "203.0.113.5:1")
		ends := playedBy("relay-a", 1, func(_ string, s *stream) { grant(s, "relay-a") })
		var dials atomic.Int32
		c := played("relay-a", 1, func(ctx context.Context) (net.Conn, func(), error) {
			if dials.Add(1) <= 3 {
				return ends.Dial(ctx)
			}
			return good.Dial(ctx)
		})
		tg := newTarget(t, "ta", []Candidate{c}, func(c *TargetConfig) { c.Pick = most })
		count := func() int {
			tg.mu.Lock()
			defer tg.mu.Unlock()
			return tg.failed[address].count
		}
		for i, wait := range []time.Duration{0, 30 * time.Second, 60 * time.Second} {
			synctest.Sleep(wait)
			if count() != i+1 {
				t.Fatal(i, count())
			}
		}
		synctest.Sleep(120 * time.Second)
		if len(tg.Reservations()) != 1 || count() != 3 {
			t.Fatal("after the grant: ", tg.Reservations(), count())
		}
		synctest.Sleep(RenewMax)
		if len(tg.Reservations()) != 1 || count() != 0 {
			t.Fatal("after the renewal: ", tg.Reservations(), count())
		}
	})
}

// hostile grants a reservation and then announces 100 circuits at once. It keeps their connections open, or closes them.
func hostile(n int, keeps bool) Candidate {
	return playedBy("hostile", n, func(path string, s *stream) {
		if !strings.HasSuffix(path, PathReserve) {
			if keeps {
				_ = s.SetReadDeadline(time.Now().Add(time.Hour))
				_, _ = io.Copy(io.Discard, s)
			}
			return
		}
		grant(s, "hostile")
		for i := range 100 {
			_, _ = s.Conn.Write(message{Op: "pending", Circuit: fmt.Sprintf("%032x", i)}.line())
		}
		s.control(0)
		for {
			if _, err := s.next(time.Now().Add(time.Hour)); err != nil && err != errDue {
				return
			}
		}
	})
}

// Each relay has 16 circuits, also one that does not keep the limits itself. They end after 120 s.
func TestTargetLimitsItsCircuits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		honest := newRelay(t, "honest", nil)
		var open atomic.Int32
		tg := newTarget(t, "ta", []Candidate{hostile(1, true), candidate(honest, 2, "203.0.113.5:1")}, func(c *TargetConfig) {
			c.OnCircuit = func(conn net.Conn) {
				open.Add(1)
				_, _ = io.Copy(io.Discard, conn)
				open.Add(-1)
			}
		})
		if got := at(tg); len(got) != 2 || open.Load() != MaxCircuitsPerTarget {
			t.Fatal(got, open.Load())
		}
		// The other relay has places of its own.
		mustConnect(t, honest, "ta", "198.51.100.1:1")
		synctest.Wait()
		if n := open.Load(); n != MaxCircuitsPerTarget+1 {
			t.Fatal(n)
		}
		synctest.Sleep(CircuitFor)
		if n := open.Load(); n != MaxCircuitsPerTarget+1 {
			t.Fatal("ended at the limit and not after it: ", n)
		}
		synctest.Sleep(1)
		if n := open.Load(); n != 0 {
			t.Fatal(n)
		}
	})
}

func TestSwitchOffEndsCircuits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var open atomic.Int32
		tg := newTarget(t, "ta", []Candidate{hostile(1, true)}, func(c *TargetConfig) {
			c.OnCircuit = func(conn net.Conn) {
				open.Add(1)
				_, _ = io.Copy(io.Discard, conn)
				open.Add(-1)
			}
		})
		if n := open.Load(); n != MaxCircuitsPerTarget {
			t.Fatal(n)
		}
		tg.SwitchOff()
		synctest.Wait()
		if n := open.Load(); n != 0 {
			t.Fatal(n)
		}
	})
}

// One relay holds at most two of the places for connection attempts, and each place comes back once.
func TestDialsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := hostile(1, false)
		var dials, now, peak, proved atomic.Int32
		c := played("hostile", 1, func(ctx context.Context) (net.Conn, func(), error) {
			if dials.Add(1) > 1 {
				if n := now.Add(1); n > peak.Load() {
					peak.Store(n)
				}
				defer now.Add(-1)
				time.Sleep(2 * time.Second)
			}
			conn, _, err := relay.Dial(ctx)
			return conn, func() { proved.Add(1) }, err
		})
		newTarget(t, "ta", []Candidate{c}, func(c *TargetConfig) { c.Pick = most })
		synctest.Sleep(AcceptWithin + 3*time.Second)
		if peak.Load() != dialsAtOnce || now.Load() != 0 {
			t.Fatal("at once: ", peak.Load(), now.Load())
		}
		// Two at a time, for 2 s each: the others give up after 10 s.
		if n := dials.Load(); n < 9 || n > 13 {
			t.Fatal("dials: ", n)
		}
		if proved.Load() != dials.Load() {
			t.Fatal("places given back: ", proved.Load(), " of ", dials.Load())
		}
	})
}
