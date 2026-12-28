package node

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// sink collects the events of one node.
type sink struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *sink) Write(b []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(b) }
func (s *sink) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// TestMain starts the fast clocks of the tests now, so that they are never years ahead.
func TestMain(m *testing.M) {
	Epoch = time.Now().UTC().Truncate(time.Second)
	os.Exit(m.Run())
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

type running struct {
	*Node
	cfg Config
	log *sink
	end chan struct{}
}

func start(t *testing.T, cfg Config) *running {
	t.Helper()
	r := &running{log: &sink{}, end: make(chan struct{})}
	cfg.Out = r.log
	n, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.Node, r.cfg = n, cfg
	go func() { defer close(r.end); _ = n.Run() }()
	return r
}

// kill stops a node as a power cut does: nothing is stored on the way out.
func (r *running) kill() {
	r.Node.stop()
	_ = r.server.http.Close()
	<-r.end
}

func folder(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "wn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func config(t *testing.T, i int, peers ...string) Config {
	seed := sha3.SumSHAKE256(fmt.Appendf(nil, "%s %d", t.Name(), i), 32)
	return Config{Name: fmt.Sprintf("n%03d", i), Mesh: "wwapmesh-test", Dir: folder(t), Listen: freePort(t), Suite: "ml-dsa-65", Seed: seed,
		Peers: peers, Speed: 20, Rate: 1000, Hedge: 200, Intake: "near"}
}

func eventually(t *testing.T, what string, within time.Duration, ok func() bool) {
	t.Helper()
	end := time.Now().Add(within)
	for !ok() {
		if time.Now().After(end) {
			t.Fatalf("after %v: %s", within, what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func finds(n *running, name string) found {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return n.search(ctx, name, "", false, true)
}

// TestFourNodes starts four nodes of which each knows only one address, and expects
// that everybody finds everybody, also after one of them moved or lost its folder.
func TestFourNodes(t *testing.T) { fourNodes(t, func(c *Config) { c.Intake = "record" }) }

// The same with all the rules that -final stands for.
func TestFourNodesFinal(t *testing.T) {
	fourNodes(t, func(c *Config) { c.Intake, c.Final = "", true })
}

// The same by the letter of the Mesh text, which gives the first node no way to
// learn a node that only asks it (finding of 23 December).
func TestFourNodesByTheLetter(t *testing.T) { fourNodes(t, func(c *Config) {}) }

func fourNodes(t *testing.T, rules func(*Config)) {
	var all []*running
	first := ""
	for i := 1; i <= 4; i++ {
		var c Config
		if first == "" {
			c = config(t, i)
			first = c.Listen
		} else {
			c = config(t, i, first)
		}
		rules(&c)
		all = append(all, start(t, c))
		if i == 1 {
			time.Sleep(300 * time.Millisecond)
		}
	}
	defer func() {
		for _, r := range all {
			r.kill()
			withinTheLimit(t, r.log)
			if t.Failed() {
				t.Logf("%s\n%s", r.cfg.Name, r.log)
			}
		}
	}()
	everybody := func() bool {
		for _, a := range all {
			for _, b := range all {
				if a != b && !finds(a, b.cfg.Name).Reached {
					return false
				}
			}
		}
		return true
	}
	eventually(t, "everybody finds everybody", 25*time.Second, everybody)

	// A search can succeed through a record before the first node has
	// proved the address. Stopping a peer during that proof can put its
	// next attempt 600 mesh seconds away (30 seconds at this test speed).
	record := all[0].rules.record
	allContacts := func() bool {
		all[0].mu.Lock()
		defer all[0].mu.Unlock()
		return len(all[0].table.Contacts()) == len(all)-1
	}
	if record {
		eventually(t, "the first node proves all other addresses", 20*time.Second, allContacts)
	}

	time.Sleep(2500 * time.Millisecond) // a change of the contacts is stored within a second
	for _, r := range all {
		r.mu.Lock()
		t.Logf("%s knows %d contacts", r.cfg.Name, len(r.table.Contacts()))
		r.mu.Unlock()
	}

	// A restart with the own folder: same identity, and remembered contacts.
	id := all[1].self.ID
	all[1].kill()
	c := all[1].cfg
	c.Peers = nil
	all[1] = start(t, c)
	if all[1].self.ID != id {
		t.Fatal("another identity after a restart")
	}
	begin := time.Now()
	eventually(t, "the restarted node finds the others without any start address", 15*time.Second, func() bool { return finds(all[1], "n003").Reached })
	t.Logf("found again %v after the restart", time.Since(begin).Round(time.Millisecond))
	eventually(t, "the others find the restarted node", 15*time.Second, func() bool { return finds(all[3], "n002").Reached })

	if record {
		eventually(t, "the first node knows all others after restart", 20*time.Second, allContacts)
	}
	b, err := json.Marshal(all[0].status())
	if !record { // finding: by the letter of the text the first node never gets a contact
		all[0].mu.Lock()
		defer all[0].mu.Unlock()
		if k := len(all[0].table.Contacts()); k != 0 {
			t.Fatalf("the first node has %d contacts now: has the Mesh text changed?", k)
		}
		return
	}
	if err != nil || !strings.Contains(string(b), `"n004"`) {
		t.Fatalf("status: %v %s", err, b)
	}
}

// TestCarriedPack brings two nodes together that have no address of each other.
func TestCarriedPack(t *testing.T) {
	a, b := start(t, config(t, 1)), start(t, config(t, 2))
	defer a.kill()
	defer b.kill()
	eventually(t, "own records", 10*time.Second, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return len(a.records) == 2 })
	pack, err := a.pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.takePack(pack); err != nil {
		t.Fatal(err)
	}
	if f := finds(b, "n001"); !f.Reached || f.Via != "store" {
		t.Fatalf("%+v\n%s", f, b.log)
	}
	eventually(t, "the other side learns the way back", 20*time.Second, func() bool { return finds(a, "n002").Reached })
	if _, err := filepath.Glob(b.cfg.Dir); err != nil {
		t.Fatal(err)
	}
}
