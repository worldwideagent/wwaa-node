package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// A start more than a day after the stored instant: the operator is told and nothing is signed. This ends as soon as a live
// contact has the same time (MSH-031).
func TestAStartAfterALongPause(t *testing.T) {
	t.Parallel()
	later := func(c Config) Config { // its clock is two days ahead of the one of this computer
		c.ClockFile = filepath.Join(c.Dir, "clock")
		if err := os.WriteFile(c.ClockFile, []byte("offset 172800000"), 0o600); err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := config(t, 1)
	first.Speed, first.Final = 1, true
	a := start(t, first)
	eventually(t, "its own records", 5*time.Second, func() bool { return len(events(a.log, "renewed")) > 0 })
	a.save()
	a.kill()

	alone := start(t, later(a.cfg))
	eventually(t, "the operator is told", 5*time.Second, func() bool { return strings.Contains(alone.log.String(), mesh.ClockAhead) })
	time.Sleep(1500 * time.Millisecond)
	if n := len(events(alone.log, "renewed")); n != 0 || alone.status()["clock"] != mesh.ClockAhead {
		t.Fatalf("%d signatures, clock %v", n, alone.status()["clock"])
	}
	told := 0
	for _, e := range events(alone.log, "error") {
		if e["code"] == mesh.ClockAhead {
			told++
		}
	}
	if told != 1 {
		t.Fatalf("the operator was told %d times\n%s", told, alone.log)
	}
	alone.save()
	alone.kill()

	other := config(t, 2)
	other.Speed, other.Final = 1, true
	b := start(t, later(other))
	defer b.kill()
	c := alone.cfg
	c.Peers = []string{b.cfg.Listen}
	r := start(t, c)
	defer r.kill()
	eventually(t, "a contact agrees", 60*time.Second, func() bool { return r.status()["clock"] == "" })
	if contacts(r) != 1 {
		t.Fatalf("%d contacts", contacts(r))
	}
}
