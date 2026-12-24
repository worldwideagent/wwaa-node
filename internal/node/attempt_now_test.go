package node

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

func openTestNode(t *testing.T, final bool) *Node {
	t.Helper()
	c := Config{
		Name:   "n001",
		Mesh:   "public",
		Dir:    t.TempDir(),
		Listen: "127.0.0.1:18443",
		Suite:  "ml-dsa-65",
		Seed:   []byte("attempts"),
		Final:  final,
		Speed:  1,
		Out:    &sink{},
	}
	n, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	close(n.ready)
	t.Cleanup(func() { _ = n.hold.Close() })
	return n
}

func TestNodeHostAttemptsFinalSwitch(t *testing.T) {
	ctx := context.Background()

	t.Run("final on", func(t *testing.T) {
		n := openTestNode(t, true)
		a1 := mesh.Address{Binding: "https", Address: "https://198.51.100.7:8443/a"}
		a2 := mesh.Address{Binding: "https", Address: "https://198.51.100.7:8443/b"}
		a3 := mesh.Address{Binding: "https", Address: "https://198.51.100.7:8443/c"}
		a4 := mesh.Address{Binding: "https", Address: "https://198.51.100.7:8443/d"}
		a5 := mesh.Address{Binding: "https", Address: "https://198.51.100.7:8443/e"}

		// Four open at once at the same host, without serializing on trying[host].
		var atts []tryAttempt
		for i, a := range []mesh.Address{a1, a2, a3, a4} {
			_, att, ok := n.mayTry(ctx, a, fmt.Sprintf("id%d", i), false)
			if !ok {
				t.Fatalf("open %d refused", i+1)
			}
			atts = append(atts, att)
		}
		if _, _, ok := n.mayTry(ctx, a5, "id4", false); ok {
			t.Fatal("5th open attempt at once allowed")
		}
		// Closing one as failed frees an open slot; 5th succeeds, 6th hits host 24h cap of 5.
		n.tried(atts[0])
		_, att5, ok := n.mayTry(ctx, a5, "id4", false)
		if !ok {
			t.Fatal("5th attempt after one failed was refused")
		}
		n.tried(att5)
		a6 := mesh.Address{Binding: "https", Address: "https://198.51.100.7:8443/f"}
		if _, _, ok := n.mayTry(ctx, a6, "id5", false); ok {
			t.Fatal("6th attempt exceeded host cap of 5")
		}
		// Proving att[1] frees its open slot, removes it from failed count, and raises cap to 8.
		n.answered(atts[1], "id1")
		// Another proof of id1 at a2 must leave id0's failure at a1 intact.
		_, attAgain, ok := n.mayTry(ctx, a2, "id1", false)
		if !ok {
			t.Fatal("proved node id1 blocked at its proved address")
		}
		n.answered(attAgain, "id1")
		if _, _, ok := n.mayTry(ctx, a1, "other", false); ok {
			t.Fatal("a1 spacing erased by proof of id1 at a2")
		}
		// Now a6 may open (limit is 8, used is 4).
		_, att6, ok := n.mayTry(ctx, a6, "id5", false)
		if !ok {
			t.Fatal("a6 blocked after proof raised host limit")
		}
		n.tried(att6)

		// Save and reload (restart): open attempts become closed, proved id1 survives.
		n.save()
		dir := n.cfg.Dir
		_ = n.hold.Close()
		c := n.cfg
		c.Dir = dir
		n2, err := Open(c)
		if err != nil {
			t.Fatal(err)
		}
		close(n2.ready)
		defer func() { _ = n2.hold.Close() }()
		if _, _, ok := n2.mayTry(ctx, a2, "id1", false); !ok {
			t.Fatal("proved id1 at a2 lost across restart")
		}
		if _, _, ok := n2.mayTry(ctx, a1, "other", false); ok {
			t.Fatal("failure at a1 lost across restart")
		}
		// Used so far: a1, a3, a4, a5, a6 = 5; limit = 8 (id1 proved) -> 3 more may open.
		opened := 0
		for i := range 5 {
			a := mesh.Address{Binding: "https", Address: fmt.Sprintf("https://198.51.100.7:8443/r%d", i)}
			if _, att, ok := n2.mayTry(ctx, a, fmt.Sprintf("r%d", i), false); ok {
				opened++
				n2.tried(att)
			}
		}
		if opened != 3 {
			t.Fatalf("opened %d after restart, want 3", opened)
		}
	})

	t.Run("final off keeps older rule", func(t *testing.T) {
		n := openTestNode(t, false)
		a1 := mesh.Address{Binding: "https", Address: "https://198.51.100.7:8443/a"}
		a2 := mesh.Address{Binding: "https", Address: "https://198.51.100.7:8443/b"}
		_, att1, ok := n.mayTry(ctx, a1, "id1", false)
		if !ok {
			t.Fatal("first attempt refused")
		}
		n.tried(att1)
		// Under the older rule, a second address at the same host is blocked for 600 s.
		if _, _, ok := n.mayTry(ctx, a2, "id2", false); ok {
			t.Fatal("without Final, second address at same host was allowed within 600 s")
		}
		// Answering as a node frees the whole host under the older rule.
		n.answered(att1, "id1")
		if _, att2, ok := n.mayTry(ctx, a2, "id2", false); !ok {
			t.Fatal("without Final, host stayed blocked after answering as a node")
		} else {
			n.tried(att2)
		}
	})

	t.Run("older state file loads with Final", func(t *testing.T) {
		n := openTestNode(t, false)
		now := n.clock.Now()
		n.mu.Lock()
		n.table.Attempted("198.51.100.9", false, now)
		n.table.Attempted("198.51.100.9", false, now.Add(-15*time.Minute))
		n.mu.Unlock()
		n.save()
		dir := n.cfg.Dir
		_ = n.hold.Close()

		c := n.cfg
		c.Dir, c.Final = dir, true
		n2, err := Open(c)
		if err != nil {
			t.Fatal(err)
		}
		close(n2.ready)
		defer func() { _ = n2.hold.Close() }()
		// 2 legacy failures were recorded on 198.51.100.9 -> 3 more may open (5 total).
		opened := 0
		for i := range 5 {
			a := mesh.Address{Binding: "https", Address: fmt.Sprintf("https://198.51.100.9:8443/p%d", i)}
			if _, att, ok := n2.mayTry(ctx, a, fmt.Sprintf("p%d", i), false); ok {
				opened++
				n2.tried(att)
			}
		}
		if opened != 3 {
			t.Fatalf("opened %d with 2 legacy attempts, want 3", opened)
		}
		// Verify saved JSON contains valid HostLog entries.
		n2.save()
		raw, _, err := n2.read()
		if err != nil {
			t.Fatal(err)
		}
		if len(raw.Table) == 0 || !json.Valid(raw.Table) {
			t.Fatal("saved table is not valid JSON")
		}
	})
}
