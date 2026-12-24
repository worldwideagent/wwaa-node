package node

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// A node whose record names no pin has to sign an answer for a fresh nonce (MSH-026, point 3). This second question
// belongs to the same attempt (MSH-028). Counted as a new one it would come less than 600 s after the
// first, and such a node could never be proved.
func TestNodeWithoutAPin(t *testing.T) {
	for i, final := range []bool{false, true} {
		t.Run(fmt.Sprint("final ", final), func(t *testing.T) {
			c := config(t, 10*i+1)
			c.NoPins, c.Final = true, final
			b := start(t, c)
			defer b.kill()
			d := config(t, 10*i+2)
			d.Final = final
			a := start(t, d)
			defer a.kill()
			<-a.ready
			<-b.ready
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			at := []mesh.Address{{Binding: "https", Address: "https://" + b.cfg.Listen}}
			if err := a.prove(ctx, mesh.Peer{ID: b.self.ID, At: at}, "test"); err != nil {
				t.Fatalf("a node without a pin was not proved: %v\n%s", err, a.log)
			}
			if contacts(a) != 1 {
				t.Fatalf("%d contacts after the proof", contacts(a))
			}
			a.mu.Lock()
			pins := a.info[b.self.ID].Pins
			a.mu.Unlock()
			for _, p := range pins {
				if len(p) > 0 {
					t.Fatalf("the record names a pin, so this test shows nothing: %v", pins)
				}
			}
			t.Logf("%d connections for both questions", len(events(a.log, "attempt")))
			err := a.prove(ctx, mesh.Peer{ID: wwap.RawDigest([]byte("somebody else")), At: at}, "test")
			t.Logf("another identity at the same address: %v", err)
			if err == nil {
				t.Fatal("an invented identity was proved")
			}
		})
	}
}
