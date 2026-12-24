package relay

import (
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// 80 of 100 nodes are behind routers. 10 of the others are relays, and 5 of these vanish at once.
func TestHundredNodes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const natted, relaysN = 80, 10
		relays := make([]*Relay, relaysN)
		for i := range relays {
			relays[i] = newRelay(t, fmt.Sprint("r", i), nil)
		}
		targets := make([]*Target, natted)
		for i := range targets {
			var list []Candidate
			for j, r := range relays {
				list = append(list, candidate(r, j+1, fmt.Sprintf("203.0.113.%d:1", i+1)))
			}
			targets[i] = newTarget(t, fmt.Sprint("t", i), list, nil)
		}
		reached := func(want ...string) {
			t.Helper()
			for i, tg := range targets {
				if got := at(tg); !slices.Equal(got, want) {
					t.Fatal("target ", i, " at ", got)
				}
			}
			for i := range targets {
				r := relays[slices.IndexFunc(relays, func(r *Relay) bool { return r.cfg.ID == want[i%2] })]
				c := mustConnect(t, r, fmt.Sprint("t", i), "198.51.100.1:1")
				echo(t, c, "ping")
				c.Close()
				synctest.Wait()
			}
		}
		reached("r0", "r1")
		begin := time.Now()
		for _, r := range relays[:5] {
			r.SwitchOff()
		}
		synctest.Wait()
		reached("r5", "r6")
		if gap := time.Since(begin); gap != 0 {
			t.Fatal("not reachable for ", gap)
		}
		// Each relay in use carried 40 questions of 4 bytes and as many answers.
		for i, r := range relays {
			want := int64(0)
			if i <= 1 || i == 5 || i == 6 {
				want = 320
			}
			if got := r.Stats().Bytes; got != want {
				t.Errorf("relay %d passed on %d bytes, want %d", i, got, want)
			}
		}
	})
}
