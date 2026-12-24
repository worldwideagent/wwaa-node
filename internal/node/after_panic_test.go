package node

import (
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// A record after which another one panics is still published at once.
func TestAPanicKeepsTheRecordsBeforeIt(t *testing.T) {
	cfg := config(t, 131)
	cfg.Final = true
	n, _ := opened(t, cfg)
	checkExit(t, n)
	farContacts(n, 0, 3, "/0")
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	first := n.records[0]
	first.done = false
	n.slotAt = nil
	n.records = append(n.records[:1:1], &own{}) // the second one has no record, and that panics
	n.publishSoon()
	n.records = n.records[:1]
	eventually(t, "the first record starts", 10*time.Second, func() bool { return immediateKeys(n, first) > 0 })
	if n.slotAt[mesh.SlotOf(first.rec)].IsZero() {
		t.Fatal("its slot has not used its action")
	}
	assertUnlocked(t, n)
}

// The check of a record is not wrong because the evidence could not be read once.
func TestAPanicDoesNotChangeTheNextCheck(t *testing.T) {
	n, _ := opened(t, config(t, 133))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	v := &verifier{n: n, now: n.clock.Now(), known: map[string]*wwap.Store{}, wrong: map[string]string{}}
	hold := n.hold
	n.hold = nil // stands for a panic while the evidence is read
	panicked := foreign(n, "held/verify", "store", nil, false, func() { v.check(ownOf(n, "wwap.node").rec) })
	n.hold = hold
	if got := v.check(ownOf(n, "wwap.listing").rec); !panicked || got != "ok" {
		t.Fatalf("panicked %v, and a good record gets %s", panicked, got)
	}
}
