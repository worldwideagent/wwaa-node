package wwap

import (
	"syscall"
	"testing"
	"time"
)

// TestCostOfChecks compares the cost that a holder counts for a check with the time
// that it takes. A limit on the number of checks alone would let a stranger choose
// the slowest suite.
func TestCostOfChecks(t *testing.T) {
	processor := func() time.Duration {
		var u syscall.Rusage
		syscall.Getrusage(syscall.RUSAGE_SELF, &u)
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	one := func(suite string, pk, size int) time.Duration {
		least := time.Hour // the least of a few runs, because this machine does other work too
		for range 5 {
			start, n := processor(), 0
			for ; n < 4 || processor()-start < 10*time.Millisecond; n++ {
				VerifyRaw(suite, make([]byte, pk), []byte("message"), make([]byte, size))
			}
			least = min(least, (processor()-start)/time.Duration(n))
		}
		return least
	}
	unit := one("ml-dsa-65", 1952, 3309)
	for _, suite := range []struct {
		name     string
		pk, size int
	}{{"slh-dsa-shake-128s", 32, 7856}, {"slh-dsa-shake-128f", 32, 17088}, {"slh-dsa-shake-256s", 64, 29792}, {"slh-dsa-shake-256f", 64, 49856}} {
		if _, ok := slhSuites[suite.name]; !ok {
			continue
		}
		took, counted := float64(one(suite.name, suite.pk, suite.size))/float64(unit), costOf(suite.name, suite.size)
		t.Logf("%s takes %.1f times as long as ml-dsa-65 (%v) and counts as %d", suite.name, took, unit, counted)
		if took > 4*float64(counted) {
			t.Errorf("%s costs much more than it counts", suite.name)
		}
	}
}
