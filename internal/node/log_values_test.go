package node

import (
	"sync"
	"testing"
)

// An answer can change what is known about a contact while the line about it is written. The race detector sees it when
// that line reads the contact without the lock.
func TestLinkLinesAreBuiltUnderTheLock(t *testing.T) {
	t.Parallel()
	a, b := quietly(t, config(t, 1)).goes(), quietly(t, config(t, 2)).goes()
	a.meets(t, b)
	id := b.self.ID
	for _, line := range []struct {
		was   bool
		write func(string)
	}{{false, a.up}, {true, a.down}} {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				a.Node.mu.Lock()
				i := a.info[id]
				i.Up, i.Name = line.was, i.Name+"."
				a.Node.mu.Unlock()
			}
		}()
		for range 200 {
			line.write(id)
		}
		wg.Wait()
	}
}
