package node

import (
	"testing"
	"time"
)

// A lookup that is given another address of a silent node must be allowed to
// ask. The wait of MSH-028 stays in place until onceMore clears it.
func TestNowMSH033Again(t *testing.T) {
	n := &Node{clock: NewClock(1, ""), silent: map[string]*quiet{}}
	n.silent["a"] = &quiet{next: n.clock.Now().Add(time.Hour)}
	if n.mayAsk("a") {
		t.Fatal("a node in its wait was asked")
	}
	n.onceMore("a")
	if !n.mayAsk("a") {
		t.Fatal("the lookup was not allowed to ask at the other address")
	}
}
