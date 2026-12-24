package node

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

var errClosing = errors.New("the node is stopping")

var closeWaitLimit = 10 * time.Second // changed only by race_on_test.go

// OpenReal opens configured state without starting listeners, background work, or signing.
// Clock doubt, second-copy blocks, and ended delegations do not prevent opening so status,
// confirm-clock, confirm-single, renew, and unsigned run still work (MSH-031, MSH-064).
func OpenReal(dir string, events bool, out io.Writer) (*Node, error) {
	c, err := LoadConfig(dir)
	if err != nil {
		return nil, err
	}
	held, err := lock(dir)
	if err != nil {
		return nil, err
	}
	n, err := Open(c.NodeConfig(dir, events, out))
	if err != nil {
		_ = held.Close()
		return nil, err
	}
	n.locked = held
	n.loadHeldOwn(n.clock.Now())
	return n, nil
}

func (n *Node) Status() obj { return n.status() }

func (n *Node) Card() ([]byte, error) {
	n.mu.Lock()
	card := n.card(n.clock.Now())
	n.mu.Unlock()
	peers, _ := card["peers"].([]any)
	if len(peers) == 0 {
		return nil, fmt.Errorf("this node has no published address or contact to put on a card; configure -address at init or join a reachable node first")
	}
	r, err := wwap.CheckRecord(card, "wwap.card")
	if err != nil {
		return nil, err
	}
	return wwap.Canonical(r.Obj)
}

func (n *Node) Join(b []byte) error {
	done, ok := n.enterTask()
	if !ok {
		return errClosing
	}
	defer done()
	if err := n.takePackOrCard(b); err != nil {
		return err
	}
	return n.save()
}

func (n *Node) Pack() ([]byte, error) {
	done, ok := n.enterTask()
	if !ok {
		return nil, errClosing
	}
	defer done()
	return n.pack()
}

func PackStatus(b []byte) (status string, err error) {
	if _, err := foreignRecord(nil, "status/card", "operator", b, "wwap.card"); err == nil {
		return "card", nil
	}
	if foreign(nil, "status/pack", "operator", b, false, func() { _, status, _, err = mesh.ReadPack(b) }) {
		err = wwap.Refuse(wwap.Malformed, "the pack panicked its reader")
	}
	return status, err
}

func (n *Node) Take(b []byte) error {
	done, ok := n.enterTask()
	if !ok {
		return errClosing
	}
	defer done()
	if err := n.takePackOrCard(b); err != nil {
		return err
	}
	return n.save()
}

// startTask runs f tracked by Close, or returns false once Close has begun.
func (n *Node) startTask(f func()) bool {
	n.closeMu.Lock()
	if n.closing {
		n.closeMu.Unlock()
		return false
	}
	n.tasks.Add(1)
	n.closeMu.Unlock()
	go func() {
		defer n.tasks.Done()
		f()
	}()
	return true
}

// enterTask marks the current goroutine active until done is called, or fails once Close has begun.
func (n *Node) enterTask() (func(), bool) {
	n.closeMu.Lock()
	if n.closing {
		n.closeMu.Unlock()
		return nil, false
	}
	n.tasks.Add(1)
	n.closeMu.Unlock()
	return n.tasks.Done, true
}

func (n *Node) trackHTTP(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		done, ok := n.enterTask()
		if !ok {
			http.Error(w, errClosing.Error(), http.StatusServiceUnavailable)
			return
		}
		defer done()
		h.ServeHTTP(w, r)
	})
}

// Close ends listeners and contexts, waits up to 10 seconds for all handlers, leaving,
// publishing, and startup to finish, then stores state, closes the store, and releases
// the folder lock. On timeout in real mode the process exits so the OS releases the lock.
func (n *Node) Close() {
	n.closeOnce.Do(func() {
		n.closeMu.Lock()
		n.closing = true
		control, controlSrv := n.control, n.controlSrv
		labControl, labControlSrv := n.labControl, n.labControlSrv
		n.closeMu.Unlock()

		if controlSrv != nil {
			_ = controlSrv.Close()
		}
		if control != nil {
			_ = control.Close()
		}
		if labControlSrv != nil {
			_ = labControlSrv.Close()
		}
		if labControl != nil {
			_ = labControl.Close()
		}
		n.stopRelay()
		n.server.close()
		n.client.close()
		n.rest()
		n.stop()

		done := make(chan struct{})
		go func() {
			n.tasks.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(closeWaitLimit):
			n.fail("STOP_TIMEOUT", fmt.Errorf("background work did not stop within %v", closeWaitLimit))
			if n.cfg.Real {
				os.Exit(1)
			}
			return
		}

		saveErr := n.save()
		n.log("stop", obj{"saved": saveErr == nil})
		if control != nil && n.cfg.Real {
			_ = os.Remove(filepath.Join(n.cfg.Dir, "control.sock"))
		}
		if n.locked != nil {
			n.mu.Lock()
			_ = n.hold.Close()
			n.mu.Unlock()
			_ = n.locked.Close()
		}
	})
}

func (n *Node) delegationWarning(now time.Time) string {
	at, ok := n.self.delegationExpiry()
	if !ok {
		return ""
	}
	if !now.Before(at) {
		return "The delegation has ended. The node signs nothing until you run renew with identity.key."
	}
	if now.After(at.Add(-60 * 24 * time.Hour)) {
		return "The delegation ends within 60 days. Use renew with identity.key."
	}
	return ""
}
