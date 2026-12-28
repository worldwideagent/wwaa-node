package node

import (
	"bytes"
	"context"
	"maps"
	"path/filepath"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// leaveTime is how long a node that leaves publishes its withdrawals: a little less than the 60 s of MSH-053, so that
// it has also closed by then.
const leaveTime = 58 * time.Second

// withdrawNode is a withdrawal of a node record: no address, no region, and listed true (MSH-008).
func withdrawNode(o obj) {
	o["withdrawn"] = true
	o["at"] = []any{}
	o["region"] = nil
	o["listed"] = true
	if ext, ok := o["extensions"].(obj); ok {
		ext = maps.Clone(ext)
		delete(ext, wwap.ExtOutsideCarriers)
		if len(ext) == 0 {
			delete(o, "extensions")
		} else {
			o["extensions"] = ext
		}
	}
}

// unfinished is a withdrawal that fewer nodes keep than MSH-035 wants, or a record that could not be withdrawn.
type unfinished struct {
	Type     string `json:"type"`
	Slot     string `json:"slot"`
	Revision string `json:"revision"` // "" when the withdrawal was not signed
	Copies   int    `json:"copies"`   // of the key that has the fewest
}

// leave is one action (MSH-053): it withdraws all own records, publishes that for up to 60 seconds, shows what is not
// finished and writes it as a pack, and closes everything. Run then returns.
func (n *Node) leave() {
	if n.leaving.Swap(true) {
		return
	}
	begin := n.clock.Forward()
	ctx, cancel := context.WithTimeout(as(n.ctx, "leave", "person"), n.clock.Real(leaveTime))
	defer cancel()
	n.rest() // no action of the timer, no renewal and no entry by hand from now on
	n.log("leaving", obj{})
	n.signing.Lock() // a signature that has begun gets its withdrawal too
	defer n.signing.Unlock()
	n.mu.Lock()
	var list []*own
	for _, o := range n.records {
		if !o.foreign {
			list = append(list, o)
		}
	}
	need := max(1, min(8, len(n.table.Contacts())))
	n.mu.Unlock()
	left := make([]*unfinished, len(list))
	var gone []obj
	var wait sync.WaitGroup
	for i, x := range list {
		left[i] = &unfinished{Type: x.rec.Type, Slot: slotName(x.rec)}
		r := x.rec
		if r.Obj["withdrawn"] != true { // an earlier withdrawal is only published once more
			o := maps.Clone(r.Obj)
			if o["withdrawn"] = true; r.Type == "wwap.node" { // MSH-008
				withdrawNode(o)
			}
			var err error
			if r, err = n.signSlot(o, true); err == nil {
				err = n.keepOwn(r, true)
			}
			if err != nil {
				n.fail("SIGN", err)
				continue
			}
			n.log("withdrawn", obj{"id": n.self.ID, "type": r.Type, "slot": left[i].Slot, "revision": r.Str("revision")})
		}
		left[i].Revision = r.Str("revision")
		wait.Go(func() {
			if left[i].Copies = n.publishAll(ctx, r); left[i].Copies >= need {
				left[i] = nil
			}
		})
		gone = append(gone, r.Obj)
	}
	wait.Wait()
	_ = n.finish(left, gone, n.clock.Forward()-begin)
}

// publishAll publishes all keys of an own record at the same time and gives the copies of the one that has the fewest.
func (n *Node) publishAll(ctx context.Context, r *wwap.Record) (least int) {
	mine := &own{rec: r} // with keys of its own, because an action of the timer can still be at work
	n.mu.Lock()
	for _, o := range n.records {
		if o.rec == r {
			o.done = true
			for _, k := range o.keys { // with those of the revision before (MSH-035)
				mine.keys = append(mine.keys, newKey(k.ListKey))
			}
		}
	}
	n.mu.Unlock()
	if len(mine.keys) == 0 {
		return 0
	}
	copies := make([]int, len(mine.keys))
	var wait sync.WaitGroup
	for i, k := range mine.keys {
		wait.Go(func() {
			copies[i] = n.publish(ctx, mine, k)
			n.log("published", obj{"type": r.Type, "key": k.Kind, "copies": copies[i]})
		})
	}
	wait.Wait()
	least = copies[0]
	for _, c := range copies {
		least = min(least, c)
	}
	return least
}

// finish shows the withdrawals that are not finished, keeps them as a pack that anyone may offer later, and closes.
func (n *Node) finish(left []*unfinished, gone []obj, took time.Duration) error {
	open, records, file := []*unfinished{}, []obj{}, ""
	for _, u := range left {
		if u == nil {
			continue
		}
		open = append(open, u)
		for _, o := range gone {
			if u.Revision != "" && o["type"] == u.Type && o["revision"] == u.Revision {
				records = append(records, o)
			}
		}
	}
	var packErr error
	if len(records) > 0 {
		var b bytes.Buffer
		puts, err := mesh.FillPuts(records, nil, func([]string) obj { return n.evidenceFor(&wwap.Record{Obj: obj{"issuer": n.self.ID}}) })
		if err == nil {
			err = mesh.WritePack(&b, puts, nil)
		}
		if name := filepath.Join(n.cfg.Dir, "withdrawals.pack"); err == nil {
			if err = writeFileMode(name, b.Bytes(), n.cfg.Real); err == nil {
				file = name
			}
		}
		if err != nil {
			packErr = err
			n.fail("PACK", err)
		}
	}
	saveErr := n.save()
	n.log("state", obj{"state": "off", "reasons": []string{}})
	n.log("left", obj{"publishing_ms": took.Milliseconds(), "unfinished": open, "pack": file, "saved": saveErr == nil})
	n.server.close()
	n.client.close()
	n.stop()
	if packErr != nil {
		return packErr
	}
	return saveErr
}
