package node

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Control answers the control port of the lab. It listens on the loopback address
// only and is no part of the protocol.
func (n *Node) Control(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errNoAddress
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, n.status()) })
	mux.HandleFunc("GET /find", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query()
		if v.Get("withdraw") != "" { // the lab asks a node to withdraw something
			rev, err := n.withdraw(v.Get("withdraw"))
			writeJSON(w, obj{"found": err == nil, "reached": err == nil, "addr": "", "via": "withdraw " + rev, "ms": 0, "err": wwap.CodeOf(err)})
			return
		}
		ms, _ := strconv.Atoi(v.Get("timeout_ms"))
		if ms <= 0 {
			ms = 1500
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(ms)*time.Millisecond)
		defer cancel()
		writeJSON(w, n.search(ctx, v.Get("name"), v.Get("id"), v.Get("source") == "known", v.Get("reach") != "0"))
	})
	mux.HandleFunc("GET /held", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, n.held(r.URL.Query().Get("verify") == "1")) })
	mux.HandleFunc("GET /do", func(w http.ResponseWriter, r *http.Request) {
		v, out := r.URL.Query(), obj{"ok": true, "code": ""}
		var err error
		switch v.Get("what") {
		case "withdraw":
			out["revision"], err = n.withdraw(v.Get("listing"))
		case "leave":
			n.startTask(n.leave) // the event `left` says how it ended
		case "confirm-clock":
			err = n.confirmClock()
		default:
			http.Error(w, "withdraw, leave or confirm-clock", http.StatusNotFound)
			return
		}
		if err != nil {
			out["ok"], out["code"] = false, wwap.CodeOf(err)
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /bundle", func(w http.ResponseWriter, _ *http.Request) {
		b, err := n.pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(b)
	})
	mux.HandleFunc("POST /bundle", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<26))
		if err == nil {
			err = n.takePack(b)
		}
		if err == nil {
			err = n.save()
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})
	mux.HandleFunc("GET /listen", func(w http.ResponseWriter, r *http.Request) {
		if err := n.move(r.URL.Query().Get("addr")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: n.trackHTTP(mux), BaseContext: func(net.Listener) context.Context { return n.ctx }}
	n.closeMu.Lock()
	if n.closing {
		n.closeMu.Unlock()
		_ = l.Close()
		return errClosing
	}
	n.labControl, n.labControlSrv = l, srv
	n.tasks.Add(1)
	n.closeMu.Unlock()
	go func() {
		defer n.tasks.Done()
		_ = srv.Serve(l)
	}()
	return nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (n *Node) status() obj {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock.Now()
	peers := []obj{}
	for _, c := range n.table.Contacts() {
		i := n.info[c.ID]
		if i == nil {
			continue
		}
		up := "down"
		if i.Up && c.Live(now) {
			up = "up"
		}
		peers = append(peers, obj{"name": i.Name, "id": c.ID, "addr": trimScheme(c.Used.Address), "state": up, "transport": c.Used.Binding,
			"since": i.Since.Format("2006-01-02T15:04:05.000Z"), "region": c.Region, "sources": append([]string{}, c.Sources...), "sources_n": len(c.Sources)})
	}
	state, reasons := n.state(now)
	held := map[string]int{}
	byIssuer := map[string]*obj{}
	for _, h := range n.hold.Records(now) {
		held[h.Type]++
		issuer := "unknown"
		size := 0
		if b, ok := n.hold.Get(h.Name); ok {
			size = len(b)
			if r, err := foreignRecord(n, "status/store", "store", b, ""); err == nil {
				issuer = cmp.Or(r.Str("issuer"), identityIn(r.Obj), "none")
			}
		}
		key := h.Type + " " + issuer
		if byIssuer[key] == nil {
			byIssuer[key] = &obj{"type": h.Type, "issuer": issuer, "records": int64(0), "bytes": int64(0)}
		}
		(*byIssuer[key])["records"] = (*byIssuer[key])["records"].(int64) + 1
		(*byIssuer[key])["bytes"] = (*byIssuer[key])["bytes"].(int64) + int64(size)
	}
	issuers := []any{}
	for _, v := range byIssuer {
		issuers = append(issuers, *v)
	}
	_, storedBytes, _, _ := n.hold.Usage()
	whole := n.table.Own()
	n.pruneForeignLocked(now)
	var copies []obj
	foreignCopies := []obj{}
	for _, o := range n.records {
		entry := obj{"type": o.rec.Type, "copies": o.copies(), "digest": o.rec.Digest()}
		if o.foreign {
			foreignCopies = append(foreignCopies, entry)
		} else {
			copies = append(copies, entry)
		}
	}
	k := &n.count
	var reached any
	if !n.reached.IsZero() {
		reached = wwap.FormatInstant(n.reached)
	}
	var delegationEnd any
	ev := n.self.EvidenceSnapshot()
	if list := ev["delegations"].([]any); len(list) > 0 {
		delegationEnd = list[0].(obj)["expires_at"]
	}
	warnings := []string{}
	if !n.cfg.Real {
		warnings = nil
	} else {
		if text := keyReminder(n.cfg.Dir, now); text != "" {
			warnings = append(warnings, text)
		}
		if text := n.delegationWarning(now); text != "" {
			warnings = append(warnings, text)
		}
		codes := n.guard.Reasons()
		if !n.second.MaySign() {
			codes = append(codes, ownNewer)
		}
		for _, code := range codes {
			warnings = append(warnings, blockedWarning(code))
		}
		if n.covers.Full {
			warnings = append(warnings, "STORE_FULL: the records of the key range of this node do not fit into its store. It holds a smaller range and copies less for others. If the computer has room, raise max_records or max_bytes in config.json and start the node again.")
		}
	}
	out := obj{"name": n.cfg.Name, "id": n.self.ID, "time": now.Format("2006-01-02T15:04:05.000Z"), "listen": n.listen,
		"addresses": n.cfg.Addresses, "publishes_address": len(n.cfg.Addresses) > 0, "reached": reached, "somebody_reached": reached != nil,
		"delegation_ends": delegationEnd, "warnings": warnings, "unavailable_roles": []string{"directory", "mailbox", "keeper", "witness"},
		"uptime_s": int(time.Since(n.began).Seconds()), "peers": peers, "known": len(peers) + n.table.Candidates(),
		"state": state, "reasons": reasons, "region": whole, "covers": n.covers.Covers(whole, now), "held": held, "held_by_issuer": issuers, "own": copies, "foreign": foreignCopies,
		"storage": obj{"records": sum(held), "bytes": storedBytes, "max_records": n.cfg.MaxRecords, "max_bytes": n.cfg.MaxBytes},
		"clock":   n.blockedLocked(), "former": len(n.table.Former()),
		"counters": obj{"bytes_in": k.BytesIn.Load(), "bytes_out": k.BytesOut.Load(), "msgs_in": k.MsgsIn.Load(), "msgs_out": k.MsgsOut.Load(),
			"dials": k.Dials.Load(), "dial_errors": k.DialErrors.Load(), "errors": k.Errors.Load(),
			"node.finds": k.Finds.Load(), "node.puts": k.Puts.Load(), "node.gets": k.Gets.Load(), "node.busy": k.Busy.Load(), "node.signed": k.Signed.Load(),
			"node.contacts": int64(len(peers)), "node.records": int64(sum(held))}}
	if n.cfg.UseRelay {
		list := []obj{}
		for _, r := range n.reservations() {
			list = append(list, obj{"address": r.Address, "until": wwap.FormatInstant(r.Until)})
		}
		out["reservations"] = list
	}
	if n.cfg.Relay {
		s := n.relay.service.Stats()
		out["relay"] = obj{"reservations": s.Reservations, "circuits": s.Circuits}
	}
	return out
}

// blockedWarning says in words why the node signs nothing or deletes nothing (MSH-031, MSH-064).
func blockedWarning(code string) string {
	switch code {
	case ownNewer:
		return code + ": the mesh has a newer version of a record of this node, so a second copy may run, or this folder is an old backup. The node signs nothing. Stop the other copy, then use confirm-single."
	case mesh.ClockDiffers:
		return code + ": the clock differs from that of most contacts by more than 300 seconds. The node deletes no old records. Check the clock, then use confirm-clock."
	}
	return code + ": the clock of this computer is in doubt. The node signs nothing and deletes no old records. Check the clock, then use confirm-clock."
}

func sum(m map[string]int) (all int) {
	for _, v := range m {
		all += v
	}
	return all
}

// move changes the address of the running node. The new record is published at once,
// or later by watch when the last change was less than 600 s ago (MSH-035).
func (n *Node) move(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if err := n.server.listen(addr); err != nil {
		return err
	}
	n.client.moveTo(host)
	n.mu.Lock()
	n.listen = addr
	n.mu.Unlock()
	n.log("listening", obj{"addr": addr})
	n.startTask(func() {
		if err := n.signRecords(); err != nil {
			n.fail("SIGN", err)
			return
		}
		n.publishSoon()
	})
	return nil
}

// ---- packs (MSH-049) ----

const packMost = 512 // records in a pack for the lab

// pack writes what a carrier takes along: the own records first, then a card of
// the contacts known longest, then other records of the store.
func (n *Node) pack() ([]byte, error) {
	var (
		puts []mesh.Put
		err  error
	)
	if foreign(n, "pack/store", "store", nil, true, func() {
		now := n.clock.Now()
		var records []obj
		seen := map[string]bool{}
		add := func(name string) {
			if b, ok := n.hold.Get(name); ok && !seen[name] {
				if r, err := foreignRecord(n, "pack/stored", "store", b, ""); err == nil && !unlistedNode(r) && len(records) < packMost { // MSH-008: a pack passes records on
					seen[name] = true
					records = append(records, r.Obj)
				}
			}
		}
		for _, o := range n.records {
			add(o.rec.Digest())
		}
		held := n.hold.Records(now)
		sort.SliceStable(held, func(i, j int) bool { return held[i].Type == "wwap.node" && held[j].Type != "wwap.node" })
		for _, h := range held {
			if h.Type == "wwap.node" || h.Type == "wwap.listing" {
				add(h.Name)
			}
		}
		if card := n.card(now); len(card["peers"].([]any)) > 0 {
			records = append(records, card)
		}
		evidence := func(signers []string) obj { return n.hold.EvidenceFor(signers...) }
		puts, err = mesh.FillPuts(records, nil, evidence)
	}) {
		return nil, wwap.Refuse(wwap.Malformed, "stored foreign bytes panicked while building pack")
	}
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := mesh.WritePack(&b, puts, nil); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// card introduces this node and up to 7 of its contacts (MSH-015).
func (n *Node) card(now time.Time) obj {
	peers := []any{}
	if n.cfg.Real {
		at := []any{}
		for _, address := range n.cfg.Addresses[:min(4, len(n.cfg.Addresses))] {
			at = append(at, obj{"binding": "https", "address": address})
		}
		for _, r := range n.reservations() {
			if len(at) < 4 {
				at = append(at, obj{"binding": mesh.RelayBinding, "address": r.Address})
			}
		}
		if len(at) > 0 {
			peers = append(peers, obj{"id": n.self.ID, "at": at})
		}
	} else {
		peers = append(peers, obj{"id": n.self.ID, "at": []any{obj{"binding": "https", "address": httpsAddress(n.listen)}}})
	}
	for _, c := range n.table.Contacts() {
		if len(peers) == 8 {
			break
		}
		var at []any
		for _, a := range c.Peer().At {
			at = append(at, obj{"binding": a.Binding, "address": a.Address})
		}
		peers = append(peers, obj{"id": c.ID, "at": at})
	}
	return obj{"type": "wwap.card", "version": int64(1), "mesh": n.cfg.Mesh, "expires_at": wwap.FormatInstant(now.Add(30 * 24 * time.Hour)), "peers": peers}
}

// takePack reads a pack that somebody brought. Its records are checked like any
// others, and everybody whom it introduces has the pack as source.
func (n *Node) takePack(b []byte) error {
	var puts []mesh.Put
	var status string
	var err error
	if foreign(n, "pack/parse", "pack", b, false, func() { puts, status, _, err = mesh.ReadPack(b) }) {
		return wwap.Refuse(wwap.Malformed, "the pack panicked its reader")
	}
	if err != nil {
		return err
	}
	n.imports.Lock()
	defer n.imports.Unlock()
	source := "pack " + wwap.RawDigest(b)[:32]
	kept, introduced, scheduled := 0, 0, false
	var fresh []mesh.Peer
	for _, p := range puts {
		var records []*wwap.Record
		var cards []obj
		for _, o := range p.Records {
			t, _ := o["type"].(string)
			r, err := foreignCheck(n, "pack/record", "pack", o, t)
			switch {
			case err != nil:
			case t == "wwap.card":
				cards = append(cards, o)
			default:
				records = append(records, r)
			}
		}
		var now time.Time
		var exceed bool
		if foreign(n, "pack/limit", "pack", nil, true, func() {
			now = n.clock.Now()
			exceed = n.cfg.Real && n.foreignWouldExceedLocked(records, now)
		}) {
			return wwap.Refuse(wwap.Malformed, "the record limit panicked its reader")
		}
		if exceed {
			return wwap.Refuse(wwap.Busy, "the node already schedules the limit of %d records of others; wait until some expire", maxForeign)
		}
		kept += n.offerLocked(records, p.Evidence, "pack", []string{source}, now)
		note := func() error {
			if n.cfg.Real {
				for _, r := range records {
					if n.isForeignScheduled(r) {
						if err := n.keepForeignLocked(r, now); err != nil {
							return err
						}
						scheduled = true
					}
				}
			}
			for _, c := range cards {
				if c["mesh"] != n.cfg.Mesh {
					continue
				}
				for _, peer := range peersOf(c["peers"].([]any)) {
					if n.table.Introduce(peer, source, now) {
						introduced++
						fresh = append(fresh, peer)
					}
				}
			}
			for _, r := range records {
				if r.Type == "wwap.node" && r.Str("mesh") == n.cfg.Mesh && r.Obj["withdrawn"] != true && r.Str("issuer") != n.self.ID {
					at, _ := locators(r)
					p := mesh.Peer{ID: r.Str("issuer"), At: at}
					if reg, err := mesh.ParseRegion(r.Str("region")); err == nil {
						p.Region = &reg
					}
					if len(at) > 0 && n.table.Introduce(p, source, now) {
						introduced++
						fresh = append(fresh, p)
					}
				}
				if n.hold.Has(r.Digest()) {
					n.rememberWays(r)
				}
			}
			return nil
		}
		if foreign(n, "pack/note", "pack", nil, true, func() { err = note() }) {
			return wwap.Refuse(wwap.Malformed, "the pack panicked its reader")
		}
		if err != nil {
			return err
		}
	}
	if n.rules.long && introduced > 0 { // a card from a person begins the count of MSH-036 again
		n.mu.Lock()
		n.acted, n.young = 0, nil
		n.mu.Unlock()
	}
	n.log("pack", obj{"status": status, "kept": kept, "introduced": introduced})
	if n.running.Load() && scheduled {
		n.publishSoon()
	}
	// A pack from a person starts at once (MSH-025), and beside the timer, whose waits stay as they are (MSH-036). The
	// others in the pack are candidates, and wait for their turn.
	tried := map[string]bool{}
	for _, p := range fresh {
		if !tried[p.ID] && len(tried) < mesh.AttemptsAtOnce {
			n.mu.Lock()
			wait := n.noWay(p) // for its node record
			if !wait {
				n.table.Trying(p.ID, n.clock.Now())
			}
			n.mu.Unlock()
			if tried[p.ID] = !wait; wait {
				continue
			}
			n.startTask(func() { n.report("card", n.prove(as(n.working, "card", "card"), p, "")) })
		}
	}
	return nil
}
