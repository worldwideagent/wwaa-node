package node

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// A topic lookup can see several revisions of one slot, in any order.
// Resolve replacements before filtering by topic or withdrawal (MSH-006/007).
type topicListings map[string]*topicListing

type topicListing struct {
	mark   mesh.Mark
	record *wwap.Record
	from   string
}

func (list topicListings) add(r *wwap.Record, from string, now time.Time) {
	slot := mesh.SlotOf(r)
	item := list[slot]
	if item == nil {
		item = &topicListing{mark: mesh.Mark{Revision: -1}}
		list[slot] = item
	}
	revision := mesh.RevisionOf(r)
	if revision > item.mark.Revision {
		item.record, item.from = r, from
	}
	item.mark.Take(revision, r.Digest(), r.Time("issued_at"), now)
}

// Check the holder again under one lock. A new mark can arrive during the lookup.
func (n *Node) topicItems(list topicListings, topic string) []any {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock.Now()
	items := []any{}
	for slot, item := range list {
		r := item.record
		if item.mark.Contradicted() || r.Obj["withdrawn"] == true || !slices.Contains(r.Arr("topics"), any(topic)) || mesh.CheckPeriod(r, now) != nil {
			continue
		}
		mark := n.hold.MarkOf(slot, now)
		if mark != nil && mark.Revision >= item.mark.Revision && (mark.Contradicted() || mark.Compare(item.mark.Revision, r.Digest()) != "same") {
			continue
		}
		items = append(items, obj{"digest": r.Digest(), "issuer": r.Str("issuer"), "listing_id": r.Str("listing_id"), "title": r.Str("title"),
			"revision": r.Str("revision"), "from": item.from})
	}
	return items
}

// A search may reveal that a listing we hold has changed (MSH-006/007).
// Offer updates through the normal holder checks without collecting new slots.
// Report whether the store can suppress the superseded listings later.
func (n *Node) updateKnownListings(a *answer) bool {
	var changes []*wwap.Record
	n.mu.Lock()
	now := n.clock.Now()
	for _, r := range a.Records {
		if r.Type != "wwap.listing" {
			continue
		}
		if mark := n.hold.MarkOf(mesh.SlotOf(r), now); mark != nil {
			switch mark.Compare(mesh.RevisionOf(r), r.Digest()) {
			case "newer", "contradiction":
				changes = append(changes, r)
			}
		}
	}
	n.mu.Unlock()
	if len(changes) == 0 {
		return true
	}
	kept, refused := n.offerWithStatus(changes, a.Evidence, group(a.used, a.ip), nil, now)
	if refused {
		return false
	}
	if kept == len(changes) {
		return true
	}
	// A concurrent update or a remembered contradiction can supersede
	// the old record even though the offered record was not new.
	n.mu.Lock()
	defer n.mu.Unlock()
	now = n.clock.Now()
	for _, r := range changes {
		mark := n.hold.MarkOf(mesh.SlotOf(r), now)
		switch mark.Compare(mesh.RevisionOf(r), r.Digest()) {
		case "newer":
			return false
		case "contradiction":
			if !mark.Contradicted() {
				return false
			}
		}
	}
	return true
}

// FindTopic returns verified listings as of the lookup and its coverage (MSH-033, MSH-034).
func (n *Node) FindTopic(ctx context.Context, topic string) (obj, error) {
	done, ok := n.enterTask()
	if !ok {
		return nil, errClosing
	}
	defer done()
	if err := mesh.CheckTopic(topic); err != nil {
		return nil, fmt.Errorf("the topic is invalid; use slash-separated names such as /example/demo: %w", err)
	}
	list := topicListings{}
	key := mesh.KeyOf("topic", topic)
	local, _ := n.localAnswer(key, []string{"wwap.listing"})
	for _, r := range local {
		list.add(r, "own store", n.clock.Now())
	}
	saved := true
	var lookup *mesh.Lookup
	if n.running.Load() {
		lookup = n.lookup(ctx, key, []string{"wwap.listing"}, mesh.Goal{Wanted: 64}, func(p mesh.Peer, a *answer) (uint64, int, bool) {
			if !n.updateKnownListings(a) {
				saved = false
			}
			found := 0
			for _, r := range a.Records {
				if r.Type == "wwap.listing" {
					list.add(r, p.ID, n.clock.Now())
					if r.Obj["withdrawn"] != true && slices.Contains(r.Arr("topics"), any(topic)) {
						found++
					}
				}
			}
			return 0, found, false
		})
	}
	items := n.topicItems(list, topic)
	slices.SortFunc(items, func(a, b any) int { return cmp.Compare(a.(obj)["digest"].(string), b.(obj)["digest"].(string)) })
	out := obj{"topic": topic, "items": items, "nodes_asked": 0, "address_groups": 0, "incomplete": false, "report": ""}
	if lookup == nil && len(items) == 0 {
		out["report"] = "no answer"
	}
	localOnly := lookup == nil
	if lookup != nil {
		nodes, groups, asked, any := lookup.Result()
		localOnly = !any
		out["nodes_asked"], out["address_groups"] = asked, groups
		out["incomplete"] = lookup.End() == mesh.EndLimit || lookup.End() == "stopped"
		if len(items) == 0 {
			if !any {
				out["report"] = "no answer"
			} else {
				out["report"] = fmt.Sprintf("not found by %d nodes in %d address groups, nor by %d others", nodes, groups, asked-nodes)
			}
		}
	}
	if !saved {
		out["incomplete"] = true
		warning := "A listing update was not saved. Cached listings may be stale."
		if report := out["report"].(string); report != "" {
			warning = report + ". " + warning
		}
		out["report"] = warning
	} else if localOnly && len(items) > 0 {
		out["report"] = "Only local copies are available. Cached listings may be stale or withdrawn."
	}
	return out, nil
}

// PutBytes offers a put body, a pack, or one signed record to the own store. Accepted
// records of others that have a slot or key stay in the publication and read-back
// timetable across restarts until they expire, are withdrawn, or are superseded (MSH-035, MSH-036).
func (n *Node) PutBytes(b []byte) ([]any, error) {
	done, ok := n.enterTask()
	if !ok {
		return nil, errClosing
	}
	defer done()
	if len(b) >= 4 && string(b[:4]) == "WWAP" {
		if err := n.takePack(b); err != nil {
			return nil, err
		}
		if err := n.save(); err != nil {
			return nil, err
		}
		return []any{obj{"status": "read", "code": nil}}, nil
	}
	var v any
	var p mesh.Put
	var err error
	bodyRead := false
	if foreign(n, "operator/parse", "operator", b, false, func() {
		v, err = wwap.ParseStrictDepth(b, wwap.MaxDepth+wwap.MessageLevels)
		if err != nil {
			return
		}
		bodyRead = true
		if o, ok := v.(obj); ok && o["records"] != nil {
			p, err = mesh.ParsePut(v)
		} else if o, ok := v.(obj); ok && o["record"] != nil {
			r, _ := o["record"].(obj)
			e, _ := o["evidence"].(obj)
			p = mesh.Put{Records: []map[string]any{r}, Evidence: e}
		} else if o, ok := v.(obj); ok {
			p = mesh.Put{Records: []map[string]any{o}, Evidence: emptyEvidence()}
		}
	}) {
		return nil, wwap.Refuse(wwap.Malformed, "the put body panicked its reader")
	}
	if err != nil {
		if bodyRead {
			return nil, err
		}
		return nil, fmt.Errorf("the signed record or put body cannot be read: %w", err)
	}
	if len(p.Records) == 0 {
		return nil, fmt.Errorf("the file has no signed record; provide a record with its evidence")
	}
	n.imports.Lock()
	defer n.imports.Unlock()
	parsed := make([]*wwap.Record, len(p.Records))
	for i, raw := range p.Records {
		parsed[i], _ = foreignCheck(n, "operator/record", "operator", raw, "")
	}
	var now time.Time
	var exceed bool
	if foreign(n, "operator/limit", "operator", b, true, func() {
		now = n.clock.Now()
		exceed = n.foreignWouldExceedLocked(parsed, now)
	}) {
		return nil, wwap.Refuse(wwap.Malformed, "the record limit panicked its reader")
	}
	if exceed {
		return nil, wwap.Refuse(wwap.Busy, "the node already schedules the limit of %d records of others; wait until some expire", maxForeign)
	}
	var results []mesh.Result
	if foreign(n, "operator/offer", "operator", b, true, func() {
		now = n.clock.Now()
		results = n.hold.Offer(p, "operator", now)
	}) {
		results = mesh.RefusePut(p)
	}
	out, scheduled := []any{}, false
	var schedErr error
	if foreign(n, "operator/note", "operator", b, true, func() {
		for _, x := range results {
			out = append(out, x.JSON())
			if x.Status == "refused" || x.Record == nil {
				continue
			}
			if n.isForeignScheduled(x.Record) {
				if err := n.keepForeignLocked(x.Record, now); err != nil && schedErr == nil {
					schedErr = err
				} else if err == nil {
					scheduled = true
				}
			}
		}
	}) {
		return nil, wwap.Refuse(wwap.Malformed, "the records panicked their reader")
	}
	if schedErr != nil {
		return nil, schedErr
	}
	if err := n.save(); err != nil {
		return nil, err
	}
	if n.running.Load() && scheduled {
		n.publishSoon()
	}
	return out, nil
}

// Renew uses the offline identity key and installs a new working key (WIR-022).
func (n *Node) Renew(identitySecret []byte) (string, error) {
	done, ok := n.enterTask()
	if !ok {
		return "", errClosing
	}
	defer done()
	digest, err := n.renewKey(identitySecret)
	if err != nil {
		return "", err
	}
	// The records of the node are signed again with the new key now. Otherwise they would end with the old delegation.
	if err := n.signRecords(); err != nil {
		return "", fmt.Errorf("the new key is stored, but the own records are not signed with it yet: %w", err)
	}
	if n.running.Load() {
		n.startTask(n.publishEvidence)
	}
	return digest, nil
}

func (n *Node) renewKey(identitySecret []byte) (string, error) {
	n.signing.Lock()
	defer n.signing.Unlock()
	digest, err := n.self.renew(identitySecret, n.clock.Now())
	if err != nil {
		return "", err
	}
	n.changed.Store(true)
	if err := n.save(); err != nil {
		return "", err
	}
	return digest, nil
}

func (s *Self) renew(identitySecret []byte, now time.Time) (string, error) {
	ev := s.EvidenceSnapshot()
	idr, err := wwap.CheckRecord(ev["identity_records"].([]any)[0], "wwap.identity")
	if err != nil {
		return "", err
	}
	root, err := newSigner(idr.Arr("keys")[0].(obj)["suite"].(string), identitySecret, "identity")
	if err != nil {
		return "", err
	}
	matched := false
	for _, key := range idr.Arr("keys") {
		if key.(obj)["key_id"] == root.keyID {
			matched = true
		}
	}
	if !matched {
		return "", fmt.Errorf("identity.key does not belong to this node; use the identity key made by init")
	}
	workSecret := random(32)
	work, err := newSigner(root.suite, workSecret, "work")
	if err != nil {
		return "", err
	}
	del, err := root.signed(obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": hexRandom(16), "identity": s.ID,
		"identity_sequence": idr.Str("sequence"), "key": work.key(), "purposes": nodePurposes(), "limits": []any{},
		"not_before": wwap.FormatInstant(now.Add(-5 * time.Minute)), "expires_at": wwap.FormatInstant(now.Add(390 * 24 * time.Hour))})
	if err != nil {
		return "", err
	}
	// Both files change, and the computer can stop between them. So the new key waits under another name until the
	// delegation is stored, and openRealSelf finishes the change.
	if err := replaceSecret(filepath.Join(s.dir, nextWorkingKey), workSecret); err != nil {
		return "", err
	}
	s.mu.Lock()
	oldWork, oldEvidence := s.work, s.Evidence
	s.work = work
	revs, _ := oldEvidence["revocations"].([]any)
	s.Evidence = obj{"identity_records": []any{idr.Obj}, "delegations": []any{del.Obj}, "revocations": slices.Clone(revs)}
	err = s.save()
	if err != nil {
		s.work, s.Evidence = oldWork, oldEvidence
	}
	s.mu.Unlock()
	if err != nil {
		return "", fmt.Errorf("the new delegation cannot be stored; keep the old data folder and retry renew: %w", err)
	}
	if err := renameSynced(filepath.Join(s.dir, nextWorkingKey), filepath.Join(s.dir, "working.key")); err != nil {
		return "", fmt.Errorf("the new working key cannot take its place; start the node again to finish this: %w", err)
	}
	return del.Digest(), nil
}

func (n *Node) publishEvidence() {
	ctx, cancel := context.WithTimeout(as(n.ctx, "publish", "person"), 30*time.Second)
	defer cancel()
	n.mu.Lock()
	contacts := n.table.Contacts()
	var records []*own
	for _, o := range n.records {
		if !o.foreign {
			records = append(records, o)
		}
	}
	n.mu.Unlock()
	score := func(c *mesh.Contact) int { return map[bool]int{true: 1}[c.Used.Binding == onion.GroupName] }
	slices.SortStableFunc(contacts, func(a, b *mesh.Contact) int { return cmp.Compare(score(a), score(b)) })
	for _, c := range contacts {
		for _, o := range records {
			f := n.offerFor(o, c.Peer(), newLoad(mesh.ActionLimit(len(contacts))))
			n.put(ctx, c.Peer(), f)
		}
	}
}

func (n *Node) ConfirmClock() error {
	done, ok := n.enterTask()
	if !ok {
		return errClosing
	}
	defer done()
	return n.confirmClock()
}

func (n *Node) ConfirmSingle() error {
	done, ok := n.enterTask()
	if !ok {
		return errClosing
	}
	defer done()
	n.mu.Lock()
	n.second.Confirm()
	left := n.blockedLocked()
	n.mu.Unlock()
	n.changed.Store(true)
	if err := n.save(); err != nil {
		return err
	}
	n.log("confirmed", obj{"what": "single"})
	n.tell(left)
	if err := n.signRecords(); err != nil {
		return err
	}
	n.publishSoon()
	return nil
}

func (n *Node) LeaveOffline() error {
	done, ok := n.enterTask()
	if !ok {
		return errClosing
	}
	defer done()
	if !n.leaving.CompareAndSwap(false, true) {
		return nil
	}
	n.rest()
	n.signing.Lock()
	defer n.signing.Unlock()
	n.mu.Lock()
	var list []*own
	for _, o := range n.records {
		if !o.foreign {
			list = append(list, o)
		}
	}
	n.mu.Unlock()
	left := make([]*unfinished, len(list))
	gone := []obj{}
	for i, x := range list {
		left[i] = &unfinished{Type: x.rec.Type, Slot: slotName(x.rec)}
		o := maps.Clone(x.rec.Obj)
		o["withdrawn"] = true
		if x.rec.Type == "wwap.node" {
			withdrawNode(o)
		}
		r, err := n.signSlot(o, true)
		if err != nil {
			return err
		}
		if err := n.keepOwn(r, true); err != nil {
			return err
		}
		left[i].Revision = r.Str("revision")
		gone = append(gone, r.Obj)
	}
	return n.finish(left, gone, 0)
}
