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
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// A topic lookup can see several revisions of one slot, in any order.
// Resolve replacements before filtering by topic or withdrawal (MSH-006/007).
type topicListings map[string]*topicListing

type topicListing struct {
	mark    mesh.Mark
	record  *wwap.Record
	from    string
	counted bool // A peer supplied the current result (MSH-033).
}

func (list topicListings) add(r *wwap.Record, from string, now time.Time) *topicListing {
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
	return item
}

func (item *topicListing) matches(topic string, now time.Time) bool {
	r := item.record
	return !item.mark.Contradicted() && r.Obj["withdrawn"] != true &&
		slices.Contains(r.Arr("topics"), any(topic)) && mesh.CheckPeriod(r, now) == nil
}

// Count a listing only once across peers. A withdrawal, a move to another
// topic or a contradiction can remove an earlier result during the search.
func (list topicListings) heard(topic string, r *wwap.Record, from string, now time.Time) int {
	item := list.add(r, from, now)
	active := item.matches(topic, now)
	if active == item.counted || (active && item.record.Digest() != r.Digest()) {
		return 0
	}
	item.counted = active
	if active {
		return 1
	}
	return -1
}

// A mark can change while the node is asking. Use the same check for
// the stopping rule and the result. The caller holds mu.
func (n *Node) currentListingLocked(slot string, item *topicListing, topic string, now time.Time) bool {
	if !item.matches(topic, now) {
		return false
	}
	mark := n.hold.MarkOf(slot, now)
	return mark == nil || mark.Revision < item.mark.Revision ||
		!mark.Contradicted() && mark.Compare(item.mark.Revision, item.record.Digest()) == "same"
}

func (n *Node) lostListings(list topicListings, topic string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	now, lost := n.clock.Now(), 0
	for slot, item := range list {
		if item.counted && !n.currentListingLocked(slot, item, topic, now) {
			item.counted = false
			lost++
		}
	}
	return lost
}

func (n *Node) topicItems(list topicListings, topic string) []any {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock.Now()
	items := []any{}
	for slot, item := range list {
		if !n.currentListingLocked(slot, item, topic, now) {
			continue
		}
		r := item.record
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

// A find reply can name more listings than it can carry (MSH-022).
type listedTopicItem struct {
	peer mesh.Peer
	page *answer
	item obj
}

// Fetch from the holder that named the listing. If its signing evidence
// did not come with the page, ask that same holder under the issuer's key.
func (n *Node) readListing(ctx context.Context, target mesh.Region, x listedTopicItem) *answer {
	name := x.item["name"].(string)
	raw, err := n.get(ctx, x.peer, name)
	if err != nil {
		return nil
	}
	from := group(x.page.used, x.page.ip)
	r, err := foreignRecord(n, "listing/get", from, raw, "wwap.listing")
	if err != nil || r.Digest() != name || mesh.CheckPeriod(r, n.clock.Now()) != nil {
		return nil
	}
	region := shortened(target, x.peer.Region)
	check := func(ev obj) (*answer, bool) {
		var good *wwap.Record
		var err error
		if foreign(n, "listing/check", from, raw, true, func() {
			good, err = mesh.CheckRetrieved(r, x.item, region, ev, n.hold, n.clock.Now())
		}) || err != nil {
			return nil, false
		}
		if good == nil {
			return nil, true
		}
		a := &mesh.Answer{Records: []*wwap.Record{good}, Evidence: ev}
		return &answer{a, x.page.used, x.page.reply}, false
	}
	if got, retry := check(x.page.Evidence); !retry {
		return got
	}
	id := r.Str("issuer")
	where := shortened(mesh.OfKey(mesh.KeyOf("id", id)), x.peer.Region)
	ev, err := n.ask(ctx, x.peer, question{region: &where, types: []string{"wwap.delegation", "wwap.identity", "wwap.revocation"}, limit: 64, bytes: 262144})
	if err != nil {
		return nil
	}
	got, _ := check(ev.EvidenceOf(id))
	return got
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
	seen := map[string]bool{}
	key := mesh.KeyOf("topic", topic)
	local, _ := n.localAnswer(key, []string{"wwap.listing"})
	for _, r := range local {
		list.add(r, "own store", n.clock.Now())
		seen[r.Digest()] = true
	}
	saved, unread := true, false
	var lookup *mesh.Lookup
	if n.running.Load() {
		var pending []listedTopicItem
		take := func(p mesh.Peer, a *answer) int {
			if !n.updateKnownListings(a) {
				saved = false
			}
			found := 0
			for _, r := range a.Records {
				if r.Type == "wwap.listing" {
					seen[r.Digest()] = true
					found += list.heard(topic, r, p.ID, n.clock.Now())
				}
			}
			return found
		}
		// Read names after all open questions finish. If a withdrawal takes
		// away the last required result, continue the same lookup with the
		// same budget. Another holder may supply a copy after a miss.
		tried := map[[2]string]bool{}
		readNames := func() int {
			change := 0
			for _, x := range pending {
				name := x.item["name"].(string)
				pair := [2]string{x.peer.ID, name}
				if seen[name] || tried[pair] {
					continue
				}
				if len(tried) == 64 || ctx.Err() != nil {
					break
				}
				tried[pair] = true
				if a := n.readListing(ctx, mesh.OfKey(key), x); a != nil {
					change += take(x.peer, a)
				}
			}
			return change - n.lostListings(list, topic)
		}
		lookup = n.lookup(ctx, key, []string{"wwap.listing"}, mesh.Goal{Wanted: 64}, readNames, func(p mesh.Peer, a *answer) (uint64, int, bool) {
			for _, item := range a.Unsent {
				pending = append(pending, listedTopicItem{p, a, item})
			}
			return 0, take(p, a), false
		})
		unread = slices.ContainsFunc(pending, func(x listedTopicItem) bool {
			return !seen[x.item["name"].(string)]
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
		_, groups, asked, any := lookup.Result()
		localOnly = !any
		out["nodes_asked"], out["address_groups"] = asked, groups
		// "stopped" is a diagnostic, not a lookup end. A caller can also
		// stop while a last answer is in flight after reaching the goal.
		out["incomplete"] = unread || !lookup.Over() || lookup.End() == mesh.EndLimit || ctx.Err() != nil
		if len(items) == 0 {
			out["report"] = notFound(lookup)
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
