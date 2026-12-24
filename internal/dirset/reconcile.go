package dirset

import (
	"errors"
	"slices"
	"time"
)

const (
	maxSessionProbes   = 200000
	maxSnapshotRestart = 4
)

type ReconcileStats struct {
	Turns        int
	Rounds       int
	Restarts     int
	TotalBytes   int64
	NamesListed  int
	NamesMissing int
	NamesToOffer int
}

type StepKind int

const (
	StepDone StepKind = iota
	StepOpenSnapshot
	StepProbeChildren
	StepListRegion
	StepFetchMissing
	StepOfferMissing
)

type ReconcileStep struct {
	Kind           StepKind
	RemoteSnapshot Digest
	Region         Region
	Cursor         uint32
	Limit          int
	FetchNames     []Digest
	OfferNames     []Digest
}

type pendingList struct {
	region        Region
	cursor        uint32
	expectedCount uint64
	expectedRoot  Digest
	remoteNames   []Digest
}

// Reconciler is a resumable, snapshot-pinned 16-way reconciliation state machine.
// Any local or remote snapshot change or expiry restarts cleanly from "/0".
type Reconciler struct {
	local         *Directory
	bidirectional bool

	localSnapID  Digest
	localSnapExp time.Time
	localNames   []Digest
	localGen     uint64
	localCount   uint64
	localRoot    Digest

	remoteSnapID  Digest
	remoteSnapExp time.Time
	remoteOpened  bool

	probeQueue  []Region
	listQueue   []pendingList
	fetchQueue  []Digest
	offerQueue  []Digest
	fetchSeen   map[Digest]struct{}
	offerSeen   map[Digest]struct{}
	fetched     map[Digest]struct{}
	done        bool
	totalProbes int
	totalNames  int
	restarts    int
	stats       ReconcileStats
}

func NewReconciler(local *Directory, bidirectional bool) (*Reconciler, error) {
	if local == nil || !local.Enabled() {
		return nil, ErrDisabled
	}
	r := &Reconciler{
		local: local, bidirectional: bidirectional,
		fetchSeen: map[Digest]struct{}{}, offerSeen: map[Digest]struct{}{},
		fetched: map[Digest]struct{}{},
	}
	if err := r.resetLocalSnapshot(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Reconciler) resetLocalSnapshot() error {
	sum, err := r.local.OpenSnapshot()
	if err != nil {
		return err
	}
	var (
		names []Digest
		gen   uint64
		ok    bool
	)
	r.local.withMu(func() {
		if snap, exists := r.local.setSnapshots[sum.Snapshot]; exists {
			names, gen, ok = snap.Names, r.local.gen, true
		}
	})
	if !ok {
		return ErrSnapshotExpired
	}
	r.localSnapID, r.localSnapExp = sum.Snapshot, sum.ExpiresAt
	r.localNames, r.localGen, r.localCount, r.localRoot = names, gen, sum.Count, sum.Root
	r.remoteSnapID, r.remoteSnapExp, r.remoteOpened = Digest{}, time.Time{}, false
	r.probeQueue, r.listQueue, r.fetchQueue, r.offerQueue = nil, nil, nil, nil
	clear(r.fetchSeen)
	clear(r.offerSeen)
	clear(r.fetched)
	r.done = false
	r.totalProbes, r.totalNames = 0, 0
	return nil
}

func (r *Reconciler) Restart() error {
	if r == nil || r.local == nil || !r.local.Enabled() {
		return ErrDisabled
	}
	r.restarts++
	r.stats.Restarts++
	if r.restarts > maxSnapshotRestart {
		return ErrSnapshotExpired
	}
	return r.resetLocalSnapshot()
}

func (r *Reconciler) Done() bool {
	return r == nil || r.done
}

func (r *Reconciler) Stats() ReconcileStats {
	if r == nil {
		return ReconcileStats{}
	}
	return r.stats
}

func (r *Reconciler) PendingFetch() []Digest {
	if r == nil {
		return nil
	}
	return slices.Clone(r.fetchQueue)
}

// NextStep returns the next bounded network step, restarting cleanly from "/0"
// if either snapshot expires or an external local mutation occurs before completion.
func (r *Reconciler) NextStep(now time.Time, maxNames int) (ReconcileStep, error) {
	if r == nil || r.local == nil || !r.local.Enabled() {
		return ReconcileStep{}, ErrDisabled
	}
	if r.done {
		return ReconcileStep{Kind: StepDone}, nil
	}
	if maxNames <= 0 || maxNames > MaxNamesPerTurn {
		maxNames = MaxNamesPerTurn
	}
	if !now.Before(r.localSnapExp) || (r.remoteOpened && !r.remoteSnapExp.IsZero() && !now.Before(r.remoteSnapExp)) {
		if err := r.Restart(); err != nil {
			return ReconcileStep{}, err
		}
	}
	var (
		changed bool
		ok      bool
	)
	nowSec := now.UTC().Truncate(time.Second)
	r.local.withMu(func() {
		if r.local.enabled {
			changed, ok = r.localChangedLocked(nowSec), true
		}
	})
	if !ok {
		return ReconcileStep{}, ErrDisabled
	}
	if changed {
		if r.remoteOpened {
			if err := r.Restart(); err != nil {
				return ReconcileStep{}, err
			}
		} else if err := r.resetLocalSnapshot(); err != nil {
			return ReconcileStep{}, err
		}
	}
	switch {
	case !r.remoteOpened:
		return ReconcileStep{Kind: StepOpenSnapshot, Region: WholeSpace, Limit: min(LeafLimit, maxNames)}, nil
	case len(r.probeQueue) > 0:
		return ReconcileStep{Kind: StepProbeChildren, RemoteSnapshot: r.remoteSnapID, Region: r.probeQueue[0], Limit: 1}, nil
	case len(r.listQueue) > 0:
		t := r.listQueue[0]
		return ReconcileStep{Kind: StepListRegion, RemoteSnapshot: r.remoteSnapID, Region: t.region, Cursor: t.cursor, Limit: maxNames}, nil
	case len(r.fetchQueue) > 0:
		n := min(len(r.fetchQueue), min(LeafLimit, maxNames))
		return ReconcileStep{Kind: StepFetchMissing, RemoteSnapshot: r.remoteSnapID, Region: WholeSpace, FetchNames: slices.Clone(r.fetchQueue[:n]), Limit: n}, nil
	case len(r.offerQueue) > 0:
		n := min(len(r.offerQueue), min(LeafLimit, maxNames))
		return ReconcileStep{Kind: StepOfferMissing, RemoteSnapshot: r.remoteSnapID, Region: WholeSpace, OfferNames: slices.Clone(r.offerQueue[:n]), Limit: n}, nil
	default:
		r.done = true
		return ReconcileStep{Kind: StepDone}, nil
	}
}

func (r *Reconciler) localChangedLocked(nowSec time.Time) bool {
	all := r.local.sortedCurrentNamesLocked(nowSec)
	if r.local.gen == r.localGen && slices.Equal(all, r.localNames) {
		return false
	}
	if len(r.fetched) == 0 {
		return true
	}
	if r.local.gen < r.localGen || r.local.gen-r.localGen > uint64(len(r.fetched)) {
		return true
	}
	var displaced map[Digest]struct{}
	ensureDisplaced := func() {
		if displaced != nil {
			return
		}
		displaced = make(map[Digest]struct{}, len(r.fetched))
		for nm := range r.fetched {
			rec, ok := r.local.byName[nm]
			if !ok {
				continue
			}
			st := r.local.slots[rec.Slot]
			if st == nil {
				continue
			}
			if st.prevName != (Digest{}) {
				displaced[st.prevName] = struct{}{}
			}
			if st.contradicted {
				for _, cr := range st.records {
					displaced[cr.Name] = struct{}{}
				}
			}
		}
	}
	i, j := 0, 0
	for i < len(r.localNames) && j < len(all) {
		switch c := r.localNames[i].Compare(all[j]); {
		case c == 0:
			i++
			j++
		case c > 0:
			if _, ok := r.fetched[all[j]]; !ok {
				return true
			}
			j++
		default:
			ensureDisplaced()
			if _, ok := displaced[r.localNames[i]]; !ok {
				return true
			}
			i++
		}
	}
	for ; j < len(all); j++ {
		if _, ok := r.fetched[all[j]]; !ok {
			return true
		}
	}
	for ; i < len(r.localNames); i++ {
		ensureDisplaced()
		if _, ok := displaced[r.localNames[i]]; !ok {
			return true
		}
	}
	return false
}

func (r *Reconciler) ApplyOpenSnapshot(snapID Digest, expiresAt time.Time, remCount uint64, remRoot Digest, inlineNames []Digest) error {
	if r == nil {
		return ErrDisabled
	}
	if remCount > MaxTotalNames {
		return ErrTooManyNames
	}
	if remCount == 0 && remRoot != EmptyRoot {
		return ErrBindingMismatch
	}
	r.stats.Rounds++
	r.remoteSnapID, r.remoteSnapExp, r.remoteOpened = snapID, expiresAt, true

	localCount, localRoot := uint64(len(r.localNames)), TreeRoot(r.localNames)
	if localCount == remCount && localRoot == remRoot {
		return nil
	}
	if remCount == 0 {
		return r.offerAll(r.localNames)
	}
	if len(inlineNames) > 0 && uint64(len(inlineNames)) == remCount {
		for i, nm := range inlineNames {
			if !RegionContains(WholeSpace, nm) {
				return ErrBindingMismatch
			}
			if i > 0 && nm.Compare(inlineNames[i-1]) <= 0 {
				return ErrMalformed
			}
		}
		if TreeRoot(inlineNames) != remRoot {
			return ErrBindingMismatch
		}
		r.stats.NamesListed += len(inlineNames)
		return r.diffSorted(r.localNames, inlineNames)
	}
	if localCount == 0 || (localCount <= LeafLimit && remCount <= LeafLimit) {
		r.listQueue = append(r.listQueue, pendingList{region: WholeSpace, expectedCount: remCount, expectedRoot: remRoot})
		return nil
	}
	r.probeQueue = append(r.probeQueue, WholeSpace)
	return nil
}

func (r *Reconciler) ApplyProbeChildren(remoteSnapID Digest, parent Region, children [16]ChildSummary) error {
	if r == nil {
		return ErrDisabled
	}
	if len(r.probeQueue) == 0 || r.probeQueue[0] != parent {
		return ErrBindingMismatch
	}
	if remoteSnapID != r.remoteSnapID {
		return ErrSnapshotExpired
	}
	r.stats.Rounds++
	r.totalProbes += 16
	if r.totalProbes > maxSessionProbes {
		return ErrTooManyNames
	}
	wantChildren, err := Split16(parent)
	if err != nil {
		return err
	}
	r.probeQueue = r.probeQueue[1:]
	localParent := sliceForRegion(r.localNames, parent)
	for i, c := range children {
		if c.Region != wantChildren[i] || (c.Count == 0 && c.Root != EmptyRoot) {
			return ErrBindingMismatch
		}
		if c.Count > MaxTotalNames {
			return ErrTooManyNames
		}
		localSub := sliceForRegion(localParent, c.Region)
		localCount := uint64(len(localSub))
		if localCount == c.Count && TreeRoot(localSub) == c.Root {
			continue
		}
		if c.Count == 0 {
			if err := r.offerAll(localSub); err != nil {
				return err
			}
			continue
		}
		if localCount == 0 || (localCount <= LeafLimit && c.Count <= LeafLimit) || c.Region.Bits >= MaxRegionBits {
			r.listQueue = append(r.listQueue, pendingList{region: c.Region, expectedCount: c.Count, expectedRoot: c.Root})
		} else {
			r.probeQueue = append(r.probeQueue, c.Region)
		}
	}
	return nil
}

func (r *Reconciler) ApplyListPage(page ListPage) error {
	if r == nil {
		return ErrDisabled
	}
	if len(r.listQueue) == 0 {
		return ErrBindingMismatch
	}
	if page.Snapshot != r.remoteSnapID {
		return ErrSnapshotExpired
	}
	r.stats.Rounds++
	task := &r.listQueue[0]
	if page.TotalCount != task.expectedCount {
		return ErrBindingMismatch
	}
	end := uint64(task.cursor) + uint64(len(page.Names))
	if end > page.TotalCount || uint64(page.NextOffset) != end ||
		(page.More && (len(page.Names) == 0 || end >= page.TotalCount)) ||
		(!page.More && end != page.TotalCount) {
		return ErrMalformed
	}
	for _, nm := range page.Names {
		if !RegionContains(task.region, nm) {
			return ErrBindingMismatch
		}
		if len(task.remoteNames) > 0 && nm.Compare(task.remoteNames[len(task.remoteNames)-1]) <= 0 {
			return ErrMalformed
		}
		task.remoteNames = append(task.remoteNames, nm)
	}
	r.stats.NamesListed += len(page.Names)
	task.cursor = page.NextOffset
	if page.More {
		return nil
	}
	if uint64(len(task.remoteNames)) != task.expectedCount || TreeRoot(task.remoteNames) != task.expectedRoot {
		return ErrBindingMismatch
	}
	if err := r.diffSorted(sliceForRegion(r.localNames, task.region), task.remoteNames); err != nil {
		return err
	}
	r.listQueue = r.listQueue[1:]
	return nil
}

func (r *Reconciler) MarkFetched(count int) {
	if r != nil && count > 0 {
		n := min(count, len(r.fetchQueue))
		for _, nm := range r.fetchQueue[:n] {
			r.fetched[nm] = struct{}{}
		}
		r.fetchQueue = r.fetchQueue[n:]
	}
}

func (r *Reconciler) MarkOffered(count int) {
	if r != nil && count > 0 {
		r.offerQueue = r.offerQueue[min(count, len(r.offerQueue)):]
	}
}

func (r *Reconciler) diffSorted(local, remote []Digest) error {
	i, j := 0, 0
	for i < len(local) && j < len(remote) {
		switch c := local[i].Compare(remote[j]); {
		case c == 0:
			i++
			j++
		case c < 0:
			if err := r.enqueueOffer(local[i]); err != nil {
				return err
			}
			i++
		default:
			if err := r.enqueue(&r.fetchQueue, r.fetchSeen, &r.stats.NamesMissing, remote[j]); err != nil {
				return err
			}
			j++
		}
	}
	if err := r.offerAll(local[i:]); err != nil {
		return err
	}
	for ; j < len(remote); j++ {
		if err := r.enqueue(&r.fetchQueue, r.fetchSeen, &r.stats.NamesMissing, remote[j]); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) offerAll(names []Digest) error {
	for _, nm := range names {
		if err := r.enqueueOffer(nm); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) enqueueOffer(d Digest) error {
	if !r.bidirectional {
		return nil
	}
	return r.enqueue(&r.offerQueue, r.offerSeen, &r.stats.NamesToOffer, d)
}

func (r *Reconciler) enqueue(q *[]Digest, seen map[Digest]struct{}, stat *int, d Digest) error {
	if _, ok := seen[d]; ok {
		return nil
	}
	if r.totalNames+1 > MaxTotalNames {
		return ErrTooManyNames
	}
	r.totalNames++
	seen[d] = struct{}{}
	*q = append(*q, d)
	*stat++
	return nil
}

// ReconcileInMemory runs a committed-snapshot reconciliation between local and remote
// directories through remote.Find, checking every fetched record via local.Put.
func ReconcileInMemory(local, remote *Directory, bidirectional bool, maxNamesPerTurn int) (ReconcileStats, error) {
	rec, err := NewReconciler(local, bidirectional)
	if err != nil {
		return ReconcileStats{}, err
	}
	for range 50000 {
		step, err := rec.NextStep(local.cfg.Clock(), maxNamesPerTurn)
		if err != nil {
			return rec.Stats(), err
		}
		switch step.Kind {
		case StepDone:
			return rec.Stats(), nil
		case StepOpenSnapshot, StepProbeChildren, StepListRegion:
			req := FindRequest{
				Mesh: remote.cfg.Mesh, Region: step.Region.String(), Types: []string{ListingRecordType},
				Cursor: int(step.Cursor), Limit: max(step.Limit, 1), Children: step.Kind == StepProbeChildren,
			}
			if step.Kind != StepOpenSnapshot {
				req.Snapshot = step.RemoteSnapshot.String()
			}
			resp, err := remote.Find(req)
			if errors.Is(err, ErrSnapshotExpired) {
				if err := rec.Restart(); err != nil {
					return rec.Stats(), err
				}
				continue
			}
			if err != nil {
				return rec.Stats(), err
			}
			snapID, err := ParseDigest(resp.Reconcile.Snapshot)
			if err != nil {
				return rec.Stats(), err
			}
			switch step.Kind {
			case StepOpenSnapshot:
				root, err := ParseDigest(resp.Reconcile.Root)
				if err != nil {
					return rec.Stats(), err
				}
				var inline []Digest
				if !resp.More && uint64(len(resp.Items)) == resp.Reconcile.Count {
					inline = resp.Items
				}
				err = rec.ApplyOpenSnapshot(snapID, resp.Reconcile.ExpiresAt, resp.Reconcile.Count, root, inline)
			case StepProbeChildren:
				if len(resp.Reconcile.Children) != 16 {
					return rec.Stats(), ErrMalformed
				}
				var children [16]ChildSummary
				copy(children[:], resp.Reconcile.Children)
				err = rec.ApplyProbeChildren(snapID, step.Region, children)
			case StepListRegion:
				err = rec.ApplyListPage(ListPage{
					Snapshot: snapID, ExpiresAt: resp.Reconcile.ExpiresAt, TotalCount: resp.Reconcile.Count,
					NextOffset: resp.Reconcile.Cursor, More: resp.More, Names: resp.Items,
				})
			}
			if err != nil {
				return rec.Stats(), err
			}
		case StepFetchMissing:
			advanced := 0
			for _, nm := range step.FetchNames {
				item, ok := remote.Get(nm)
				if !ok || item.Name != nm {
					rec.MarkFetched(advanced)
					return rec.Stats(), ErrBindingMismatch
				}
				if _, err := local.Put(item); err != nil && !(errors.Is(err, ErrNotCurrent) && item.InPeriod(local.cfg.Clock())) {
					rec.MarkFetched(advanced)
					return rec.Stats(), err
				}
				advanced++
			}
			rec.MarkFetched(advanced)
		case StepOfferMissing:
			advanced, restarted := 0, false
			for _, nm := range step.OfferNames {
				item, ok := local.Get(nm)
				if !ok {
					rec.MarkOffered(advanced)
					if err := rec.Restart(); err != nil {
						return rec.Stats(), err
					}
					restarted = true
					break
				}
				if _, err := remote.Put(item); err != nil && !(errors.Is(err, ErrNotCurrent) && item.InPeriod(remote.cfg.Clock())) {
					rec.MarkOffered(advanced)
					return rec.Stats(), err
				}
				advanced++
			}
			if !restarted {
				rec.MarkOffered(advanced)
			}
		}
	}
	return rec.Stats(), ErrTooManyNames
}
