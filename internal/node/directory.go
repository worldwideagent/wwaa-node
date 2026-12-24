package node

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/dirset"
	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	// Byte reserves inside MSH-036 action limits (65,536 when live < 4; 262,144 when live >= 4).
	dirPinnedReserve     = 8 * 1024  // known peer with TLS pin (unsigned answer)
	dirUnknownReserve    = 22 * 1024 // unpinned/unknown peer (ML-DSA-65 signed answer + evidence ~15-20 KiB)
	dirReconcileEvery    = 10 * time.Minute
	dirHeadExchangeN     = 16
	dirMaxPeerSess       = 64
	dirMaxExtraPeers     = 1024
	dirMaxStateFileBytes = 32 << 20
)

type dirFileState struct {
	Durable   dirset.DurableState    `json:"durable"`
	Heads     []dirset.DirectoryHead `json:"heads,omitempty"`
	Restoring bool                   `json:"restoring,omitempty"`
}

type dirPeerSession struct {
	peer       mesh.Peer
	reconciler *dirset.Reconciler
	lastTry    time.Time
	lastDone   time.Time
	failed     bool
}

type dirState struct {
	set             *dirset.Directory
	heads           *dirset.HeadStore
	persistMu       sync.Mutex
	lastHoldChanged uint64
	lastSyncAt      time.Time
	lastSyncErr     error
	restoring       atomic.Bool
	sessions        map[string]*dirPeerSession
	extraPeers      []mesh.Peer
	lastHeadTry     time.Time
	lastExchangeAt  map[string]time.Time
}

func (n *Node) dirFile() string { return filepath.Join(n.cfg.Dir, "dirset.json") }

// dirLock runs fn with n.mu held and unlocked via defer so a panic never leaves n.mu locked.
func (n *Node) dirLock(fn func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	fn()
}

// syncRecordsFile fsyncs records.jsonl outside n.mu before releasing durable promise receipts.
func (n *Node) syncRecordsFile() error {
	f, err := os.Open(filepath.Join(n.cfg.Dir, "records.jsonl"))
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (n *Node) initDirectory(now time.Time) error {
	maxNames := dirset.MaxTotalNames
	if n.cfg.MaxRecords > 0 && n.cfg.MaxRecords < maxNames {
		maxNames = n.cfg.MaxRecords
	}
	ds := &dirState{
		heads:          dirset.NewHeadStore(),
		sessions:       map[string]*dirPeerSession{},
		lastExchangeAt: map[string]time.Time{},
	}
	dir, err := dirset.NewDirectory(dirset.Config{
		Issuer: n.self.ID, Mesh: n.cfg.Mesh, Clock: n.clock.Now,
		Sign: n.dirSignBytes, Verify: n.dirVerifyBytes, PersistState: n.dirPersistDurable, MaxNames: maxNames,
	})
	if err != nil {
		return err
	}
	dir.Enable()
	ds.set = dir
	n.dir = ds
	n.hold.Reserved = ds.set.HasActivePromise

	if f, err := os.Open(n.dirFile()); err == nil {
		b, rerr := io.ReadAll(io.LimitReader(f, dirMaxStateFileBytes+1))
		_ = f.Close()
		if rerr != nil {
			return fmt.Errorf("%s cannot be read: %w", n.dirFile(), rerr)
		}
		if int64(len(b)) > dirMaxStateFileBytes {
			return fmt.Errorf("%s exceeds %d byte limit", n.dirFile(), dirMaxStateFileBytes)
		}
		var st dirFileState
		if err := json.Unmarshal(b, &st); err != nil {
			return fmt.Errorf("%s cannot be understood: %w", n.dirFile(), err)
		}
		if len(st.Durable.TopicHeads) > dirset.MaxTrackedTopics || len(st.Durable.Promises) > maxNames ||
			len(st.Durable.Receipts) > maxNames || len(st.Heads) > dirset.MaxTotalStoredHeads {
			return fmt.Errorf("%s exceeds directory state limits", n.dirFile())
		}
		ds.set.RestoreDurable(st.Durable)
		ds.heads.Import(st.Heads)
		ds.restoring.Store(st.Restoring)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%s cannot be read: %w", n.dirFile(), err)
	}

	if n.hold.Damaged > 0 || !n.second.MaySign() || n.covers.Full {
		ds.restoring.Store(true)
	}
	n.dirLock(func() {
		_ = n.dirSyncLocked(now)
		if ds.set.UnrecoveredPromises() > 0 {
			ds.restoring.Store(true)
		}
		n.dirUpdateHeadBlockLocked(now)
	})
	return nil
}

// dirPersistDurable atomically persists dirset.json before releasing a held receipt or head.
func (n *Node) dirPersistDurable(durable dirset.DurableState) error {
	if n.dir == nil {
		return nil
	}
	n.dir.persistMu.Lock()
	defer n.dir.persistMu.Unlock()
	b, err := json.Marshal(dirFileState{Durable: durable, Heads: n.dir.heads.Export(), Restoring: n.dir.restoring.Load()})
	if err != nil {
		return err
	}
	return writeFileMode(n.dirFile(), b, n.cfg.Real)
}

func (n *Node) saveDirectory() error {
	if n.dir == nil {
		return nil
	}
	return n.dir.set.Persist()
}

// dirSignBytes signs WIR-011 signed bytes with the node's working key, respecting maySign().
func (n *Node) dirSignBytes(msg []byte) ([]byte, error) {
	var err error
	n.dirLock(func() { err = n.maySign() })
	if err != nil {
		return nil, err
	}
	var w *signer
	func() {
		n.self.mu.Lock()
		defer n.self.mu.Unlock()
		w = n.self.work
	}()
	sigVal, err := w.sign(msg)
	if err != nil {
		return nil, err
	}
	return wwap.Canonical([]any{obj{"suite": w.suite, "key_id": w.keyID, "value": base64.RawURLEncoding.EncodeToString(sigVal)}})
}

func (n *Node) dirEvidenceStore(issuer string, extraEv obj) *wwap.Store {
	store := wwap.NewStore(Policy())
	var heldEv obj
	n.dirLock(func() { heldEv = n.hold.EvidenceFor(issuer) })
	now := n.clock.Now()
	for _, em := range []obj{heldEv, extraEv} {
		if em != nil {
			if ev, err := wwap.ParseEvidence(em); err == nil {
				_ = store.Merge(ev, now)
			}
		}
	}
	if issuer == n.self.ID {
		if ev, err := wwap.ParseEvidence(n.self.EvidenceSnapshot()); err == nil {
			_ = store.Merge(ev, now)
		}
	}
	return store
}

func (n *Node) dirVerifyBytes(issuer string, msg, sig []byte) error {
	return n.dirVerifyWithEvidence(issuer, msg, sig, nil)
}

func (n *Node) dirVerifyWithEvidence(issuer string, msg, sig []byte, extraEv obj) error {
	if len(sig) == 0 {
		return dirset.ErrInvalidSignature
	}
	v, err := wwap.ParseStrict(sig)
	if err != nil {
		return dirset.ErrInvalidSignature
	}
	sigs, ok := v.([]any)
	if !ok || len(sigs) == 0 {
		return dirset.ErrInvalidSignature
	}
	sep := slices.Index(msg, 0)
	if sep <= 0 || sep >= len(msg)-1 {
		return dirset.ErrMalformed
	}
	recVal, err := wwap.ParseStrict(msg[sep+1:])
	if err != nil {
		return dirset.ErrMalformed
	}
	recMap, ok := recVal.(obj)
	if !ok {
		return dirset.ErrMalformed
	}
	recMap["signatures"] = sigs
	recType, _ := recMap["type"].(string)
	recVer, _ := recMap["version"].(int64)
	if fmt.Sprintf("%s/%d", recType, recVer) != string(msg[:sep]) {
		return dirset.ErrBindingMismatch
	}
	at := n.clock.Now()
	for _, field := range []string{"issued_at", "as_of"} {
		if ts, ok := recMap[field].(string); ok {
			if t, err := wwap.ParseInstant(ts); err == nil {
				at = t
				break
			}
		}
	}
	store := n.dirEvidenceStore(issuer, extraEv)
	if store.ForkOf(issuer) != nil {
		return dirset.ErrInvalidSignature
	}
	evOf := store.EvidenceOf(issuer)
	if len(evOf.IdentityRecords) == 0 {
		return dirset.ErrInvalidSignature
	}
	rec := &wwap.Record{Type: recType, Version: recVer, Obj: recMap}
	slotted := wwap.Slotted(recType)
	for _, del := range evOf.Delegations {
		keyObj := del.Map("key")
		kid, _ := keyObj["key_id"].(string)
		if kid == "" || !at.Before(del.Time("expires_at")) || !store.RightUntil(recType, issuer, []string{kid}, slotted, at).After(at) {
			continue
		}
		if wwap.VerifyHolder(rec, &wwap.Record{Obj: obj{"holder": keyObj}}, Policy(), at) == nil {
			return nil
		}
	}
	if curID := store.Current(issuer); curID != nil {
		for _, k := range curID.Arr("keys") {
			if wwap.VerifyHolder(rec, &wwap.Record{Obj: obj{"holder": k}}, Policy(), at) == nil {
				return nil
			}
		}
	}
	return dirset.ErrInvalidSignature
}

// dirSyncLocked mirrors current verified wwap.listing records from n.hold into n.dir.set,
// reconciling additions, removals, and time-based holder changes. Caller holds n.mu.
func (n *Node) dirSyncLocked(now time.Time) error {
	if n.dir == nil {
		return nil
	}
	ch := n.hold.Changed()
	nowSec := now.UTC().Truncate(time.Second)
	if ch == n.dir.lastHoldChanged && n.dir.lastHoldChanged != 0 && n.dir.lastSyncErr == nil && nowSec.Equal(n.dir.lastSyncAt) {
		return nil
	}
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	present := map[dirset.Digest]struct{}{}
	mirrorOne := func(name string) *wwap.Record {
		raw, ok := n.hold.Get(name)
		if !ok {
			recordErr(fmt.Errorf("missing listing %s in holder", name))
			return nil
		}
		r, err := wwap.ParseRecord(raw, dirset.ListingRecordType)
		if err != nil {
			recordErr(fmt.Errorf("parse listing %s: %w", name, err))
			return nil
		}
		drec, err := wwapToDirRecord(r, raw)
		if err != nil {
			recordErr(fmt.Errorf("convert listing %s: %w", name, err))
			return nil
		}
		if _, err := n.dir.set.Put(drec); err != nil && !errors.Is(err, dirset.ErrNotCurrent) {
			recordErr(fmt.Errorf("mirror listing %s: %w", name, err))
			return nil
		}
		present[drec.Name] = struct{}{}
		return r
	}
	for _, h := range n.hold.Records(now) {
		if h.Type != dirset.ListingRecordType {
			continue
		}
		if nm, err := dirset.ParseDigest(h.Name); err == nil && n.dir.set.HasStored(nm) && ch == n.dir.lastHoldChanged && n.dir.lastSyncErr == nil {
			present[nm] = struct{}{}
			continue
		}
		if r := mirrorOne(h.Name); r != nil {
			if mark := n.hold.MarkOf(mesh.SlotOf(r), now); mark != nil && mark.Contradicted() {
				for _, other := range mark.Names {
					if other != h.Name && n.hold.Has(other) {
						mirrorOne(other)
					}
				}
			}
		}
	}
	if firstErr == nil {
		n.dir.set.RetainOnly(present)
	}
	n.dir.lastSyncErr = firstErr
	if firstErr == nil {
		n.dir.lastHoldChanged = ch
		n.dir.lastSyncAt = nowSec
	}
	return firstErr
}

func wwapToDirRecord(r *wwap.Record, raw []byte) (dirset.Record, error) {
	name, err := dirset.ParseDigest(r.Digest())
	if err != nil {
		return dirset.Record{}, err
	}
	rev, err := strconv.ParseUint(r.Str("revision"), 10, 64)
	if err != nil {
		return dirset.Record{}, err
	}
	rawTopics := r.Arr("topics")
	topics := make([]string, 0, len(rawTopics))
	for _, t := range rawTopics {
		if s, ok := t.(string); ok {
			topics = append(topics, s)
		}
	}
	return dirset.Record{
		Slot: dirset.Slot{Issuer: r.Str("issuer"), ListingID: r.Str("listing_id")}, Revision: rev,
		Name: name, Topics: topics, Withdrawn: r.Obj["withdrawn"] == true,
		IssuedAt: r.Time("issued_at"), ExpiresAt: r.Time("expires_at"), Body: slices.Clone(raw),
	}, nil
}

// dirUpdateHeadBlockLocked enforces restoration, mirror, and promise guards. Caller holds n.mu.
func (n *Node) dirUpdateHeadBlockLocked(now time.Time) {
	if n.dir == nil {
		return
	}
	if err := n.maySign(); err != nil {
		n.dir.set.SetHeadBlocked(true, err.Error())
		return
	}
	if n.dir.lastSyncErr != nil {
		n.dir.set.SetHeadBlocked(true, "directory mirror incomplete: "+n.dir.lastSyncErr.Error())
		return
	}
	if n.covers.Full {
		n.dir.restoring.Store(true)
		n.dir.set.SetHeadBlocked(true, "store is full (MSH-037)")
		return
	}
	if missing := n.dir.set.UnrecoveredPromises(); missing > 0 {
		n.dir.restoring.Store(true)
		n.dir.set.SetHeadBlocked(true, fmt.Sprintf("%d active promises not yet recovered", missing))
		return
	}
	if n.dir.restoring.Load() {
		if !n.covers.Covers(n.table.Own(), now) {
			n.dir.set.SetHeadBlocked(true, "MSH-037 coverage not yet restored")
			return
		}
		n.dir.restoring.Store(false)
	}
	n.dir.set.SetHeadBlocked(false, "")
}

func (n *Node) dirTickLocked(now time.Time) {
	if n.dir == nil {
		return
	}
	_ = n.dirSyncLocked(now)
	n.dir.set.Prune()
	n.dirUpdateHeadBlockLocked(now)
}

func (n *Node) SetDirectoryPeers(peers []mesh.Peer) {
	if n.dir == nil {
		return
	}
	if len(peers) > dirMaxExtraPeers {
		peers = peers[:dirMaxExtraPeers]
	}
	n.dirLock(func() { n.dir.extraPeers = slices.Clone(peers) })
}

func (n *Node) recordDirExchangeLocked(peerID string, now time.Time) {
	if _, exists := n.dir.lastExchangeAt[peerID]; !exists && len(n.dir.lastExchangeAt) >= dirMaxPeerSess {
		for id, t := range n.dir.lastExchangeAt {
			if now.Sub(t) >= dirReconcileEvery {
				delete(n.dir.lastExchangeAt, id)
			}
		}
		if len(n.dir.lastExchangeAt) >= dirMaxPeerSess {
			var oldest string
			var oldestAt time.Time
			for id, t := range n.dir.lastExchangeAt {
				if oldest == "" || t.Before(oldestAt) {
					oldest, oldestAt = id, t
				}
			}
			delete(n.dir.lastExchangeAt, oldest)
		}
	}
	n.dir.lastExchangeAt[peerID] = now
}

func (n *Node) dirWorkDueLocked(now time.Time) bool {
	if n.dir == nil {
		return false
	}
	if n.dir.lastHeadTry.IsZero() || now.Sub(n.dir.lastHeadTry) >= dirset.HeadMinInterval {
		return true
	}
	for _, s := range n.dir.sessions {
		if !s.failed && s.reconciler != nil && !s.reconciler.Done() {
			return true
		}
	}
	return len(n.dirOrderedPeersLocked(now)) > 0
}

type rankedDirPeer struct {
	peer   mesh.Peer
	pinned bool
	known  bool
}

// dirOrderedPeersLocked orders directory peers: known pinned contacts first,
// then known unpinned contacts, then unknown peers (accepting null node regions).
func (n *Node) dirOrderedPeersLocked(now time.Time) []rankedDirPeer {
	seen := map[string]bool{n.self.ID: true}
	var out []rankedDirPeer
	hasPins := func(p mesh.Peer) bool {
		info := n.info[p.ID]
		return info != nil && slices.ContainsFunc(p.At, func(a mesh.Address) bool { return len(info.Pins[a.Address]) > 0 })
	}
	for _, c := range n.table.Contacts() {
		if seen[c.ID] || !c.Due(now) {
			continue
		}
		rec := n.hold.Current(c.ID, "wwap.node", now)
		if rec == nil || rec.Obj["withdrawn"] == true || !slices.Contains(rec.Arr("roles"), any("directory")) {
			continue
		}
		seen[c.ID] = true
		p := c.Peer()
		out = append(out, rankedDirPeer{peer: p, pinned: hasPins(p), known: true})
	}
	for _, p := range n.dir.extraPeers {
		if p.ID == "" || seen[p.ID] || len(p.At) == 0 {
			continue
		}
		seen[p.ID] = true
		known := n.table.Get(p.ID) != nil
		out = append(out, rankedDirPeer{peer: p, pinned: known && hasPins(p), known: known})
	}
	tier := func(r rankedDirPeer) int {
		if r.pinned {
			return 0
		}
		if r.known {
			return 1
		}
		return 2
	}
	slices.SortFunc(out, func(a, b rankedDirPeer) int {
		if c := cmp.Compare(tier(a), tier(b)); c != 0 {
			return c
		}
		sa, sb := n.dir.sessions[a.peer.ID], n.dir.sessions[b.peer.ID]
		aAct := sa != nil && !sa.failed && sa.reconciler != nil && !sa.reconciler.Done()
		bAct := sb != nil && !sb.failed && sb.reconciler != nil && !sb.reconciler.Done()
		if aAct != bAct {
			if aAct {
				return -1
			}
			return 1
		}
		var ta, tb int64
		if sa != nil {
			ta = sa.lastDone.UnixNano()
		}
		if sb != nil {
			tb = sb.lastDone.UnixNano()
		}
		return cmp.Or(cmp.Compare(ta, tb), cmp.Compare(a.peer.ID, b.peer.ID))
	})
	return out
}

// actDirectory is TaskDirectory (MSH-036): signs heads, reconciles pinned peers before
// unknown peers within action byte limits, and exchanges heads, resuming next turn.
func (n *Node) actDirectory(ctx context.Context) {
	if n.dir == nil {
		return
	}
	ctx = as(ctx, "directory", "timer")
	load := purposeOf(ctx).load

	var (
		now            time.Time
		syncErr        error
		shouldSignHead bool
		peers          []rankedDirPeer
	)
	n.dirLock(func() {
		now = n.clock.Now()
		syncErr = n.dirSyncLocked(now)
		n.dirUpdateHeadBlockLocked(now)
		shouldSignHead = syncErr == nil && (n.dir.lastHeadTry.IsZero() || now.Sub(n.dir.lastHeadTry) >= dirset.HeadMinInterval)
		if shouldSignHead {
			n.dir.lastHeadTry = now
		}
		peers = n.dirOrderedPeersLocked(now)
	})
	if syncErr != nil {
		n.fail("directory_sync", syncErr)
	}
	if shouldSignHead {
		if h, err := n.dir.set.SignHead(nil); err == nil {
			_, _ = n.dir.heads.Add(h, n.dirVerifyBytes)
		}
	}
	reserveOf := func(rp rankedDirPeer) int64 {
		if rp.pinned {
			return dirPinnedReserve
		}
		return dirUnknownReserve
	}
	for _, rp := range peers {
		if ctx.Err() != nil || !load.fits(reserveOf(rp)) {
			return
		}
		sess := n.getOrCreateDirSession(rp.peer, now)
		if sess == nil || (sess.reconciler.Done() && !sess.lastDone.IsZero() && now.Sub(sess.lastDone) < dirReconcileEvery) {
			continue
		}
		if sess.reconciler.Done() {
			rec, err := dirset.NewReconciler(n.dir.set, false)
			if err != nil {
				continue
			}
			sess.reconciler = rec
		}
		if n.runDirReconcileTurn(ctx, rp, sess, reserveOf(rp)) {
			return
		}
	}
	for _, rp := range peers {
		if ctx.Err() != nil || !load.fits(reserveOf(rp)) {
			return
		}
		var lastEx time.Time
		n.dirLock(func() { lastEx = n.dir.lastExchangeAt[rp.peer.ID] })
		if !lastEx.IsZero() && now.Sub(lastEx) < dirReconcileEvery {
			continue
		}
		_, err := n.exchangeHeadsWithPeer(ctx, rp.peer, !rp.pinned)
		if errors.Is(err, errLimit) {
			return
		}
		if err == nil {
			n.dirLock(func() { n.recordDirExchangeLocked(rp.peer.ID, n.clock.Now()) })
		}
	}
}

func (n *Node) getOrCreateDirSession(p mesh.Peer, now time.Time) *dirPeerSession {
	n.mu.Lock()
	defer n.mu.Unlock()
	if s := n.dir.sessions[p.ID]; s != nil {
		s.peer = p
		if s.failed && now.Sub(s.lastTry) >= dirReconcileEvery {
			s.failed = false
			if rec, err := dirset.NewReconciler(n.dir.set, false); err == nil {
				s.reconciler = rec
			}
		}
		if s.failed {
			return nil
		}
		return s
	}
	if len(n.dir.sessions) >= dirMaxPeerSess {
		var oldest string
		var oldestAt time.Time
		for id, s := range n.dir.sessions {
			if oldest == "" || s.lastTry.Before(oldestAt) {
				oldest, oldestAt = id, s.lastTry
			}
		}
		delete(n.dir.sessions, oldest)
	}
	rec, err := dirset.NewReconciler(n.dir.set, false)
	if err != nil {
		return nil
	}
	s := &dirPeerSession{peer: p, reconciler: rec}
	n.dir.sessions[p.ID] = s
	return s
}

func (n *Node) runDirReconcileTurn(ctx context.Context, rp rankedDirPeer, sess *dirPeerSession, reserve int64) bool {
	load := purposeOf(ctx).load
	for range 64 {
		if ctx.Err() != nil {
			return true
		}
		now := n.clock.Now()
		step, err := sess.reconciler.NextStep(now, dirset.MaxNamesPerTurn)
		if err != nil {
			sess.failed, sess.lastTry = true, now
			return false
		}
		if step.Kind == dirset.StepDone {
			sess.lastDone, sess.lastTry = now, now
			return false
		}
		if !load.fits(reserve) && !(step.Kind == dirset.StepFetchMissing && load.bytes.Load() == 0) {
			return true
		}
		sess.lastTry = now
		err = n.execReconcileStep(ctx, rp, sess, step, reserve)
		if err == nil {
			continue
		}
		if errors.Is(err, errLimit) {
			return true
		}
		if _, busy := isBusy(err); busy {
			return false
		}
		if errors.Is(err, dirset.ErrSnapshotExpired) && sess.reconciler.Restart() == nil {
			continue
		}
		sess.failed = true
		return false
	}
	return false
}

func (n *Node) DirectoryHead(topic *string) (dirset.DirectoryHead, obj, error) {
	done, ok := n.enterTask()
	if !ok {
		return dirset.DirectoryHead{}, nil, errClosing
	}
	defer done()
	if n.dir == nil {
		return dirset.DirectoryHead{}, nil, dirset.ErrDisabled
	}
	var syncErr error
	n.dirLock(func() {
		now := n.clock.Now()
		syncErr = n.dirSyncLocked(now)
		n.dirUpdateHeadBlockLocked(now)
	})
	if syncErr != nil {
		return dirset.DirectoryHead{}, nil, fmt.Errorf("%w: %v", dirset.ErrHeadBlocked, syncErr)
	}
	h, err := n.dir.set.SignHead(topic)
	if errors.Is(err, dirset.ErrHeadTooSoon) {
		if latest, ok := n.dir.set.LatestHead(topic); ok {
			return latest, n.self.EvidenceSnapshot(), nil
		}
	}
	if err != nil {
		return dirset.DirectoryHead{}, nil, err
	}
	_, _ = n.dir.heads.Add(h, n.dirVerifyBytes)
	return h, n.self.EvidenceSnapshot(), nil
}

func (n *Node) DirectoryProve(head dirset.DirectoryHead, issuer, listingID string) ([]byte, bool, error) {
	done, ok := n.enterTask()
	if !ok {
		return nil, false, errClosing
	}
	defer done()
	if n.dir == nil {
		return nil, false, dirset.ErrDisabled
	}
	return n.dir.set.Prove(head, dirset.Slot{Issuer: issuer, ListingID: listingID})
}

func (n *Node) DirectoryExchangeHeads(ctx context.Context, p mesh.Peer) ([]dirset.AuditResult, error) {
	done, ok := n.enterTask()
	if !ok {
		return nil, errClosing
	}
	defer done()
	if n.dir == nil {
		return nil, dirset.ErrDisabled
	}
	needSign := !slices.ContainsFunc(p.At, func(a mesh.Address) bool { return len(n.pinsOf(p.ID, a.Address)) > 0 })
	return n.exchangeHeadsWithPeer(ctx, p, needSign)
}

func (n *Node) DirectoryPutWithReceipt(ctx context.Context, p mesh.Peer, records []obj, evidence obj) (obj, *dirset.HeldRecord, error) {
	done, ok := n.enterTask()
	if !ok {
		return nil, nil, errClosing
	}
	defer done()
	if evidence == nil {
		evidence = emptyEvidence()
	}
	recsAny := make([]any, len(records))
	for i, r := range records {
		recsAny[i] = r
	}
	var verifiedHeld *dirset.HeldRecord
	verifyPut := func(reply obj) error {
		rawHeld, ok := reply["held"].(obj)
		if !ok || rawHeld == nil {
			return nil
		}
		hr, err := parseWWAPHeld(rawHeld)
		if err != nil {
			return err
		}
		msg, err := hr.SignedBytes()
		if err != nil {
			return err
		}
		heldEv, _ := reply["evidence"].(obj)
		if err := n.dirVerifyWithEvidence(hr.Issuer, msg, hr.Signature, heldEv); err != nil {
			return err
		}
		verifiedHeld = &hr
		return nil
	}
	reply, _, err := n.dirCallPeer(ctx, p, "/wwap/v1/mesh/put", obj{
		"evidence": evidence, "records": recsAny, "objects": []any{}, "receipt": true,
	}, true, verifyPut)
	if err != nil {
		return nil, nil, err
	}
	return reply, verifiedHeld, nil
}

func (n *Node) DirectoryHeadStore() *dirset.HeadStore {
	if n.dir == nil {
		return nil
	}
	return n.dir.heads
}

func (n *Node) DirectoryAuditBrokenPromise(in dirset.BrokenPromiseInput, extraEv obj) dirset.AuditResult {
	verify := func(issuer string, msg, sig []byte) error {
		return n.dirVerifyWithEvidence(issuer, msg, sig, extraEv)
	}
	checkRec := func(rec dirset.Record) error {
		r, err := wwap.ParseRecord(rec.Body, dirset.ListingRecordType)
		if err != nil {
			return err
		}
		if r.Digest() != rec.Name.String() {
			return dirset.ErrBindingMismatch
		}
		_, err = n.dirEvidenceStore(rec.Slot.Issuer, extraEv).Verify(r, rec.Slot.Issuer, r.Time("issued_at"))
		return err
	}
	return dirset.AuditBrokenPromise(in, verify, checkRec)
}

func parseWWAPHeld(m obj) (dirset.HeldRecord, error) {
	r, err := wwap.CheckRecord(m, "wwap.held")
	if err != nil {
		return dirset.HeldRecord{}, err
	}
	rev, e1 := strconv.ParseUint(r.Str("revision"), 10, 64)
	count, e2 := strconv.ParseUint(r.Str("count"), 10, 64)
	from, e3 := strconv.ParseUint(r.Str("from"), 10, 64)
	to, e4 := strconv.ParseUint(r.Str("to"), 10, 64)
	root, e5 := dirset.ParseDigest(r.Str("root"))
	sigsBytes, e6 := wwap.Canonical(r.Arr("signatures"))
	if cmp.Or(e1, e2, e3, e4, e5, e6) != nil {
		return dirset.HeldRecord{}, dirset.ErrMalformed
	}
	ofMap := r.Map("of")
	kind, _ := ofMap["kind"].(string)
	var namePtr *string
	if ns, ok := ofMap["name"].(string); ok {
		namePtr = &ns
	}
	return dirset.HeldRecord{
		Type: dirset.HeldRecordType, Version: 1, Issuer: r.Str("issuer"), Revision: rev,
		Of: dirset.HeldOf{Kind: kind, Name: namePtr}, Root: root, Count: count, From: from, To: to,
		State: r.Str("state"), Withdrawn: r.Obj["withdrawn"] == true,
		IssuedAt: r.Time("issued_at"), ExpiresAt: r.Time("expires_at"), Signature: sigsBytes,
	}, nil
}

func mergeEvidenceMaps(a, b obj) obj {
	out := emptyEvidence()
	for _, list := range []string{"identity_records", "delegations", "revocations"} {
		var dst []any
		for _, src := range []obj{a, b} {
			if src == nil {
				continue
			}
			arr, _ := src[list].([]any)
			for _, x := range arr {
				if !slices.ContainsFunc(dst, func(y any) bool { return wwap.Equal(x, y) }) {
					dst = append(dst, x)
				}
			}
		}
		out[list] = dst
	}
	return out
}
