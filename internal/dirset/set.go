package dirset

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	MaxNamesPerTurn      = 256
	MaxBytesPerTurn      = wwap.MaxRecordBytes // 262,144
	MaxTotalNames        = 1048576
	LeafLimit            = 16
	HeadMinInterval      = 600 * time.Second
	HeadLifetime         = 1200 * time.Second
	PromiseGrace         = 1200 * time.Second
	MaxListingPeriod     = wwap.SlotLife // 90 days
	MaxTopicsPerListing  = 4
	MaxSlotFieldLen      = 256
	MaxFindTypes         = 16
	MaxRetainedSnapshots = 4
	MaxTrackedTopics     = 64
	ListingRecordType    = "wwap.listing"
)

type (
	Clock           func() time.Time
	SignFunc        func(msg []byte) ([]byte, error)
	VerifyFunc      func(issuer string, msg, sig []byte) error
	RecordCheckFunc func(rec Record) error
	PersistFunc     func(state DurableState) error
	PutStatus       string
)

const (
	StatusKept    PutStatus = "kept"
	StatusKnown   PutStatus = "known"
	StatusRefused PutStatus = "refused"
)

type Record struct {
	Slot      Slot
	Revision  uint64
	Name      Digest
	Topics    []string
	Withdrawn bool
	IssuedAt  time.Time
	ExpiresAt time.Time
	Body      []byte
}

func (r Record) Validate() error {
	if err := r.Slot.Validate(); err != nil {
		return err
	}
	if r.IssuedAt.IsZero() || r.ExpiresAt.IsZero() || !r.ExpiresAt.After(r.IssuedAt) {
		return ErrMalformed
	}
	if u := r.IssuedAt.Unix(); u < 0 || r.Revision > uint64(u) {
		return ErrMalformed
	}
	period := r.ExpiresAt.Sub(r.IssuedAt)
	if period > MaxListingPeriod || (r.Withdrawn && period != MaxListingPeriod) || len(r.Topics) == 0 || len(r.Topics) > MaxTopicsPerListing {
		return ErrMalformed
	}
	for i, t := range r.Topics {
		if ValidateTopic(t) != nil || (i > 0 && t <= r.Topics[i-1]) {
			return ErrMalformed
		}
	}
	if len(r.Body) > MaxBytesPerTurn {
		return ErrTooLarge
	}
	return nil
}

func (r Record) InPeriod(now time.Time) bool {
	return !now.Before(r.IssuedAt) && now.Before(r.ExpiresAt)
}

func (r Record) MatchesTopic(filterTopic *string) bool {
	return filterTopic == nil || slices.ContainsFunc(r.Topics, func(t string) bool { return TopicMatches(t, *filterTopic) })
}

type PromiseRecord struct {
	Slot       Slot      `json:"slot"`
	RecordName string    `json:"record_name"`
	HeldRoot   string    `json:"held_root"`
	HeldDigest string    `json:"held_digest,omitempty"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type TopicHeadState struct {
	LastRevision uint64    `json:"last_revision"`
	LastIssuedAt time.Time `json:"last_issued_at"`
}

type DurableState struct {
	TopicHeads map[string]TopicHeadState `json:"topic_heads,omitempty"`
	Promises   map[string]PromiseRecord  `json:"promises,omitempty"`
	Receipts   map[string]HeldRecord     `json:"receipts,omitempty"`
}

type Config struct {
	Issuer       string
	Mesh         string
	Clock        Clock
	Sign         SignFunc
	Verify       VerifyFunc
	CheckRecord  RecordCheckFunc
	PersistState PersistFunc
	MaxNames     int
}

type slotState struct {
	revision     uint64
	markUntil    time.Time
	contradicted bool
	prevName     Digest
	lastName     Digest
	records      []Record
}

type headSnapshot struct {
	head    DirectoryHead
	entries []HeadEntry
}

type SetSnapshot struct {
	ID        Digest
	AsOf      time.Time
	ExpiresAt time.Time
	Names     []Digest
	Count     uint64
	Root      Digest
}

type SnapshotSummary struct {
	Snapshot  Digest    `json:"snapshot"`
	AsOf      time.Time `json:"as_of"`
	ExpiresAt time.Time `json:"expires_at"`
	Count     uint64    `json:"count"`
	Root      Digest    `json:"root"`
}

type ChildSummary struct {
	Region Region `json:"region"`
	Count  uint64 `json:"count"`
	Root   Digest `json:"root"`
}

type ListPage struct {
	Snapshot   Digest    `json:"snapshot"`
	ExpiresAt  time.Time `json:"expires_at"`
	TotalCount uint64    `json:"total_count"`
	NextOffset uint32    `json:"next_offset"`
	More       bool      `json:"more"`
	Names      []Digest  `json:"names"`
}

// Directory holds a listing set, reconciles via committed snapshots, and signs heads/proofs.
// Its zero value is off; call Enable before use.
type Directory struct {
	durableMu sync.Mutex // serializes durable state updates and PersistState; always acquired before mu
	mu        sync.Mutex
	enabled   bool
	cfg       Config

	slots         map[Slot]*slotState
	byName        map[Digest]Record
	occupiedSlots int

	gen          uint64
	cacheGen     uint64
	cacheAt      time.Time
	cacheValidTo time.Time
	sortedNames  []Digest

	setSnapshots map[Digest]*SetSnapshot
	latestSnapID Digest

	topicHeads          map[string]TopicHeadState
	headSnapshots       map[Digest]*headSnapshot
	headBlocked         bool
	headBlockReason     string
	secondWriterBlocked bool

	promises map[string]PromiseRecord
	receipts map[string]HeldRecord
}

func NewDirectory(cfg Config) (*Directory, error) {
	if cfg.MaxNames < 0 || cfg.MaxNames > MaxTotalNames || len(cfg.Mesh) > MaxSlotFieldLen || !utf8.ValidString(cfg.Mesh) {
		return nil, ErrMalformed
	}
	if cfg.Mesh == "" {
		cfg.Mesh = "public"
	}
	if cfg.MaxNames == 0 {
		cfg.MaxNames = MaxTotalNames
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &Directory{
		cfg: cfg, slots: map[Slot]*slotState{}, byName: map[Digest]Record{},
		setSnapshots: map[Digest]*SetSnapshot{}, topicHeads: map[string]TopicHeadState{},
		headSnapshots: map[Digest]*headSnapshot{}, promises: map[string]PromiseRecord{},
		receipts: map[string]HeldRecord{},
	}, nil
}

func (d *Directory) withMu(fn func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fn()
}

func (d *Directory) maxNamesLocked() int {
	if d.cfg.MaxNames <= 0 || d.cfg.MaxNames > MaxTotalNames {
		return MaxTotalNames
	}
	return d.cfg.MaxNames
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func evictOldest[V any](m map[Digest]V, at func(V) time.Time) {
	for len(m) >= MaxRetainedSnapshots {
		var oldestID Digest
		var oldestAt time.Time
		first := true
		for k, v := range m {
			if t := at(v); first || t.Before(oldestAt) || (t.Equal(oldestAt) && k.Compare(oldestID) < 0) {
				oldestID, oldestAt, first = k, t, false
			}
		}
		delete(m, oldestID)
	}
}

// RestoreDurable loads persisted per-topic head revisions, promises, and signed receipts within bounds.
func (d *Directory) RestoreDurable(state DurableState) {
	if d == nil {
		return
	}
	d.durableMu.Lock()
	defer d.durableMu.Unlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ensureMapsLocked()
	maxNames := d.maxNamesLocked()
	for _, k := range sortedKeys(state.TopicHeads) {
		if k != "" && ValidateTopic(k) != nil {
			continue
		}
		v := state.TopicHeads[k]
		if cur, ok := d.topicHeads[k]; ok {
			if v.LastRevision > cur.LastRevision {
				d.topicHeads[k] = v
			}
		} else if len(d.topicHeads) < MaxTrackedTopics {
			d.topicHeads[k] = v
		}
	}
	for _, k := range sortedKeys(state.Promises) {
		v := state.Promises[k]
		if _, err := ParseDigest(k); err != nil || v.Slot.Validate() != nil {
			continue
		}
		if _, ok := d.promises[k]; ok || len(d.promises) < maxNames {
			d.promises[k] = v
		}
	}
	for _, k := range sortedKeys(state.Receipts) {
		hr := state.Receipts[k]
		if _, err := ParseDigest(k); err != nil || hr.Validate() != nil {
			continue
		}
		if _, ok := d.receipts[k]; ok || len(d.receipts) < maxNames {
			hr.Signature = slices.Clone(hr.Signature)
			d.receipts[k] = hr
		}
	}
}

func (d *Directory) DurableSnapshot() DurableState {
	if d == nil {
		return DurableState{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.durableSnapshotLocked()
}

// Persist atomically snapshots and persists durable state under durableMu outside d.mu.
func (d *Directory) Persist() error {
	if d == nil {
		return nil
	}
	d.durableMu.Lock()
	defer d.durableMu.Unlock()
	var persist PersistFunc
	var snap DurableState
	d.withMu(func() { persist, snap = d.cfg.PersistState, d.durableSnapshotLocked() })
	if persist == nil {
		return nil
	}
	return persist(snap)
}

// persistPromisesUnderDurable stages promises + optional receipt, runs PersistState outside d.mu,
// and returns a rollback closure (called under d.mu) if the caller later aborts. Caller holds durableMu.
func (d *Directory) persistPromisesUnderDurable(promises []PromiseRecord, receiptKey string, receipt *HeldRecord) (func(), error) {
	type prevPromise struct {
		key string
		val PromiseRecord
		had bool
	}
	var (
		saved    []prevPromise
		prevRc   HeldRecord
		hadRc    bool
		snap     DurableState
		persist  PersistFunc
		stageErr error
	)
	d.withMu(func() {
		if !d.enabled {
			stageErr = ErrDisabled
			return
		}
		d.ensureMapsLocked()
		d.pruneExpiredLocked(d.cfg.Clock())
		maxNames := d.maxNamesLocked()
		added := 0
		for _, pr := range promises {
			if _, exists := d.promises[pr.RecordName]; !exists {
				added++
			}
		}
		if len(d.promises)+added > maxNames {
			stageErr = ErrTooManyNames
			return
		}
		if receipt != nil {
			if _, exists := d.receipts[receiptKey]; !exists && len(d.receipts)+1 > maxNames {
				stageErr = ErrTooManyNames
				return
			}
		}
		saved = make([]prevPromise, 0, len(promises))
		for _, pr := range promises {
			prev, had := d.promises[pr.RecordName]
			saved = append(saved, prevPromise{pr.RecordName, prev, had})
			if receipt != nil && pr.HeldDigest == "" {
				pr.HeldDigest = receiptKey
			}
			d.promises[pr.RecordName] = pr
		}
		if receipt != nil {
			prevRc, hadRc = d.receipts[receiptKey]
			d.receipts[receiptKey] = *receipt
		}
		snap, persist = d.durableSnapshotLocked(), d.cfg.PersistState
	})
	if stageErr != nil {
		return nil, stageErr
	}
	rollbackLocked := func() {
		for i := len(saved) - 1; i >= 0; i-- {
			if saved[i].had {
				d.promises[saved[i].key] = saved[i].val
			} else {
				delete(d.promises, saved[i].key)
			}
		}
		if receipt != nil {
			if hadRc {
				d.receipts[receiptKey] = prevRc
			} else {
				delete(d.receipts, receiptKey)
			}
		}
	}
	if persist != nil {
		if err := persist(snap); err != nil {
			d.withMu(rollbackLocked)
			return nil, err
		}
	}
	return rollbackLocked, nil
}

// RecordPromises atomically records active promises and their signed wwap.held receipt
// and persists durable state under durableMu (outside d.mu) before returning.
func (d *Directory) RecordPromises(promises []PromiseRecord, receipt *HeldRecord) error {
	if d == nil {
		return ErrDisabled
	}
	var receiptKey string
	var receiptCopy *HeldRecord
	if receipt != nil {
		if err := receipt.Validate(); err != nil {
			return err
		}
		dig, err := receipt.Digest()
		if err != nil {
			return err
		}
		receiptKey = dig.String()
		cp := *receipt
		cp.Signature = slices.Clone(receipt.Signature)
		receiptCopy = &cp
	}
	for _, pr := range promises {
		if _, err := ParseDigest(pr.RecordName); err != nil || pr.Slot.Validate() != nil {
			return ErrMalformed
		}
	}
	d.durableMu.Lock()
	defer d.durableMu.Unlock()
	_, err := d.persistPromisesUnderDurable(promises, receiptKey, receiptCopy)
	return err
}

func (d *Directory) durableSnapshotLocked() DurableState {
	rc := make(map[string]HeldRecord, len(d.receipts))
	for k, v := range d.receipts {
		v.Signature = slices.Clone(v.Signature)
		rc[k] = v
	}
	return DurableState{TopicHeads: maps.Clone(d.topicHeads), Promises: maps.Clone(d.promises), Receipts: rc}
}

func (d *Directory) ensureMapsLocked() {
	if d.slots == nil {
		d.slots = map[Slot]*slotState{}
		d.byName = map[Digest]Record{}
		d.setSnapshots = map[Digest]*SetSnapshot{}
		d.topicHeads = map[string]TopicHeadState{}
		d.headSnapshots = map[Digest]*headSnapshot{}
		d.promises = map[string]PromiseRecord{}
		d.receipts = map[string]HeldRecord{}
	}
}

func (d *Directory) Enable() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ensureMapsLocked()
	if d.cfg.Mesh == "" {
		d.cfg.Mesh = "public"
	}
	if d.cfg.MaxNames == 0 {
		d.cfg.MaxNames = MaxTotalNames
	}
	if d.cfg.Clock == nil {
		d.cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	d.enabled = true
}

func (d *Directory) Enabled() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.enabled
}

func (d *Directory) SetHeadBlocked(blocked bool, reason string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.headBlocked, d.headBlockReason = blocked, reason
}

func (d *Directory) UnrecoveredPromises() int {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.unrecoveredPromisesLocked(d.cfg.Clock())
}

func (d *Directory) unrecoveredPromisesLocked(now time.Time) int {
	missing := 0
	for nameStr, pr := range d.promises {
		if !now.Before(pr.ExpiresAt) {
			continue
		}
		nm, err := ParseDigest(nameStr)
		if err != nil {
			continue
		}
		if _, ok := d.byName[nm]; ok {
			continue
		}
		if st, ok := d.slots[pr.Slot]; ok && (st.contradicted || len(st.records) > 0) {
			continue
		}
		missing++
	}
	return missing
}

// Put validates and stores a record according to MSH-006/MSH-007 rules.
func (d *Directory) Put(rec Record) (PutStatus, error) {
	if d == nil {
		return StatusRefused, ErrDisabled
	}
	var enabled bool
	var check RecordCheckFunc
	d.withMu(func() { enabled, check = d.enabled, d.cfg.CheckRecord })
	if !enabled {
		return StatusRefused, ErrDisabled
	}
	if err := rec.Validate(); err != nil {
		return StatusRefused, err
	}
	if check != nil {
		if err := check(rec); err != nil {
			return StatusRefused, fmt.Errorf("%w: %v", ErrRecordRejected, err)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return StatusRefused, ErrDisabled
	}
	return d.putCheckedLocked(rec)
}

func (d *Directory) putCheckedLocked(rec Record) (PutStatus, error) {
	now := d.cfg.Clock()
	if !now.Before(rec.ExpiresAt) {
		return StatusRefused, ErrNotCurrent
	}
	rec.Topics, rec.Body = slices.Clone(rec.Topics), slices.Clone(rec.Body)
	markBase := rec.IssuedAt
	if now.After(markBase) {
		markBase = now
	}
	markUntil := markBase.Add(MaxListingPeriod)
	maxMarks := d.cfg.MaxNames * 2

	st, exists := d.slots[rec.Slot]
	if !exists {
		if d.occupiedSlots+1 > d.cfg.MaxNames || len(d.slots)+1 > maxMarks {
			d.pruneExpiredLocked(now)
		}
		if d.occupiedSlots+1 > d.cfg.MaxNames || len(d.slots)+1 > maxMarks {
			return StatusRefused, ErrTooManyNames
		}
		d.slots[rec.Slot] = &slotState{revision: rec.Revision, markUntil: markUntil, lastName: rec.Name, records: []Record{rec}}
		d.byName[rec.Name] = rec
		d.occupiedSlots++
		d.gen++
		return StatusKept, nil
	}
	if rec.Revision > st.revision {
		wasEmpty := len(st.records) == 0
		if wasEmpty && d.occupiedSlots+1 > d.cfg.MaxNames {
			d.pruneExpiredLocked(now)
			if d.occupiedSlots+1 > d.cfg.MaxNames {
				return StatusRefused, ErrTooManyNames
			}
		}
		var prevName Digest
		if !st.contradicted && len(st.records) == 1 {
			prevName = st.records[0].Name
		}
		for _, old := range st.records {
			delete(d.byName, old.Name)
		}
		st.revision, st.contradicted, st.prevName, st.lastName, st.records = rec.Revision, false, prevName, rec.Name, []Record{rec}
		if markUntil.After(st.markUntil) {
			st.markUntil = markUntil
		}
		d.byName[rec.Name] = rec
		if wasEmpty {
			d.occupiedSlots++
		}
		d.gen++
		return StatusKept, nil
	}
	if rec.Revision < st.revision {
		return StatusRefused, ErrNotCurrent
	}
	if slices.ContainsFunc(st.records, func(cur Record) bool { return cur.Name == rec.Name }) {
		if st.contradicted {
			return StatusRefused, ErrNotCurrent
		}
		return StatusKnown, nil
	}
	if !st.contradicted && len(st.records) == 0 && st.lastName == rec.Name {
		if d.occupiedSlots+1 > d.cfg.MaxNames {
			d.pruneExpiredLocked(now)
			if d.occupiedSlots+1 > d.cfg.MaxNames {
				return StatusRefused, ErrTooManyNames
			}
		}
		st.records = []Record{rec}
		if markUntil.After(st.markUntil) {
			st.markUntil = markUntil
		}
		d.byName[rec.Name] = rec
		d.occupiedSlots++
		d.gen++
		return StatusKept, nil
	}
	// MSH-006 same-revision contradiction: retain both contradictory records, contribute neither.
	wasEmpty := len(st.records) == 0
	st.contradicted = true
	d.gen++
	if len(st.records) < 2 {
		st.records = append(st.records, rec)
		slices.SortFunc(st.records, func(a, b Record) int { return a.Name.Compare(b.Name) })
		if markUntil.After(st.markUntil) {
			st.markUntil = markUntil
		}
		d.byName[rec.Name] = rec
		if wasEmpty {
			d.occupiedSlots++
		}
	}
	return StatusRefused, ErrNotCurrent
}

func (d *Directory) Prune() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.enabled {
		d.pruneExpiredLocked(d.cfg.Clock())
	}
}

// HasActivePromise reports whether name has an active storage promise at now.
func (d *Directory) HasActivePromise(name string, now time.Time) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	pr, ok := d.promises[name]
	return ok && now.Before(pr.ExpiresAt)
}

// HasStored reports whether name is currently held in the directory's record map.
func (d *Directory) HasStored(name Digest) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return false
	}
	_, ok := d.byName[name]
	return ok
}

// RetainOnly drops stored records absent from present while keeping slot marks (MSH-039).
func (d *Directory) RetainOnly(present map[Digest]struct{}) int {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return 0
	}
	removed := 0
	for name, rec := range d.byName {
		if _, ok := present[name]; ok {
			continue
		}
		delete(d.byName, name)
		removed++
		d.gen++
		if st := d.slots[rec.Slot]; st != nil {
			wasOccupied := len(st.records) > 0
			st.records = slices.DeleteFunc(st.records, func(r Record) bool { return r.Name == name })
			if len(st.records) == 0 {
				st.records = nil
				if wasOccupied && d.occupiedSlots > 0 {
					d.occupiedSlots--
				}
			}
		}
	}
	return removed
}

func (d *Directory) pruneExpiredLocked(now time.Time) {
	for slot, st := range d.slots {
		wasOccupied := len(st.records) > 0
		kept := st.records[:0]
		for _, rec := range st.records {
			if !now.Before(rec.ExpiresAt) {
				delete(d.byName, rec.Name)
				d.gen++
			} else {
				kept = append(kept, rec)
			}
		}
		if len(kept) == 0 {
			st.records = nil
			if wasOccupied && d.occupiedSlots > 0 {
				d.occupiedSlots--
			}
			if !now.Before(st.markUntil) {
				delete(d.slots, slot)
			}
		} else {
			st.records = kept
		}
	}
	maps.DeleteFunc(d.headSnapshots, func(_ Digest, s *headSnapshot) bool { return !now.Before(s.head.ExpiresAt) })
	maps.DeleteFunc(d.setSnapshots, func(k Digest, s *SetSnapshot) bool {
		if !now.Before(s.ExpiresAt) {
			if d.latestSnapID == k {
				d.latestSnapID = Digest{}
			}
			return true
		}
		return false
	})
	maps.DeleteFunc(d.promises, func(_ string, pr PromiseRecord) bool { return !now.Before(pr.ExpiresAt) })
	maps.DeleteFunc(d.receipts, func(_ string, hr HeldRecord) bool { return !now.Before(hr.ExpiresAt) })
}

func (d *Directory) RecordSize(name Digest) (int, bool) {
	if d == nil {
		return 0, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return 0, false
	}
	rec, ok := d.byName[name]
	return len(rec.Body), ok
}

func (d *Directory) Get(name Digest) (Record, bool) {
	if d == nil {
		return Record{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return Record{}, false
	}
	rec, ok := d.byName[name]
	if !ok || !rec.InPeriod(d.cfg.Clock()) {
		return Record{}, false
	}
	if st := d.slots[rec.Slot]; st != nil && st.contradicted {
		return Record{}, false
	}
	rec.Topics, rec.Body = slices.Clone(rec.Topics), slices.Clone(rec.Body)
	return rec, true
}

func (d *Directory) CurrentNames() ([]Digest, error) {
	if d == nil {
		return nil, ErrDisabled
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return nil, ErrDisabled
	}
	return slices.Clone(d.sortedCurrentNamesLocked(d.cfg.Clock())), nil
}

// sortedCurrentNamesLocked selects the highest verified slot revision first,
// excludes MSH-006 contradictions, includes current controlling withdrawals,
// and never revives an older offer when its successor expires.
func (d *Directory) sortedCurrentNamesLocked(now time.Time) []Digest {
	if d.cacheGen == d.gen && !d.cacheAt.IsZero() && !now.Before(d.cacheAt) &&
		(d.cacheValidTo.IsZero() || now.Before(d.cacheValidTo)) {
		return d.sortedNames
	}
	names := make([]Digest, 0, len(d.slots))
	var nextChange time.Time
	updateNext := func(t time.Time) {
		if t.After(now) && (nextChange.IsZero() || t.Before(nextChange)) {
			nextChange = t
		}
	}
	for _, st := range d.slots {
		if st.contradicted || len(st.records) != 1 {
			continue
		}
		rec := st.records[0]
		if rec.InPeriod(now) {
			names = append(names, rec.Name)
			updateNext(rec.ExpiresAt)
		} else if rec.IssuedAt.After(now) {
			updateNext(rec.IssuedAt)
		}
	}
	slices.SortFunc(names, Digest.Compare)
	d.sortedNames, d.cacheGen, d.cacheAt, d.cacheValidTo = names, d.gen, now, nextChange
	return names
}

func (d *Directory) OpenSnapshot() (SnapshotSummary, error) {
	if d == nil {
		return SnapshotSummary{}, ErrDisabled
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return SnapshotSummary{}, ErrDisabled
	}
	snap := d.openSnapshotLocked(d.cfg.Clock())
	return SnapshotSummary{Snapshot: snap.ID, AsOf: snap.AsOf, ExpiresAt: snap.ExpiresAt, Count: snap.Count, Root: snap.Root}, nil
}

func (d *Directory) openSnapshotLocked(now time.Time) *SetSnapshot {
	nowSec := now.UTC().Truncate(time.Second)
	all := d.sortedCurrentNamesLocked(nowSec)
	root, count := TreeRoot(all), uint64(len(all))
	if cur, ok := d.setSnapshots[d.latestSnapID]; ok && nowSec.Before(cur.ExpiresAt) && cur.Count == count && cur.Root == root {
		return cur
	}
	snapID := RawDigest([]byte("dirset-snapshot/1\x00"), root[:], fmt.Appendf(nil, "%d:%d", count, nowSec.Unix()))
	snap := &SetSnapshot{ID: snapID, AsOf: nowSec, ExpiresAt: nowSec.Add(HeadLifetime), Names: slices.Clone(all), Count: count, Root: root}
	evictOldest(d.setSnapshots, func(s *SetSnapshot) time.Time { return s.AsOf })
	d.setSnapshots[snapID] = snap
	d.latestSnapID = snapID
	return snap
}

func sliceForRegion(sorted []Digest, r Region) []Digest {
	if r.Bits == 0 || len(sorted) == 0 {
		return sorted
	}
	prefix := Digest(r.Head)
	start := sort.Search(len(sorted), func(i int) bool { return sorted[i].Compare(prefix) >= 0 })
	if start >= len(sorted) || !RegionContains(r, sorted[start]) {
		return nil
	}
	upper := prefix
	fullBytes := r.Bits / 8
	if rem := r.Bits % 8; rem != 0 {
		upper[fullBytes] |= byte((1 << (8 - rem)) - 1)
		fullBytes++
	}
	for i := fullBytes; i < DigestSize; i++ {
		upper[i] = 0xff
	}
	end := start + sort.Search(len(sorted)-start, func(i int) bool { return sorted[start+i].Compare(upper) > 0 })
	return sorted[start:end]
}

type ReconcileExt struct {
	Snapshot  string         `json:"snapshot"`
	Region    string         `json:"region"`
	Count     uint64         `json:"count"`
	Root      string         `json:"root"`
	Cursor    uint32         `json:"cursor"`
	ExpiresAt time.Time      `json:"expires_at,omitempty"`
	Children  []ChildSummary `json:"children,omitempty"`
}

type FindRequest struct {
	Mesh     string   `json:"mesh"`
	Region   string   `json:"region"`
	Types    []string `json:"types"`
	Snapshot string   `json:"snapshot,omitempty"`
	Cursor   int      `json:"cursor"`
	Limit    int      `json:"limit"`
	Bytes    int      `json:"bytes"`
	Children bool     `json:"children,omitempty"`
}

type FoundResponse struct {
	Issuer    string       `json:"issuer"`
	AsOf      time.Time    `json:"as_of"`
	Region    string       `json:"region"`
	Covers    bool         `json:"covers"`
	Items     []Digest     `json:"items"`
	More      bool         `json:"more"`
	Reconcile ReconcileExt `json:"reconcile/1"`
}

// Find answers a committed-snapshot wwap.find query with reconcile/1 summary and sorted page.
func (d *Directory) Find(req FindRequest) (FoundResponse, error) {
	if d == nil {
		return FoundResponse{}, ErrDisabled
	}
	r, err := ParseRegion(req.Region)
	if err != nil {
		return FoundResponse{}, err
	}
	if req.Limit < 1 || req.Limit > MaxNamesPerTurn || req.Cursor < 0 || req.Bytes < 0 || req.Bytes > MaxBytesPerTurn ||
		len(req.Mesh) > MaxSlotFieldLen || !utf8.ValidString(req.Mesh) || len(req.Types) > MaxFindTypes {
		return FoundResponse{}, ErrMalformed
	}
	wantListings := len(req.Types) == 0
	listingsOnly := len(req.Types) == 1 && req.Types[0] == ListingRecordType
	for i, typ := range req.Types {
		if !validField(typ) || (i > 0 && typ <= req.Types[i-1]) {
			return FoundResponse{}, ErrMalformed
		}
		if typ == ListingRecordType {
			wantListings = true
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return FoundResponse{}, ErrDisabled
	}
	meshName, reqMesh := d.cfg.Mesh, req.Mesh
	if meshName == "" {
		meshName = "public"
	}
	if reqMesh == "" {
		reqMesh = "public"
	}
	if reqMesh != meshName {
		return FoundResponse{}, ErrNotWanted
	}
	now := d.cfg.Clock().UTC().Truncate(time.Second)

	var snap *SetSnapshot
	if req.Snapshot == "" {
		snap = d.openSnapshotLocked(now)
	} else {
		snapID, err := ParseDigest(req.Snapshot)
		if err != nil {
			return FoundResponse{}, ErrMalformed
		}
		s, ok := d.setSnapshots[snapID]
		if !ok || !now.Before(s.ExpiresAt) {
			delete(d.setSnapshots, snapID)
			return FoundResponse{}, ErrSnapshotExpired
		}
		snap = s
	}

	var sub []Digest
	if wantListings {
		sub = sliceForRegion(snap.Names, r)
	}
	if req.Cursor > len(sub) {
		return FoundResponse{}, ErrMalformed
	}
	var items []Digest
	nextCursor, more := uint32(req.Cursor), false
	if req.Cursor < len(sub) {
		end := min(req.Cursor+req.Limit, len(sub))
		items, nextCursor, more = slices.Clone(sub[req.Cursor:end]), uint32(end), end < len(sub)
	}
	reconcile := ReconcileExt{
		Snapshot: snap.ID.String(), Region: r.String(), Count: uint64(len(sub)),
		Root: TreeRoot(sub).String(), Cursor: nextCursor, ExpiresAt: snap.ExpiresAt,
	}
	if req.Children {
		if children, err := Split16(r); err == nil {
			reconcile.Children = make([]ChildSummary, 16)
			for i, c := range children {
				cSub := sliceForRegion(sub, c)
				reconcile.Children[i] = ChildSummary{Region: c, Count: uint64(len(cSub)), Root: TreeRoot(cSub)}
			}
		}
	}
	return FoundResponse{
		Issuer: d.cfg.Issuer, AsOf: snap.AsOf, Region: r.String(),
		Covers: listingsOnly || len(req.Types) == 0, Items: items, More: more, Reconcile: reconcile,
	}, nil
}
