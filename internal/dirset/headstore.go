package dirset

import (
	"cmp"
	"slices"
	"sync"
)

const (
	MaxHeadsPerSlot     = 16
	MaxTotalStoredHeads = 4096
)

type headSlotKey struct {
	issuer string
	topic  string
}

// HeadStore retains verified DirectoryHead records so independent head exchange
// can surface split-view equivocation (DESIGN-CHECK §4.5).
type HeadStore struct {
	mu     sync.Mutex
	bySlot map[headSlotKey][]DirectoryHead
	total  int
}

func NewHeadStore() *HeadStore {
	return &HeadStore{bySlot: make(map[headSlotKey][]DirectoryHead)}
}

// Add verifies head, checks it against retained heads for the same (issuer, topic, revision),
// retains it within bounds, and returns OutcomeEquivocation on conflict or OutcomeInconclusive.
func (hs *HeadStore) Add(head DirectoryHead, verify VerifyFunc) (AuditResult, error) {
	if hs == nil {
		return AuditResult{Outcome: OutcomeInconclusive, Reason: "head store disabled"}, ErrDisabled
	}
	if err := VerifyHead(head, verify); err != nil {
		return AuditResult{Outcome: OutcomeInconclusive, Directory: head.Issuer, Topic: head.Topic, Revision: head.Revision, Reason: "head signature or format invalid"}, err
	}
	head.Signature = slices.Clone(head.Signature)
	if head.Topic != nil {
		t := *head.Topic
		head.Topic = &t
	}

	hs.mu.Lock()
	defer hs.mu.Unlock()

	sk := headSlotKey{issuer: head.Issuer, topic: topicKeyOf(head.Topic)}
	for _, ex := range hs.bySlot[sk] {
		if ex.Revision != head.Revision {
			continue
		}
		if ex.Count == head.Count && ex.Root == head.Root {
			return AuditResult{Outcome: OutcomeInconclusive, Directory: head.Issuer, Topic: head.Topic, Revision: head.Revision, IssuedAt: head.IssuedAt, Reason: "head already retained with matching count and root"}, nil
		}
		eq := Equivocation{Directory: head.Issuer, Topic: head.Topic, Revision: head.Revision, HeadA: ex, HeadB: head}
		hs.appendHeadLocked(sk, head)
		return AuditResult{
			Outcome: OutcomeEquivocation, Directory: head.Issuer, Topic: head.Topic,
			Revision: head.Revision, IssuedAt: head.IssuedAt,
			Reason: "conflicting signed head observed for same issuer, topic, and revision", Equivocation: &eq,
		}, nil
	}
	hs.appendHeadLocked(sk, head)
	return AuditResult{Outcome: OutcomeInconclusive, Directory: head.Issuer, Topic: head.Topic, Revision: head.Revision, IssuedAt: head.IssuedAt, Reason: "head verified and retained"}, nil
}

func (hs *HeadStore) appendHeadLocked(sk headSlotKey, head DirectoryHead) {
	list := hs.bySlot[sk]
	if len(list) >= MaxHeadsPerSlot {
		list = slices.Delete(list, 0, 1) // sorted by ascending revision
		hs.total--
	}
	if hs.total >= MaxTotalStoredHeads {
		var victim headSlotKey
		var victimRev uint64
		found := false
		for k, l := range hs.bySlot {
			if k == sk || len(l) == 0 {
				continue
			}
			if hi := l[len(l)-1].Revision; !found || hi < victimRev {
				victim, victimRev, found = k, hi, true
			}
		}
		if found {
			hs.bySlot[victim] = hs.bySlot[victim][1:]
			if len(hs.bySlot[victim]) == 0 {
				delete(hs.bySlot, victim)
			}
			hs.total--
		}
	}
	list = append(list, head)
	slices.SortFunc(list, func(a, b DirectoryHead) int {
		return cmp.Or(cmp.Compare(a.Revision, b.Revision), a.Root.Compare(b.Root))
	})
	hs.bySlot[sk] = list
	hs.total++
}

// ForExchange returns up to limit recent retained heads for independent exchange with peers.
func (hs *HeadStore) ForExchange(limit int) []DirectoryHead {
	if hs == nil || limit <= 0 {
		return nil
	}
	hs.mu.Lock()
	defer hs.mu.Unlock()
	var all []DirectoryHead
	for _, list := range hs.bySlot {
		if len(list) == 0 {
			continue
		}
		newest := list[len(list)-1].Revision
		for i := len(list) - 1; i >= 0 && list[i].Revision == newest; i-- {
			h := list[i]
			h.Signature = slices.Clone(h.Signature)
			all = append(all, h)
		}
	}
	slices.SortFunc(all, func(a, b DirectoryHead) int {
		return cmp.Or(cmp.Compare(b.IssuedAt.UnixNano(), a.IssuedAt.UnixNano()), cmp.Compare(a.Issuer, b.Issuer), a.Root.Compare(b.Root))
	})
	if len(all) > limit {
		all = all[:limit]
	}
	return all
}

// Export returns all retained heads for durable persistence.
func (hs *HeadStore) Export() []DirectoryHead {
	if hs == nil {
		return nil
	}
	hs.mu.Lock()
	defer hs.mu.Unlock()
	out := make([]DirectoryHead, 0, hs.total)
	for _, list := range hs.bySlot {
		for _, h := range list {
			h.Signature = slices.Clone(h.Signature)
			out = append(out, h)
		}
	}
	return out
}

// Import loads previously verified persisted heads.
func (hs *HeadStore) Import(heads []DirectoryHead) {
	if hs == nil {
		return
	}
	hs.mu.Lock()
	defer hs.mu.Unlock()
	for _, h := range heads {
		if h.Validate() != nil {
			continue
		}
		sk := headSlotKey{issuer: h.Issuer, topic: topicKeyOf(h.Topic)}
		if slices.ContainsFunc(hs.bySlot[sk], func(ex DirectoryHead) bool {
			return ex.Revision == h.Revision && ex.Count == h.Count && ex.Root == h.Root
		}) {
			continue
		}
		hs.appendHeadLocked(sk, h)
	}
}
