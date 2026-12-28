package mesh

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

// Advance at every intermediate boundary. A status read tomorrow must give
// the same start times as a reader that checked once a second.
func (a *Advisories) advance(now time.Time) {
	var dates []time.Time
	consider := func(at time.Time) {
		if a.now.Before(at) && !at.After(now) {
			dates = append(dates, at)
		}
	}
	for _, end := range a.ended {
		consider(end)
	}
	for _, v := range a.records {
		consider(v.from)
	}
	slices.SortFunc(dates, time.Time.Compare)
	for _, at := range dates {
		if at.After(a.now) {
			a.now = at
			a.evaluate()
		}
	}
	a.now = now
}

func essential(name string) bool {
	switch name {
	case "wwap:verify/1", "wwap:caller/1", "wwap:provider/1", "wwap:mesh-reader/1", "wwap:mesh-node/1":
		return true
	}
	return false
}

func (a *Advisories) accepted() []string {
	return slices.DeleteFunc(slices.Clone(a.suites), func(name string) bool {
		_, retired := a.active[Advisory{"suite", name, "retire-suite"}]
		return retired
	})
}

func (a *Advisories) evaluate() {
	enough := a.number
	if enough <= 0 {
		enough = 2
		if len(a.follows) == 1 {
			enough = 1
		}
	}
	a.asked = map[Advisory][]string{}
	for k := range a.records {
		v, ok := a.latest(k)
		if ok && !a.now.Before(v.from) && !a.keep[[2]string{k.target, k.name}] {
			a.asked[v.Advisory] = append(a.asked[v.Advisory], k.issuer)
		}
	}
	for label, issuers := range a.asked {
		if len(issuers) < enough {
			delete(a.asked, label)
		}
	}
	// Reconsider everything starting at the same instant together. Earlier
	// retirements stand while their quorum holds. If the new ones would
	// leave no accepted suite, none of those new retirements may begin.
	for label, since := range a.active {
		if !since.Before(a.now) || len(a.asked[label]) == 0 {
			delete(a.active, label)
		}
	}
	available := a.accepted()
	last := true
	for _, name := range available {
		if len(a.asked[Advisory{"suite", name, "retire-suite"}]) == 0 {
			last = false
			break
		}
	}
	for label := range a.asked {
		if _, on := a.active[label]; on {
			continue
		}
		if label.Effect == "stop-feature" && essential(label.Name) {
			continue
		}
		if last && label.Effect == "retire-suite" && slices.Contains(available, label.Name) {
			continue
		}
		a.active[label] = a.now
	}
}

// At most one more notice can count after a delivery. Keep those
// supporting an effect first, then the newest others.
func (a *Advisories) trim(issuer string) {
	if len(a.records) <= 1024 {
		return
	}
	var list []advisoryKey
	for k := range a.records {
		if k.issuer == issuer {
			if _, ok := a.latest(k); ok {
				list = append(list, k)
			}
		}
	}
	if len(list) <= 1024 {
		return
	}
	drop := slices.MinFunc(list, func(x, y advisoryKey) int {
		first, second := a.records[x], a.records[y]
		_, keepFirst := a.active[first.Advisory]
		_, keepSecond := a.active[second.Advisory]
		if keepFirst != keepSecond {
			if keepFirst {
				return 1
			}
			return -1
		}
		return cmp.Or(first.IssuedAt.Compare(second.IssuedAt), cmp.Compare(x.name, y.name), cmp.Compare(x.target, y.target))
	})
	delete(a.records, drop)
	a.dropped[issuer]++
	a.evaluate()
}

// AdvisoryStatus is a snapshot for the operator. Blocked names the
// issuers whose proposal met the threshold but would remove a base profile
// or the last accepted suite. Effects never change an existing obligation.
type AdvisoryStatus struct {
	Effects map[Advisory]time.Time
	Suites  []string
	Kept    []AdvisoryNotice
	Blocked map[Advisory][]string
	Dropped map[string]int
}

func (a *Advisories) Status(now time.Time) AdvisoryStatus {
	a.advance(now)
	result := AdvisoryStatus{Effects: maps.Clone(a.active), Suites: a.accepted(), Blocked: map[Advisory][]string{}, Dropped: maps.Clone(a.dropped)}
	for k := range a.records {
		if v, ok := a.latest(k); ok {
			result.Kept = append(result.Kept, v.AdvisoryNotice)
		}
	}
	slices.SortFunc(result.Kept, func(x, y AdvisoryNotice) int {
		return cmp.Or(cmp.Compare(x.Issuer, y.Issuer), cmp.Compare(x.Target, y.Target), cmp.Compare(x.Name, y.Name))
	})
	for label, issuers := range a.asked {
		if _, on := a.active[label]; !on {
			result.Blocked[label] = slices.Clone(issuers)
			slices.Sort(result.Blocked[label])
		}
	}
	return result
}
