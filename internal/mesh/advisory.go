package mesh

import (
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const advisoryExtension = "advisory/1"

// Advisory is the proposed effect in a notice (MSH-071). Name and reason
// are text to show to the operator. Neither is an instruction to fetch.
type Advisory struct{ Target, Name, Effect string }

// AdvisoryFrom interprets an extension separately from checking the notice.
// A bad value or subject leaves an ordinary dispute. The extension is never
// critical. This function does not check the signature or feed membership.
func AdvisoryFrom(notice map[string]any) (Advisory, bool, error) {
	if notice["type"] != "wwap.notice" {
		return Advisory{}, false, nil
	}
	if slices.Contains(texts(notice["critical_extensions"]), advisoryExtension) {
		return Advisory{}, false, wwap.Refuse(wwap.Malformed, "an advisory cannot be critical")
	}
	ext, _ := notice["extensions"].(map[string]any)
	v, _ := ext[advisoryExtension].(map[string]any)
	if notice["kind"] != "disputed" || v == nil || wwap.CheckForm(advisoryExtension, v) != nil {
		return Advisory{}, false, nil
	}
	data, err := wwap.Canonical(v)
	if err != nil || notice["subject"] != wwap.RawDigest(data) {
		return Advisory{}, false, nil
	}
	return Advisory{v["target"].(string), v["name"].(string), v["effect"].(string)}, true, nil
}

// AdvisoryNotice can be displayed immediately, even before it is found
// in the chosen feed. It is not itself evidence of an effect.
type AdvisoryNotice struct {
	Advisory
	Issuer, Reason string
	IssuedAt       time.Time
}

type advisoryKey struct{ issuer, target, name string }
type delegationKey struct{ issuer, by string }
type opinion struct {
	AdvisoryNotice
	digest, by string
	from       time.Time
	tied       bool
}

// Advisories evaluates the optional profile for one operator. It starts
// with no chosen issuers and changes no running service or existing work.
// Supply events in the order in which this operator learns of them.
type Advisories struct {
	suites  []string
	follows map[string]string
	number  int
	keep    map[[2]string]bool
	ended   map[delegationKey]time.Time
	// Keep the newest instant even if the issuer's notice no longer
	// counts. Neither a replay nor a delegation ending can break a tie.
	records map[advisoryKey]opinion
	dropped map[string]int
	active  map[Advisory]time.Time
	asked   map[Advisory][]string
	now     time.Time
}

func NewAdvisories(suites []string) *Advisories {
	return &Advisories{suites: slices.Clone(suites), follows: map[string]string{}, keep: map[[2]string]bool{},
		ended: map[delegationKey]time.Time{}, records: map[advisoryKey]opinion{},
		dropped: map[string]int{}, active: map[Advisory]time.Time{}}
}

// Follow selects a specific feed. A switch of feed needs fresh evidence.
func (a *Advisories) Follow(issuer, feed string, now time.Time) {
	a.advance(now)
	if a.follows[issuer] != feed {
		a.forget(issuer)
		a.follows[issuer] = feed
		a.evaluate()
	}
}

func (a *Advisories) forget(issuer string) {
	for k := range a.records {
		if k.issuer == issuer {
			delete(a.records, k)
		}
	}
}

func (a *Advisories) Leave(issuer string, now time.Time) {
	a.advance(now)
	a.forget(issuer)
	delete(a.follows, issuer)
	a.evaluate()
}

// Choose sets the minimum number of different issuers. Zero restores the
// default of one when following a single issuer and two otherwise.
func (a *Advisories) Choose(number int, now time.Time) {
	a.advance(now)
	a.number = number
	a.evaluate()
}

// Keep gives a local decision precedence over all issuers.
func (a *Advisories) Keep(target, name string, now time.Time) {
	a.advance(now)
	a.keep[[2]string{target, name}] = true
	a.evaluate()
}

// EndDelegation records the effect of a checked revocation or identity
// change. A later observation cannot move a known end forward.
func (a *Advisories) EndDelegation(issuer, by string, effective, now time.Time) {
	a.advance(now)
	key := delegationKey{issuer, by}
	if end, ok := a.ended[key]; by != "" && (!ok || effective.Before(end)) {
		a.ended[key] = effective
		a.evaluate()
	}
}

// Receive takes a verified notice and the delegation that signed it (empty
// for the identity itself). Pass the feed only after checking membership.
// A copy outside that feed can be shown but never changes a decision.
func (a *Advisories) Receive(notice map[string]any, by, feed string, now time.Time) (*AdvisoryNotice, error) {
	a.advance(now)
	value, ok, err := AdvisoryFrom(notice)
	if err != nil {
		return nil, err
	}
	r, err := wwap.CheckRecord(notice, "wwap.notice")
	if err != nil {
		return nil, err
	}
	issued, issuer := r.Time("issued_at"), r.Str("issuer")
	if issued.After(now.Add(wwap.Skew)) {
		return nil, wwap.Refuse(wwap.NotCurrent, "advisory issued too far ahead")
	}
	if a.expired(issuer, by) {
		return nil, wwap.Refuse(wwap.NotAuthorized, "the advisory's delegation ended")
	}
	chosen, following := a.follows[issuer]
	if !ok || !following {
		return nil, nil
	}
	display := &AdvisoryNotice{value, issuer, r.Str("reason"), issued}
	if feed == "" || feed != chosen {
		return display, nil
	}
	key := advisoryKey{issuer, value.Target, value.Name}
	old, seen := a.records[key]
	switch {
	case !seen || issued.After(old.IssuedAt):
		a.records[key] = opinion{AdvisoryNotice: *display, digest: r.Digest(), by: by, from: r.Time("applies_from")}
	case issued.Equal(old.IssuedAt) && old.digest != r.Digest():
		old.tied = true
		a.records[key] = old
	default:
		return display, nil
	}
	a.evaluate()
	a.trim(issuer)
	return display, nil
}

func (a *Advisories) expired(issuer, by string) bool {
	end, ok := a.ended[delegationKey{issuer, by}]
	return ok && !a.now.Before(end)
}

func (a *Advisories) latest(k advisoryKey) (opinion, bool) {
	v, ok := a.records[k]
	return v, ok && !v.tied && !a.expired(k.issuer, v.by)
}
