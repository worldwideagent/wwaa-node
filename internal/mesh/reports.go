package mesh

import (
	"maps"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// ReportDestinations returns the nodes to contact separately for MSH-067.
// The caller tells the sender about address visibility, then uses a fresh
// pinned connection to each. There is no forwarding.
func ReportDestinations(class string, returned []string, answers map[string]string) []string {
	nodes := map[string]bool{}
	if class == "objection" {
		for host, code := range answers {
			if code == wwap.NotWanted {
				nodes[host] = true
			}
		}
	} else {
		for _, host := range returned {
			nodes[host] = true
		}
	}
	return slices.Sorted(maps.Keys(nodes))
}

// Reports holds one operator's private inbox. This in-memory implementation
// is for local use. It does not enable a network endpoint. A service must
// preserve decisions and pending reports across restarts. Serialize these
// operations with the holder's other methods.
type Reports struct {
	holder     *Holder
	room       int
	actsOn     []string
	acted      map[RefusalSubject]bool
	pending    map[string]pendingReport
	answers    map[string]reportAnswer
	nextExpiry time.Time
}

type pendingReport struct {
	about RefusalSubject
	group string
	raw   []byte
	at    time.Time
}

type reportAnswer struct {
	binding, state string
	text           any
	at             time.Time
}

// NewReports accepts only those classes for which the operator opted in to
// a temporary refusal before review. Use one inbox per holder.
func NewReports(h *Holder, classes []string) *Reports {
	if h.reportTimes == nil {
		h.reportTimes = map[string]time.Time{}
	}
	return &Reports{holder: h, room: 256, actsOn: slices.Clone(classes), acted: map[RefusalSubject]bool{}, pending: map[string]pendingReport{}, answers: map[string]reportAnswer{}}
}

// Pending returns copies for the operator only, without any network
// information. Pass nil for all subjects.
func (b *Reports) Pending(about *RefusalSubject) []map[string]any {
	var reports []map[string]any
	for _, id := range slices.Sorted(maps.Keys(b.pending)) {
		row := b.pending[id]
		if about == nil || row.about == *about {
			m, _ := wwap.ParseStrict(row.raw)
			reports = append(reports, m.(map[string]any))
		}
	}
	return reports
}

// reportSubject also recognizes a refusal of the whole issuer when the
// caller names a listing that the node has never been offered.
func (h *Holder) reportSubject(about RefusalSubject, now time.Time) (bool, Decision, string) {
	c := h.choices
	if c == nil {
		c = &Choices{}
	}
	for _, it := range h.items {
		if it.returns(now) && slices.Contains(description(it).subjects(c), about) {
			return true, Decision{}, it.Issuer
		}
	}
	// Only the record itself identifies its issuer. A wwap.held
	// about a file does not make the holder that file's issuer.
	if r, ok := h.omitted[about.Object]; ok && !r.ended(now) {
		if d := c.decision(r, now); d.Refuse {
			return false, d, r.Issuer
		}
	}
	keys := []RefusalSubject{about}
	if about.ListingID != "" {
		keys = append(keys, RefusalSubject{Issuer: about.Issuer})
	}
	d := c.resolve(keys, now, nil)
	if !d.Refuse {
		// A broad question can cover several refusals. Its public
		// answer must be independent of their iteration order.
		for _, r := range h.omitted {
			if r.ended(now) || !slices.Contains(r.subjects(c), about) {
				continue
			}
			if decision := c.decision(r, now); decision.Refuse {
				d = decision
				if d.Reason != "child-abuse" {
					break
				}
			}
		}
	}
	return false, d, about.Issuer
}

func reportReply(id, state string, at time.Time, text any) map[string]any {
	return map[string]any{"report_id": id, "state": state, "at": wwap.FormatInstant(at), "text": text}
}

// Receive checks a private report and returns only its sender's answer.
// Supply an address group here, never an individual network address.
func (b *Reports) Receive(report map[string]any, group string, now time.Time) (map[string]any, error) {
	if err := CheckBody("report", report); err != nil {
		return nil, err
	}
	raw, _ := wwap.Canonical(report)
	id := report["report_id"].(string)
	if !b.nextExpiry.IsZero() && !now.Before(b.nextExpiry) {
		b.nextExpiry = time.Time{}
		for key, answer := range b.answers {
			if !now.Before(answer.at.Add(30 * day)) {
				delete(b.answers, key)
			} else {
				b.trackExpiry(answer.at)
			}
		}
	}
	changed := func() error { return wwap.Refuse(wwap.BindingMismatch, "the report has changed") }
	if a, ok := b.answers[id]; ok {
		if a.binding != wwap.RawDigest(raw) {
			return nil, changed()
		}
		return reportReply(id, a.state, a.at, a.text), nil
	}
	if old, ok := b.pending[id]; ok {
		if !slices.Equal(raw, old.raw) {
			return nil, changed()
		}
		return reportReply(id, "received", old.at, nil), nil
	}
	about := refusalSubject(report["about"].(map[string]any))
	held, d, issuer := b.holder.reportSubject(about, now)
	class := report["class"].(string)
	objection := class == "objection"
	if d.Refuse {
		if d.Reason == "child-abuse" {
			at, ok := b.holder.reportTimes[issuer+"\x00"+id]
			if !objection || issuer == "" || !ok || now.Before(at) || now.Sub(at) > 300*time.Second {
				return reportReply(id, "not-held", now, nil), nil
			}
		}
		if !objection {
			return reportReply(id, "refused", now, nil), nil
		}
	} else if !held {
		return reportReply(id, "not-held", now, nil), nil
	} else if objection {
		return reportReply(id, "kept", now, nil), nil
	}

	count := 0
	for _, p := range b.pending {
		if p.group == group {
			count++
		}
	}
	if len(b.pending) >= b.room || count >= b.room/4 {
		return nil, wwap.Refuse(wwap.Busy, "no room for this report")
	}
	if !objection && slices.Contains(b.actsOn, class) && !b.acted[about] {
		d := Decision{Refuse: true, Reason: class, Until: now.Add(7 * day)}
		if err := b.apply(about, d, now); err != nil {
			return nil, err
		}
		b.acted[about] = true
	}
	b.pending[id] = pendingReport{about, group, raw, now}
	return reportReply(id, "received", now, nil), nil
}

func (b *Reports) apply(about RefusalSubject, d Decision, now time.Time) error {
	h := b.holder
	if h.choices == nil {
		h.choices = &Choices{}
	}
	if h.choices.Local == nil {
		h.choices.Local = map[RefusalSubject]Decision{}
	}
	h.choices.Local[about] = d
	return h.refreshChoices(now)
}

// Avoid walking a month of answers on every submission.
func (b *Reports) trackExpiry(at time.Time) {
	end := at.Add(30 * day)
	if b.nextExpiry.IsZero() || end.Before(b.nextExpiry) {
		b.nextExpiry = end
	}
}

// Decide answers every pending report about this subject. Once answered,
// only a binding and the decision remain. A nil text omits the explanation.
func (b *Reports) Decide(about RefusalSubject, d Decision, text *string, now time.Time) error {
	state := "kept"
	if d.Refuse {
		state = "refused"
	}
	var note any
	if text != nil {
		note = *text
	}
	var ids []string
	for id, row := range b.pending {
		if row.about == about {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return wwap.Refuse(wwap.NotHeld, "no such pending report")
	}
	if err := CheckReportReply(ids[0], reportReply(ids[0], state, now, note)); err != nil {
		return err
	}
	if err := b.apply(about, d, now); err != nil {
		return err
	}
	b.trackExpiry(now)
	for _, id := range ids {
		b.answers[id] = reportAnswer{wwap.RawDigest(b.pending[id].raw), state, note, now}
		delete(b.pending, id)
	}
	return nil
}
