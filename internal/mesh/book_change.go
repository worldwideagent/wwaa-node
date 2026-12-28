package mesh

import (
	"slices"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// BookRescue is the history and the old members named by a rescue.
type BookRescue struct {
	Size       uint64
	Root       string
	OldMembers []string
}

func (p *BookPaper) readSettings(r map[string]any) error {
	p.Standby = textList(r["standby"])
	q, _ := r["standby_quorum"].(int64)
	p.StandbyQuorum = int(q)
	if len(p.Standby) > 0 && (q < 1 || q > int64(len(p.Standby)) || repeats(p.Standby)) {
		return carryErr(wwap.Malformed, "invalid standby membership or quorum")
	}

	// Keep only a comparison of the settings LDG-059 leaves unchanged.
	settings := map[string]any{}
	for _, key := range []string{"quorum", "standby_quorum", "ledger_version", "gather_seconds",
		"pulse_seconds", "silent_seconds", "keep_seconds", "replace_seconds", "rescue_seconds", "rules"} {
		settings[key] = r[key]
	}
	data, err := wwap.Canonical(settings)
	if err != nil {
		return err
	}
	p.fixed = wwap.RawDigest(data)
	if r["rescue"] != nil {
		rescue, _ := r["rescue"].(map[string]any)
		from, _ := rescue["from"].(map[string]any)
		size, err := counterOf(from["size"])
		if err != nil {
			return err
		}
		root, _ := from["root"].(string)
		old := textList(rescue["old_members"])
		if root == "" || repeats(old) {
			return carryErr(wwap.Malformed, "invalid history or repeated old member")
		}
		p.Rescue = &BookRescue{size, root, old}
	}
	return nil
}

func (p *BookPaper) participants() []string {
	return slices.Concat(p.Writers, p.Members, p.Standby)
}

// promotion returns the only new member if the lighter LDG-059 rule applies.
func (p *BookPaper) promotion(before *BookPaper) string {
	if p.fixed == "" || p.fixed != before.fixed || len(p.Members) != len(before.Members) ||
		len(p.Standby) < 4 || len(p.Standby) >= 2*p.StandbyQuorum || p.Rescue != nil {
		return ""
	}
	var left, joined []string
	for _, id := range before.Members {
		if !slices.Contains(p.Members, id) {
			left = append(left, id)
		}
	}
	for _, id := range p.Members {
		if !slices.Contains(before.Members, id) {
			joined = append(joined, id)
		}
	}
	if len(left) != 1 || len(joined) != 1 || !slices.Contains(before.Standby, joined[0]) {
		return ""
	}
	standby := slices.DeleteFunc(slices.Clone(before.Standby), func(id string) bool { return id == joined[0] })
	if !slices.Equal(standby, p.Standby) {
		return ""
	}
	// The new member might already be a writer. Keep the first occurrence.
	var writers []string
	for _, id := range before.Writers {
		if id == left[0] {
			id = joined[0]
		}
		if !slices.Contains(writers, id) {
			writers = append(writers, id)
		}
	}
	if !slices.Equal(writers, p.Writers) {
		return ""
	}
	return joined[0]
}

// checkRescue checks the public evidence a holder needs under MSH-044.
// An old member stops, and a quorum of standby members agrees in one round.
func (p *BookPaper) checkRescue(before *BookPaper, agreed map[string]bool, with []*BookPaper) error {
	from := p.Rescue
	if before.StandbyQuorum < 1 || len(from.OldMembers) <= len(before.Members)-before.Quorum {
		return carryErr(wwap.NotAuthorized, "no rescue of this term")
	}
	for _, id := range from.OldMembers {
		if !slices.Contains(before.Members, id) {
			return carryErr(wwap.NotAuthorized, "not a member of the halted term")
		}
	}
	allowed, named := before.participants(), p.participants()
	for _, id := range named {
		if !slices.Contains(allowed, id) {
			return carryErr(wwap.NotAuthorized, "a new participant in a rescue")
		}
	}
	for _, id := range named {
		if !agreed[id] {
			return missingPaper("a consent for the rescue")
		}
	}
	stopped := map[string]bool{}
	votes := map[uint64]map[string]bool{}
	for _, c := range with {
		if c.Type != "wwap.cosign" || c.Book != p.Book || c.Term != before.Term || c.Subject != p.Name || c.Size != from.Size || c.Root != from.Root {
			continue
		}
		switch c.Kind {
		case "stop":
			stopped[c.Signer] = true
		case "rescue":
			if slices.Contains(before.Standby, c.Signer) {
				if votes[c.Epoch] == nil {
					votes[c.Epoch] = map[string]bool{}
				}
				votes[c.Epoch][c.Signer] = true
			}
		}
	}
	for _, id := range from.OldMembers {
		if !stopped[id] {
			return missingPaper("a stop statement for the rescue")
		}
	}
	for _, round := range votes {
		if len(round) >= before.StandbyQuorum {
			return nil
		}
	}
	return missingPaper("a standby quorum in one round")
}
