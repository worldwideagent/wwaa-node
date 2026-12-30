package node

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// Choice is a local operator command. It is never a peer message.
type Choice struct {
	Action string `json:"action"`
	About  obj    `json:"about,omitempty"`
}

// Decide returns the current choices on "list". Changes return no private
// information and take effect before the node acknowledges them.
func (n *Node) Decide(c Choice) ([]Choice, error) {
	done, ok := n.enterTask()
	if !ok {
		return nil, errClosing
	}
	defer done()
	if c.Action == "list" && c.About == nil {
		n.mu.Lock()
		choices := n.hold.LocalChoices(n.choiceTime(n.clock.Now()))
		n.mu.Unlock()
		slices.SortFunc(choices, func(a, b mesh.LocalChoice) int {
			return cmp.Or(cmp.Compare(a.About.Object, b.About.Object), cmp.Compare(a.About.Issuer, b.About.Issuer), cmp.Compare(a.About.ListingID, b.About.ListingID))
		})
		out := make([]Choice, 0, len(choices))
		for _, row := range choices {
			s := row.About
			what := obj{"issuer": s.Issuer, "listing_id": nil}
			if s.Object != "" {
				what = obj{"object": s.Object}
			} else if s.ListingID != "" {
				what["listing_id"] = s.ListingID
			}
			action := "keep"
			if row.Decision.Refuse {
				action = "refuse"
			}
			out = append(out, Choice{action, what})
		}
		return out, nil
	}
	about, err := mesh.CheckSubject(c.About)
	if err != nil {
		return nil, fmt.Errorf("invalid decision subject: %w", err)
	}
	var decision *mesh.Decision
	switch c.Action {
	case "refuse", "keep":
		decision = &mesh.Decision{Refuse: c.Action == "refuse"}
	case "end":
	default:
		return nil, fmt.Errorf("choose refuse, keep, end or list")
	}
	n.imports.Lock()
	defer n.imports.Unlock()
	n.mu.Lock()
	err = n.hold.ChangeChoice(about, decision, n.choiceTime(n.clock.Now()))
	n.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// save prunes the publication schedule under the same lock.
	n.changed.Store(true)
	return nil, n.save()
}
