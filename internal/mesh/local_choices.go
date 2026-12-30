package mesh

import (
	"slices"
	"time"
)

// SavedChoices is private to the holder. No record body or signature goes
// here. A slot mark alone cannot tell us which topics to count an omission on.
type SavedChoices struct {
	Local   []LocalChoice       `json:"local"`
	Omitted []omittedRecord     `json:"omitted,omitempty"`
	Files   map[string][]string `json:"files,omitempty"`
}

type LocalChoice struct {
	About    RefusalSubject `json:"about"`
	Decision Decision       `json:"decision"`
}

// SaveChoices takes a snapshot of local decisions, including explicit
// exceptions. Lists supplied by other operators are a separate input.
func (h *Holder) SaveChoices(now time.Time) *SavedChoices {
	c := h.choices
	if c == nil || len(c.Local) == 0 && len(c.Files) == 0 {
		return nil
	}
	saved := &SavedChoices{Files: copyFiles(c.Files)}
	for about, d := range c.Local {
		if !d.Until.IsZero() && !now.Before(d.Until) {
			continue
		}
		saved.Local = append(saved.Local, LocalChoice{about, d})
	}
	if len(saved.Local) == 0 && len(saved.Files) == 0 {
		return nil
	}
	for _, r := range h.omitted {
		if r.ended(now) {
			continue
		}
		if d, ok := c.explicit(r.subjects(c), now); ok && d.Refuse {
			r.Keys = slices.Clone(r.Keys)
			saved.Omitted = append(saved.Omitted, r)
		}
	}
	return saved
}

// RestoreChoices runs after the journal has been read, before taking
// questions. A newer mark can have reached disk before the last snapshot.
func (h *Holder) RestoreChoices(saved *SavedChoices, now time.Time) error {
	if saved == nil {
		return nil
	}
	c := Choices{Local: map[RefusalSubject]Decision{}, Files: saved.Files}
	for _, entry := range saved.Local {
		c.Local[entry.About] = entry.Decision
	}
	if err := h.ApplyChoices(c, now); err != nil {
		return err
	}
	for _, r := range saved.Omitted {
		if m := h.marks[r.Slot]; m != nil && !slices.Contains(m.Names, r.Name) {
			continue
		}
		if c.decision(r, now).Refuse {
			h.rememberOmitted(r, now)
		}
	}
	return nil
}
