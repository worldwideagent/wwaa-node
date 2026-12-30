package mesh

import (
	"bytes"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// RefusalSubject names one object, one listing across revisions, or everything
// published by one issuer. Only the last form has Issuer but no ListingID.
type RefusalSubject struct {
	Object, Issuer, ListingID string
}

// CheckSubject reads the same three forms of "about" for local decisions.
func CheckSubject(m map[string]any) (RefusalSubject, error) {
	if err := wwap.CheckForm("mesh.about", m); err != nil {
		return RefusalSubject{}, err
	}
	return refusalSubject(m), nil
}

func refusalSubject(m map[string]any) RefusalSubject {
	var s RefusalSubject
	s.Object, _ = m["object"].(string)
	s.Issuer, _ = m["issuer"].(string)
	s.ListingID, _ = m["listing_id"].(string)
	return s
}

// RefusalEntry is one recommendation from a list. Reading it is not an
// operator decision to follow the list.
type RefusalEntry struct {
	About RefusalSubject
	Class string
	Until time.Time
}

// ReadRefusalList checks an entire file before returning any entries (MSH-070).
// A nil listing means a private handover. For a public file the caller must
// separately verify the signature of the announcement and the issuer it follows.
func ReadRefusalList(listing map[string]any, raw []byte) ([]RefusalEntry, error) {
	var r *wwap.Record
	if listing != nil {
		var err error
		r, err = wwap.CheckRecord(listing, "wwap.listing")
		if err != nil {
			return nil, err
		}
	}
	return readEntries(r, raw)
}

func readEntries(r *wwap.Record, raw []byte) ([]RefusalEntry, error) {
	if len(raw) > wwap.MaxListBytes {
		return nil, wwap.Refuse(wwap.Malformed, "refusal list too large")
	}
	var latest time.Time
	if r != nil {
		v, present := r.Map("extensions")[wwap.ExtRefusalList]
		if !present {
			return nil, wwap.Refuse(wwap.Malformed, "listing names no refusal list")
		}
		if (v == nil) != (len(raw) == 0) {
			return nil, wwap.Refuse(wwap.BindingMismatch, "announced and supplied list disagree on emptiness")
		}
		if v != nil {
			want, err := parcelFile(v.(map[string]any))
			if err != nil {
				return nil, err
			}
			actual, _ := FileOf(raw)
			if *want != actual {
				return nil, wwap.Refuse(wwap.BindingMismatch, "file differs from the announced list")
			}
		}
		latest = r.Time("issued_at").Add(400 * 24 * time.Hour)
	}
	var entries []RefusalEntry
	var previous []byte
	for len(raw) > 0 {
		line, rest, ok := bytes.Cut(raw, []byte{'\n'})
		if !ok || bytes.Compare(previous, line) >= 0 {
			return nil, wwap.Refuse(wwap.Malformed, "expected sorted distinct lines ending in LF")
		}
		parsed, err := wwap.ParseStrict(line)
		if err != nil || wwap.CheckForm("mesh.refusal", parsed) != nil {
			return nil, wwap.Refuse(wwap.Malformed, "invalid refusal list entry")
		}
		canonical, err := wwap.Canonical(parsed)
		if err != nil || !bytes.Equal(line, canonical) {
			return nil, wwap.Refuse(wwap.Malformed, "non-canonical refusal list entry")
		}
		entry := parsed.(map[string]any)
		class := entry["class"].(string)
		if !wwap.ReportClass(class) {
			return nil, wwap.Refuse(wwap.Malformed, "unknown report class")
		}
		until, err := wwap.ParseInstant(entry["until"].(string))
		if err != nil {
			return nil, err
		}
		if r != nil {
			switch class {
			case "child-abuse", "intimate-image", "objection", "private-data":
				return nil, wwap.Refuse(wwap.Malformed, "private class on a public list")
			}
			if until.After(latest) {
				return nil, wwap.Refuse(wwap.Malformed, "entry ends more than 400 days after publication")
			}
		}
		entries = append(entries, RefusalEntry{refusalSubject(entry["about"].(map[string]any)), class, until})
		previous, raw = line, rest
	}
	return entries, nil
}
