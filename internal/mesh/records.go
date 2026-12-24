package mesh

import (
	"math/big"
	"slices"
	"strconv"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Put is the content of one `put` (MSH-021, MSH-022).
type Put struct {
	Evidence map[string]any
	Records  []map[string]any
	Objects  [][]byte
	Receipt  bool
}

// Result says what became of one object of a put.
type Result struct {
	Name, Status string // kept, known or refused
	Code, Known  *string
	Record       *wwap.Record // checked already; not part of the wire answer
}

func kept(name string) Result  { return Result{Name: name, Status: "kept"} }
func known(name string) Result { return Result{Name: name, Status: "known"} }

// refusal makes a result from an error. mark is the digest that the holder has for
// the slot, and "" when the refusal has nothing to do with a mark.
func refusal(name string, err error, mark string) Result {
	r := refused(name, wwap.CodeOf(err))
	if mark != "" {
		r.Known = &mark
	}
	return r
}

// JSON is the object of MSH-021.
func (r Result) JSON() map[string]any {
	text := func(s *string) any {
		if s == nil {
			return nil
		}
		return *s
	}
	return map[string]any{"name": r.Name, "status": r.Status, "code": text(r.Code), "known": text(r.Known)}
}

// Held is what the program needs to know of a record that is held.
type Held struct {
	Name, Type string
	Keys       []ListKey
	Received   time.Time
}

const day = 24 * time.Hour

// publicTypes are the records that can be listed here (MSH-002, MSH-016).
var publicTypes = map[string]bool{
	"wwap.identity": true, "wwap.delegation": true, "wwap.revocation": true,
	"wwap.node": true, "wwap.listing": true, "wwap.feed": true, "wwap.held": true,
	"wwap.notice": true, "wwap.witness": true, "wwap.sealing-key": true, "wwap.book-consent": true,
}

func isEvidence(recordType string) bool {
	return recordType == "wwap.identity" || recordType == "wwap.delegation" || recordType == "wwap.revocation"
}

// SlotOf names the slot of a record: records with the same slot replace each other
// (MSH-006). It is "" for a record without a slot.
func SlotOf(r *wwap.Record) string {
	parts := []string{r.Type, r.Str("issuer")}
	switch r.Type {
	case "wwap.node":
	case "wwap.listing":
		parts = append(parts, r.Str("listing_id"))
	case "wwap.feed":
		parts = append(parts, r.Str("feed_id"))
	case "wwap.held":
		of := r.Map("of")
		name, _ := of["name"].(string)
		if name == "" {
			name = r.Str("root")
		}
		parts = append(parts, of["kind"].(string), name)
	case "wwap.sealing-key":
		parts = append(parts, r.Str("method"))
	default:
		return ""
	}
	return joinSpace(parts)
}

// joinSpace: none of the parts can contain a space, so two slots never collide.
func joinSpace(parts []string) string {
	out := parts[0]
	for _, p := range parts[1:] {
		out += " " + p
	}
	return out
}

// RevisionOf is the revision of a record with a slot. It is at most the number of
// seconds of issued_at, so it fits.
func RevisionOf(r *wwap.Record) int64 {
	n, _ := strconv.ParseInt(r.Str("revision"), 10, 64)
	return n
}

// NextRevision is the revision that an issuer uses: the seconds of issued_at. When
// it has used this number already it waits for the next second, and so moves
// issued_at (MSH-006).
func NextRevision(last int64, now time.Time) (revision string, issuedAt time.Time) {
	t := now.UTC().Truncate(time.Second)
	if t.Unix() <= last {
		t = time.Unix(last+1, 0).UTC()
	}
	return strconv.FormatInt(t.Unix(), 10), t
}

// Mark is what a receiver remembers of a slot (MSH-006): the highest verified
// revision and its digest. Two names say that the issuer contradicted itself.
type Mark struct {
	Revision int64     `json:"revision"`
	Names    []string  `json:"names"`
	Until    time.Time `json:"until"`          // MSH-007
	From     string    `json:"from,omitempty"` // address group that sent the record
}

// Compare says how a record stands to the mark: "newer", "same", "older", or
// "contradiction" for another record with the same revision.
func (m *Mark) Compare(revision int64, name string) string {
	switch {
	case m == nil || revision > m.Revision:
		return "newer"
	case revision < m.Revision:
		return "older"
	case slices.Contains(m.Names, name):
		return "same"
	}
	return "contradiction"
}

// Take changes the mark for a verified record (MSH-006, MSH-007). A third record
// with one revision changes nothing.
func (m *Mark) Take(revision int64, name string, issuedAt, received time.Time) {
	until := received
	if issuedAt.After(until) {
		until = issuedAt
	}
	until = until.Add(90 * day)
	switch m.Compare(revision, name) {
	case "newer":
		*m = Mark{Revision: revision, Names: []string{name}, Until: until}
	case "contradiction":
		if len(m.Names) < 2 {
			m.Names = append(m.Names, name)
			if until.After(m.Until) {
				m.Until = until
			}
		}
	}
}

// Contradicted: the issuer signed two records with this revision, so neither is
// used.
func (m *Mark) Contradicted() bool { return m != nil && len(m.Names) > 1 }

// CheckPeriod is the period of a record that arrives now (WIR-009, MSH-007). A
// witness has only recorded_at, which is a report.
func CheckPeriod(r *wwap.Record, now time.Time) error { return wwap.CheckNow(r, now) }

// parsePublic reads a record that is offered to a holder, and gives its name and
// canonical bytes. The checks are size, encoding, structure (MSH-023).
func parsePublic(m map[string]any) (r *wwap.Record, name string, raw []byte, err error) {
	raw, err = wwap.Canonical(m)
	if err != nil {
		return nil, wwap.RawDigest(nil), nil, err
	}
	if name, err = wwap.RecordDigest(m); err != nil {
		return nil, wwap.RawDigest(raw), raw, err // it has no type or version, so no record name
	}
	if len(raw) > wwap.MaxRecordBytes {
		return nil, name, raw, wwap.Refuse(wwap.TooLarge, "a record of %d bytes", len(raw))
	}
	if t, _ := m["type"].(string); !publicTypes[t] && wwap.KnownType(t) {
		return nil, name, raw, wwap.Refuse(wwap.NotWanted, "%s is not a public record", t) // MSH-016
	}
	if r, err = wwap.ParseRecord(raw, ""); err != nil {
		return nil, name, raw, err
	}
	if r.Type == "wwap.held" && r.Str("state") == "delivered" { // MSH-016
		return nil, name, raw, wwap.Refuse(wwap.NotWanted, "a delivered receipt goes only to its sender and mailbox")
	}
	if len(KeysOf(r)) == 0 && r.Type != "wwap.book-consent" {
		return nil, name, raw, wwap.Refuse(wwap.NotWanted, "a witness with more than %d subjects is not listed", maxWitnessKeys)
	}
	return r, name, raw, nil
}

// decimal reads a counter that a schema has checked.
func decimal(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return new(big.Int)
	}
	return n
}
