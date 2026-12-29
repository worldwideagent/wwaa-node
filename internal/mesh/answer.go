package mesh

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Answer is a checked answer to a question.
type Answer struct {
	Found    *wwap.Record
	Records  []*wwap.Record // verified, in the order of the items
	Evidence map[string]any // of the records and of the answer, as it came
	Covers   bool
	Near     []Peer
	Missing  []string         // names of the items without a good record in `with`
	Unsent   []map[string]any // items beyond the last record in `with` (MSH-022)
}

// CheckAnswer checks the reply to a question that this node sent to `asked`
// (MSH-019, MSH-022). An answer that does not fit the question is refused. A record
// in it that does not verify is only left out, and its name stands in Missing.
func CheckAnswer(q *wwap.Record, asked string, body map[string]any, h *Holder, now time.Time) (*Answer, error) {
	if err := CheckBody("find-reply", body); err != nil {
		return nil, err
	}
	f, err := wwap.CheckRecord(body["record"], "wwap.found")
	if err != nil {
		return nil, err
	}
	w, err := questionOf(q)
	if err != nil {
		return nil, err
	}
	if err := fits(q, &w, f, asked); err != nil {
		return nil, err
	}
	evidence := body["evidence"].(map[string]any)
	if err := withinBytes(q, f, body); err != nil {
		return nil, err
	}
	b := h.newBatch(evidence, now)
	if q.Obj["sign"] == true {
		if err := b.checkSigned(f); err != nil {
			return nil, err
		}
	}
	a := &Answer{Found: f, Evidence: evidence, Covers: f.Obj["covers"] == true, Near: peersOf(f.Arr("near"))}
	good := map[string]bool{}
	for i, x := range body["with"].([]any) {
		r, err := b.listed(x, f.Arr("items"), i, &w)
		if err != nil {
			return nil, err
		}
		if r != nil && !good[r.Digest()] { // an item can stand there twice
			good[r.Digest()] = true
			a.Records = append(a.Records, r)
		}
	}
	for i, x := range f.Arr("items") {
		item := x.(map[string]any)
		if i >= len(body["with"].([]any)) {
			a.Unsent = append(a.Unsent, item)
		}
		if name := item["name"].(string); !good[name] {
			good[name] = true
			a.Missing = append(a.Missing, name)
		}
	}
	return a, nil
}

// CheckRetrieved applies the inline checks to a record fetched by name.
// Like CheckAnswer it uses the holder's evidence without storing the record.
func CheckRetrieved(r *wwap.Record, item map[string]any, region Region, evidence map[string]any, h *Holder, now time.Time) (*wwap.Record, error) {
	return h.newBatch(evidence, now).listed(r.Obj, []any{item}, 0, &wanted{region: &region})
}

// EvidenceOf collects the records of one signer from a reply to an
// evidence lookup. An identity can occur both as an item and as evidence.
func (a *Answer) EvidenceOf(id string) map[string]any {
	out, seen := newEvidence(), map[string]bool{}
	for _, key := range evidenceOrder {
		list, _ := a.Evidence[key].([]any)
		for _, x := range list {
			m := x.(map[string]any)
			if identityIn(m) == id {
				name, _ := wwap.RecordDigest(m)
				out[key] = append(out[key].([]any), x)
				seen[name] = true
			}
		}
	}
	for _, r := range a.Records {
		if key := evidenceList[r.Type]; key != "" && issuerOf(r) == id && !seen[r.Digest()] {
			out[key] = append(out[key].([]any), r.Obj)
		}
	}
	return out
}

// fits compares the members of an answer with the question.
func fits(q *wwap.Record, w *wanted, f *wwap.Record, asked string) error {
	wrong := func(format string, a ...any) error { return wwap.Refuse(wwap.BindingMismatch, format, a...) }
	mark, err := fingerprint(q)
	if err != nil {
		return err
	}
	switch items := f.Arr("items"); {
	case f.Str("issuer") != asked:
		return wrong("another node answered")
	case f.Str("query") != q.Digest():
		return wrong("the answer belongs to another question")
	case (q.Obj["sign"] == true) != (f.Obj["signatures"] != nil):
		return wrong("an answer is signed when, and only when, that was asked for")
	case w.region == nil && (f.Obj["covers"] == true || len(items) > 0):
		return wrong("the question had no region")
	case f.Obj["covers"] == true && !listingsAlone(w) && !answerCovers(f, w):
		return wrong("covers, and the region does not contain the question")
	case len(items) > w.limit:
		return wrong("%d items for a limit of %d", len(items), w.limit)
	case !strings.HasSuffix(f.Str("next"), "."+mark):
		return wrong("next belongs to another question")
	default:
		for _, x := range items {
			t := x.(map[string]any)["type"].(string)
			if len(w.types) > 0 && !slices.Contains(w.types, t) || w.filter != nil && t != "wwap.listing" {
				return wrong("%s was not asked for", t)
			}
		}
	}
	return nil
}

// listingsAlone is a question about listings and nothing else (MSH-041). A directory
// may cover one even when its region does not contain the question.
func listingsAlone(w *wanted) bool {
	return len(w.types) == 1 && w.types[0] == "wwap.listing"
}

// answerCovers: the region in the answer contains the region of the question (MSH-019).
func answerCovers(f *wwap.Record, w *wanted) bool {
	s, ok := f.Obj["region"].(string)
	if !ok || w.region == nil {
		return false
	}
	r, err := ParseRegion(s)
	return err == nil && r.Contains(*w.region)
}

// withinBytes: the records and the evidence that they need have at most the bytes that
// the question allows (MSH-018). Evidence of the answering node does not count,
// because the signature of the answer can need it.
func withinBytes(q, f *wwap.Record, body map[string]any) error {
	total := int64(0)
	add := func(v any) error {
		b, err := wwap.Canonical(v)
		total += int64(len(b))
		return err
	}
	for _, r := range body["with"].([]any) {
		if err := add(r); err != nil {
			return err
		}
	}
	for _, list := range evidenceOrder {
		for _, r := range body["evidence"].(map[string]any)[list].([]any) {
			if m, _ := r.(map[string]any); q.Obj["sign"] == true && identityIn(m) == f.Str("issuer") {
				continue
			}
			if err := add(r); err != nil {
				return err
			}
		}
	}
	if total > q.Int("bytes") {
		return wwap.Refuse(wwap.BindingMismatch, "%d bytes of records for a limit of %d", total, q.Int("bytes"))
	}
	return nil
}

// checkSigned verifies the signature of the answer itself.
func (b *batch) checkSigned(f *wwap.Record) error {
	s, err := b.store(f.Str("issuer"))
	if err != nil {
		return err
	}
	_, err = s.Verify(f, f.Str("issuer"), b.now)
	return err
}

// listed checks record number i of `with`. The error says that the answer
// contradicts itself or the question. nil without an error is a record that cannot
// be used.
func (b *batch) listed(x any, items []any, i int, w *wanted) (*wwap.Record, error) {
	wrong := func(format string, a ...any) error { return wwap.Refuse(wwap.BindingMismatch, format, a...) }
	m, _ := x.(map[string]any)
	if i >= len(items) {
		return nil, wrong("more records than items")
	}
	item := items[i].(map[string]any)
	if name, err := wwap.RecordDigest(m); err != nil || name != item["name"] || m["type"] != item["type"] {
		return nil, wrong("record %d is not item %d", i, i)
	}
	if t, _ := m["type"].(string); !publicTypes[t] && wwap.KnownType(t) {
		return nil, wrong("%s has no key", t) // MSH-016
	}
	r, _, raw, err := parsePublic(m)
	if err != nil {
		return nil, nil
	}
	if strconv.Itoa(len(raw)) != item["size"] {
		return nil, wrong("record %d has another size than its item", i)
	}
	if !slices.ContainsFunc(KeysOf(r), func(k ListKey) bool { return w.region.Contains(OfKey(k.Key())) }) {
		return nil, wrong("record %d has no key in the region", i)
	}
	if !w.filter.Matches(r) {
		return nil, wrong("record %d does not match the filter", i)
	}
	if CheckPeriod(r, b.now) != nil {
		return nil, nil // the clock of this node can be wrong, and then the rest of the answer shows it (MSH-031)
	}
	s, err := b.store(issuerOf(r))
	if err != nil {
		return nil, nil
	}
	if isEvidence(r.Type) {
		if b.mergeOne(r, s) != nil {
			return nil, nil
		}
		return r, nil
	}
	good, _, err := s.VerifyCopy(r, b.now)
	if err != nil {
		return nil, nil
	}
	return good, nil
}

// peersOf reads `near` or the peers of a card. An address with an unknown binding
// stays, because the caller skips what it cannot use.
func peersOf(list []any) []Peer {
	var out []Peer
	for _, x := range list {
		m, _ := x.(map[string]any)
		p := Peer{}
		p.ID, _ = m["id"].(string)
		at, _ := m["at"].([]any)
		for _, l := range at {
			o, _ := l.(map[string]any)
			a := Address{}
			a.Binding, _ = o["binding"].(string)
			a.Address, _ = o["address"].(string)
			p.At = append(p.At, a)
		}
		if s, ok := m["region"].(string); ok {
			if r, err := ParseRegion(s); err == nil {
				p.Region = &r
			}
		}
		out = append(out, p)
	}
	return out
}

// --- bodies (MSH-021, MSH-022) ---

// MaxBody is the most bytes of a frame body of these operations.
const MaxBody = 2097152

// CheckBody checks the form of a body: find, find-reply, get, get-reply, put,
// put-reply, report or report-reply. The records in it are not read, because one bad record does not spoil
// the others.
func CheckBody(name string, v any) error {
	if err := wwap.CheckForm("body."+name, v); err != nil {
		return err
	}
	m := v.(map[string]any)
	switch name {
	case "put":
		return checkPutBody(m)
	case "put-reply":
		return checkPutReply(m)
	case "report":
		if !wwap.ReportClass(m["class"].(string)) {
			return wwap.Refuse(wwap.Malformed, "a report class must be registered or a URI")
		}
		raw, err := wwap.Canonical(m)
		if err != nil {
			return err
		}
		if len(raw) > MaxReportBytes {
			return wwap.Refuse(wwap.TooLarge, "report exceeds %d bytes", MaxReportBytes)
		}
	}
	return nil
}

// MaxReportBytes limits a private report body (MSH-022).
const MaxReportBytes = 16384

// CheckReportReply checks an answer against the report that was sent (MSH-067).
func CheckReportReply(id string, reply map[string]any) error {
	if err := CheckBody("report-reply", reply); err != nil {
		return err
	}
	if reply["report_id"] != id {
		return wwap.Refuse(wwap.BindingMismatch, "the reply names a different report")
	}
	return nil
}

// CheckGot gives the bytes in the reply to a `get` in a frame, when they are the
// object that was asked for.
func CheckGot(name string, reply map[string]any) ([]byte, error) {
	if err := CheckBody("get-reply", reply); err != nil {
		return nil, err
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(reply["bytes"].(string))
	if err != nil {
		return nil, wwap.Refuse(wwap.Malformed, "bytes is not base64url")
	}
	if reply["name"] != name {
		return nil, wwap.Refuse(wwap.BindingMismatch, "the reply names another object")
	}
	return b, CheckName(name, b)
}

func checkPutBody(m map[string]any) error {
	records, objects := m["records"].([]any), m["objects"].([]any)
	recs := make([]map[string]any, len(records))
	for i, r := range records {
		rec, ok := r.(map[string]any)
		if !ok {
			return wwap.Refuse(wwap.Malformed, "record %d is not an object", i)
		}
		recs[i] = rec
	}
	if err := putWithin(recs, len(objects)); err != nil {
		return err
	}
	total := 0
	for i, r := range records {
		if _, err := wwap.RecordDigest(r.(map[string]any)); err != nil {
			return wwap.Refuse(wwap.Malformed, "record %d has no type and version, so its result could not name it", i)
		}
		b, err := wwap.Canonical(r)
		if err != nil {
			return err
		}
		total += len(b)
	}
	for _, o := range objects {
		b, err := base64.RawURLEncoding.Strict().DecodeString(o.(string))
		if err != nil {
			return wwap.Refuse(wwap.Malformed, "an object is not base64url")
		}
		if len(b) > wwap.PieceBytes {
			return wwap.Refuse(wwap.TooLarge, "an object of %d bytes", len(b))
		}
		total += len(b)
	}
	if total > wwap.MaxPutBytes {
		return wwap.Refuse(wwap.TooLarge, "a put of %d bytes", total)
	}
	return nil
}

// checkPutReply: refused has a code and the others have none, and `known` goes only
// with a refusal.
func checkPutReply(m map[string]any) error {
	for i, x := range m["results"].([]any) {
		r := x.(map[string]any)
		refused := r["status"] == "refused"
		if refused != (r["code"] != nil) || !refused && r["known"] != nil {
			return wwap.Refuse(wwap.Malformed, "result %d contradicts itself", i)
		}
	}
	return nil
}

// ParsePut reads the body of a put.
func ParsePut(v any) (Put, error) {
	if err := CheckBody("put", v); err != nil {
		return Put{}, err
	}
	m := v.(map[string]any)
	p := Put{Evidence: m["evidence"].(map[string]any), Receipt: m["receipt"] == true}
	for _, r := range m["records"].([]any) {
		p.Records = append(p.Records, r.(map[string]any))
	}
	for _, o := range m["objects"].([]any) {
		b, _ := base64.RawURLEncoding.DecodeString(o.(string))
		p.Objects = append(p.Objects, b)
	}
	return p, nil
}

// Names gives the names in the order of the results: records first, then objects.
func (p Put) Names() []string {
	var names []string
	for _, r := range p.Records {
		n, err := wwap.RecordDigest(r)
		if err != nil {
			raw, _ := wwap.Canonical(r)
			n = wwap.RawDigest(raw)
		}
		names = append(names, n)
	}
	for _, o := range p.Objects {
		names = append(names, wwap.RawDigest(o))
	}
	return names
}

// CheckResults compares the results of a put with what was sent: one for each
// object, in order (MSH-021).
func CheckResults(p Put, body map[string]any) error {
	if err := CheckBody("put-reply", body); err != nil {
		return err
	}
	names := p.Names()
	results := body["results"].([]any)
	if len(results) != len(names) {
		return wwap.Refuse(wwap.BindingMismatch, "%d results for %d objects", len(results), len(names))
	}
	for i, x := range results {
		if x.(map[string]any)["name"] != names[i] {
			return wwap.Refuse(wwap.BindingMismatch, "result %d has another name", i)
		}
	}
	return nil
}

// --- placement (MSH-019) ---

// PlacementOf says how entry i of a ranked list came to its place: `none`, `paid` or
// `unknown`. A placement that is missing, or stands in a list that nobody signed, is
// unknown.
func PlacementOf(r *wwap.Record, i int) string {
	list, _ := r.Map("extensions")["placement/1"].([]any)
	if i >= len(list) || len(r.Arr("signatures")) == 0 {
		return "unknown"
	}
	s, _ := list[i].(map[string]any)["status"].(string)
	return s
}
