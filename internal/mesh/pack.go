package mesh

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The frame of WIR-045 and the limits of MSH-021 and MSH-022 for a put.
const (
	packFrameHeader  = 12
	packFrameVersion = 0x53
	packPutOperation = 41
	packMaxBody      = 2097152
	packMaxPutBytes  = 1048576
	packMaxObject    = 262144
	packBodyDepth    = wwap.MaxDepth + wwap.MessageLevels
)

// Status of a pack, MSH-049.
const (
	PackComplete   = "complete"
	PackIncomplete = "incomplete"
	PackUnknown    = "unknown"
)

func carryErr(code, format string, a ...any) *wwap.Error {
	return &wwap.Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// PackReport says what a reader found in a pack and how far it came.
type PackReport struct {
	Puts   []Put          // the undamaged frames in order, the one with the list too
	Bytes  int            // position behind the last undamaged frame
	Names  []string       // records and objects that a list has to cover, in its order
	Status string         // PackComplete, PackIncomplete or PackUnknown
	List   map[string]any // the wwap.held record at the end, or nil
	Err    error          // why the reader stopped before the end, or nil
}

// ReadPack reads a pack from a stranger. puts holds the undamaged frames, names
// what a list has to cover, and err why the reader stopped early.
func ReadPack(b []byte) (puts []Put, status string, names []string, err error) {
	r := ScanPack(b)
	return r.Puts, r.Status, r.Names, r.Err
}

// ScanPack is ReadPack with everything that a report to a person needs. It checks
// no signature: the caller does that for each record, also for the list.
func ScanPack(b []byte) *PackReport { // MSH-049
	r := &PackReport{Status: PackUnknown}
	var perFrame [][]string
	for r.Bytes < len(b) {
		p, names, size, err := readPutFrame(b[r.Bytes:])
		if err != nil {
			r.Err = fmt.Errorf("frame %d at byte %d: %w", len(r.Puts), r.Bytes, err)
			break
		}
		r.Puts = append(r.Puts, p)
		perFrame = append(perFrame, names)
		r.Bytes += size
	}
	if len(b) == 0 {
		r.Err = carryErr(wwap.Malformed, "a pack has at least one frame")
	}
	// A list counts only at the end. Before other frames it is a record like others,
	// and before damaged bytes nobody knows what is missing.
	last := len(r.Puts) - 1
	if last >= 0 && r.Err == nil && isPackList(r.Puts[last]) {
		r.List = r.Puts[last].Records[0]
		perFrame = perFrame[:last]
	}
	for _, names := range perFrame {
		r.Names = append(r.Names, names...)
	}
	if r.List != nil {
		r.Status = PackIncomplete
		if listFits(r.List, r.Names) {
			r.Status = PackComplete
		}
	}
	return r
}

// readPutFrame reads the first frame of b and gives the names of its records and
// objects, in this order, and its length. Nothing is read before its length is
// checked.
func readPutFrame(b []byte) (p Put, names []string, size int, err error) {
	n, err := putFrameLength(b)
	if err != nil {
		return p, nil, 0, err
	}
	body := b[packFrameHeader : packFrameHeader+n]
	v, err := wwap.ParseStrictDepth(body, packBodyDepth)
	if err != nil {
		return p, nil, 0, err
	}
	c, err := wwap.Canonical(v)
	if err != nil {
		return p, nil, 0, err
	}
	if string(c) != string(body) { // WIR-045
		return p, nil, 0, carryErr(wwap.Malformed, "the body is not in canonical form")
	}
	p, err = putOf(v)
	if err != nil {
		return p, nil, 0, err
	}
	names, err = putNames(p)
	return p, names, packFrameHeader + n, err
}

// putFrameLength checks the header of a frame against WIR-045 and against the
// bytes that are there, and gives the length of the body.
func putFrameLength(b []byte) (int, error) {
	if len(b) < packFrameHeader {
		return 0, carryErr(wwap.Malformed, "%d bytes are no frame header", len(b))
	}
	if string(b[:4]) != "WWAP" || b[4] != packFrameVersion {
		return 0, carryErr(wwap.Malformed, "no WWAP frame of version 0x53")
	}
	if b[5] != packPutOperation {
		return 0, carryErr(wwap.UnsupportedRecord, "operation %d in a pack", b[5])
	}
	if b[6] != 0 || b[7] != 0 {
		return 0, carryErr(wwap.Malformed, "a pack holds requests only")
	}
	n := int64(binary.BigEndian.Uint32(b[8:]))
	if n > packMaxBody { // MSH-022
		return 0, carryErr(wwap.TooLarge, "a body of %d bytes", n)
	}
	if n > int64(len(b)-packFrameHeader) {
		return 0, carryErr(wwap.Malformed, "a body of %d bytes, %d are left", n, len(b)-packFrameHeader)
	}
	return int(n), nil
}

// putOf turns the body of a put request into a Put. It checks the members of the
// body and not the records in it.
func putOf(v any) (Put, error) { // MSH-022
	m, _ := v.(map[string]any)
	ev, ok1 := m["evidence"].(map[string]any)
	recs, ok2 := m["records"].([]any)
	objs, ok3 := m["objects"].([]any)
	receipt, ok4 := m["receipt"].(bool)
	if !ok1 || !ok2 || !ok3 || !ok4 || len(m) != 4 {
		return Put{}, carryErr(wwap.Malformed, "a put has evidence, records, objects and receipt")
	}
	for _, k := range []string{"identity_records", "delegations", "revocations"} { // WIR-024
		a, ok := ev[k].([]any)
		for _, x := range a {
			_, is := x.(map[string]any)
			ok = ok && is
		}
		if !ok || len(ev) != 3 {
			return Put{}, carryErr(wwap.Malformed, "evidence has three arrays of records")
		}
	}
	p := Put{Evidence: ev, Receipt: receipt}
	for _, x := range recs {
		r, ok := x.(map[string]any)
		if !ok {
			return Put{}, carryErr(wwap.Malformed, "a record is a JSON object")
		}
		p.Records = append(p.Records, r)
	}
	for _, x := range objs {
		s, _ := x.(string)
		o, err := wwap.B64Decode(s)
		if err != nil {
			return Put{}, err
		}
		if len(o) == 0 {
			return Put{}, carryErr(wwap.Malformed, "an object has at least one byte")
		}
		if len(o) > packMaxObject {
			return Put{}, carryErr(wwap.TooLarge, "an object of %d bytes", len(o))
		}
		p.Objects = append(p.Objects, o)
	}
	if err := putWithin(p.Records, len(p.Objects)); err != nil {
		return Put{}, err
	}
	return p, checkPutBytes(p)
}

// countTermEvidence recognizes only statements and consents about a book
// that travels with them (MSH-021, MSH-044).
func countTermEvidence(records []map[string]any) int {
	books := map[string]bool{}
	for _, r := range records {
		if r["type"] != "wwap.book" {
			continue
		}
		if d, err := wwap.RecordDigest(r); err == nil {
			books[d] = true
		}
	}
	count := 0
	for _, r := range records {
		var subject string
		switch r["type"] {
		case "wwap.book-consent":
			subject, _ = r["book_record"].(string)
		case "wwap.cosign":
			if r["statement"] == "stop" || r["statement"] == "rescue" {
				subject, _ = r["subject"].(string)
			}
		}
		if books[subject] {
			count++
		}
	}
	return count
}

func putWithin(records []map[string]any, objects int) error {
	if len(records) > wwap.MaxPutRecords || objects > wwap.MaxPutObjects {
		return wwap.Refuse(wwap.Malformed, "a put has at most %d records and %d objects", wwap.MaxPutRecords, wwap.MaxPutObjects)
	}
	evidence := countTermEvidence(records)
	if evidence > wwap.MaxTermEvidence {
		return wwap.Refuse(wwap.Malformed, "a put has at most %d term statements and consents", wwap.MaxTermEvidence)
	}
	if n := len(records) + objects - evidence; n < 1 || n > wwap.MaxPutObjects {
		return wwap.Refuse(wwap.Malformed, "a put has 1 to 16 objects and not %d", n)
	}
	return nil
}

// checkPutBytes: the records with their signatures and the objects have together
// at most 1,048,576 bytes. The evidence is not counted.
func checkPutBytes(p Put) error { // MSH-021
	sum := 0
	for _, r := range p.Records {
		c, err := wwap.Canonical(r)
		if err != nil {
			return err
		}
		sum += len(c)
	}
	for _, o := range p.Objects {
		sum += len(o)
	}
	if sum > packMaxPutBytes {
		return carryErr(wwap.TooLarge, "%d bytes in one put", sum)
	}
	return nil
}

// putNames gives the names of the records and then of the objects, MSH-001.
func putNames(p Put) ([]string, error) {
	var names []string
	for _, r := range p.Records {
		n, err := wwap.RecordDigest(r)
		if err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	for _, o := range p.Objects {
		names = append(names, wwap.RawDigest(o))
	}
	return names, nil
}

// isPackList: a frame that contains only a signed wwap.held record of kind set. The
// form of the record asks for signatures, and the caller checks them.
func isPackList(p Put) bool { // MSH-049
	if len(p.Records) != 1 || len(p.Objects) != 0 {
		return false
	}
	r, err := wwap.CheckRecord(p.Records[0], "wwap.held")
	return err == nil && r.Map("of")["kind"] == "set"
}

// listFits compares count and root of a list with the names before it.
func listFits(list map[string]any, names []string) bool {
	return list["count"] == strconv.Itoa(len(names)) && list["root"] == Root(names)
}

// PackNames gives the names that a list over these frames has to cover: frame by
// frame, records first, then objects. A name that occurs twice counts twice.
func PackNames(puts []Put) ([]string, error) { // MSH-049
	var all []string
	for _, p := range puts {
		names, err := putNames(p)
		if err != nil {
			return nil, err
		}
		all = append(all, names...)
	}
	return all, nil
}

// PackList makes the unsigned list over the frames of a pack. The caller signs it.
func PackList(issuer string, puts []Put, now, expires time.Time) (map[string]any, error) { // MSH-012, MSH-049
	names, err := PackNames(puts)
	if err != nil {
		return nil, err
	}
	count := strconv.Itoa(len(names))
	return map[string]any{"type": "wwap.held", "version": int64(1), "issuer": issuer,
		"revision": strconv.FormatInt(now.Unix(), 10), "of": map[string]any{"kind": "set", "name": nil},
		"root": Root(names), "count": count, "size": nil, "from": "0", "to": count, "state": "held", "withdrawn": false,
		"issued_at": wwap.FormatInstant(now), "expires_at": wwap.FormatInstant(expires)}, nil
}

// WritePack writes the frames and at the end the signed list, which can be nil.
// The evidence for the signer of the list belongs in one of puts. A list that is not
// signed or does not fit the frames is refused, because every reader would report a
// loss. A pack with private records has to be encrypted before it leaves the host
// (MSH-047, MSH-050), and PrivateTypes finds them.
func WritePack(w io.Writer, puts []Put, list map[string]any) error { // MSH-049
	if list != nil {
		names, err := PackNames(puts)
		if err != nil {
			return err
		}
		last := Put{Records: []map[string]any{list}}
		if !isPackList(last) || !listFits(list, names) {
			return carryErr(wwap.BindingMismatch, "the list does not cover the frames before it")
		}
		puts = append(append([]Put{}, puts...), last)
	}
	if len(puts) == 0 {
		return carryErr(wwap.Malformed, "a pack has at least one frame")
	}
	for _, p := range puts {
		f, err := PutFrame(p)
		if err != nil {
			return err
		}
		if _, err := w.Write(f); err != nil {
			return err
		}
	}
	return nil
}

// PutFrame writes one complete put request frame, for a pack, a bundle or a parcel.
func PutFrame(p Put) ([]byte, error) { // MSH-022, WIR-045
	body := putBody(p)
	c, err := wwap.Canonical(body)
	if err != nil {
		return nil, err
	}
	if len(c) > packMaxBody {
		return nil, carryErr(wwap.TooLarge, "a body of %d bytes", len(c))
	}
	out := append(make([]byte, 0, packFrameHeader+len(c)), "WWAP"...)
	out = append(out, packFrameVersion, packPutOperation, 0, 0)
	out = binary.BigEndian.AppendUint32(out, uint32(len(c)))
	out = append(out, c...)
	_, _, _, err = readPutFrame(out) // what we write, we can read
	return out, err
}

func putBody(p Put) map[string]any {
	ev := p.Evidence
	if ev == nil {
		ev = map[string]any{"identity_records": []any{}, "delegations": []any{}, "revocations": []any{}}
	}
	recs, objs := []any{}, []any{}
	for _, r := range p.Records {
		recs = append(recs, r)
	}
	for _, o := range p.Objects {
		objs = append(objs, base64.RawURLEncoding.EncodeToString(o))
	}
	return map[string]any{"evidence": ev, "records": recs, "objects": objs, "receipt": p.Receipt}
}

// FillPuts cuts records and objects into frames for a pack or a bundle:
// revocations and withdrawals first, then the other records, then the objects.
// evidence gives the evidence for signers, and each signer is asked for once.
func FillPuts(records []map[string]any, objects [][]byte, evidence func(signers []string) map[string]any) ([]Put, error) {
	var urgent, rest []map[string]any
	for _, r := range records {
		if r["type"] == "wwap.revocation" || r["withdrawn"] == true { // MSH-049, "for carrying"
			urgent = append(urgent, r)
		} else {
			rest = append(rest, r)
		}
	}
	f := &putFiller{evidence: evidence, known: map[string]bool{}}
	for _, r := range append(urgent, rest...) {
		if err := f.record(r); err != nil {
			return nil, err
		}
	}
	for _, o := range objects {
		p := f.place(len(o), base64.RawURLEncoding.EncodedLen(len(o))+3, nil)
		p.Objects = append(p.Objects, o)
	}
	return f.puts, nil
}

// packBodyRoom is what the records, objects and evidence of one body can take. The
// names of its members need the rest.
const packBodyRoom = packMaxBody - 256

// putFiller fills the last frame until the next thing does not fit.
type putFiller struct {
	puts     []Put
	bytes    int // of the last frame: records and objects as MSH-021 counts them
	body     int // of the last frame: the encoded body, with the evidence
	evidence func(signers []string) map[string]any
	known    map[string]bool // signers whose evidence was asked for
}

// place gives the frame for a thing of n bytes that takes encoded bytes of the body.
// record is the record being added, or nil for an object. A consent of a book that
// is already in the frame does not count toward the 16 (MSH-044).
func (f *putFiller) place(n, encoded int, record map[string]any) *Put { // MSH-021, MSH-022
	last := len(f.puts) - 1
	if last >= 0 && f.fits(last, n, encoded, record) {
		f.bytes += n
		f.body += encoded
		return &f.puts[last]
	}
	f.puts = append(f.puts, Put{Evidence: newEvidence()})
	f.bytes, f.body = n, encoded
	return &f.puts[len(f.puts)-1]
}

func (f *putFiller) fits(i, n, encoded int, record map[string]any) bool {
	p := f.puts[i]
	recs := append([]map[string]any{}, p.Records...)
	objs := len(p.Objects)
	if record != nil {
		recs = append(recs, record)
	} else {
		objs++
	}
	if putWithin(recs, objs) != nil {
		return false
	}
	return f.bytes+n <= packMaxPutBytes && f.body+encoded <= packBodyRoom
}

func (f *putFiller) record(r map[string]any) error {
	c, err := wwap.Canonical(r)
	if err != nil {
		return err
	}
	ev, size, err := f.evidenceFor(r)
	if err != nil {
		return err
	}
	if len(c)+1+size > packBodyRoom { // its absence shows, MSH-049
		ev, size = nil, 0
	}
	p := f.place(len(c), len(c)+1+size, r)
	p.Records = append(p.Records, r)
	for name, list := range p.Evidence {
		more, _ := ev[name].([]any)
		p.Evidence[name] = append(list.([]any), more...)
	}
	return nil
}

// evidenceFor gives the evidence that no earlier record has brought, and its size.
func (f *putFiller) evidenceFor(r map[string]any) (ev map[string]any, size int, err error) {
	ids := newSigners(r, f.known)
	if f.evidence == nil || len(ids) == 0 {
		return nil, 0, nil
	}
	ev = f.evidence(ids)
	c, err := wwap.Canonical(ev)
	return ev, len(c), err
}

// signerMembers are the members that name a signer in the registry of record types,
// or an identity whose key signs.
var signerMembers = []string{"issuer", "identity", "caller", "debtor", "holder", "owner", "recorder", "underwriter", "worker", "writer"}

// newSigners lists the signers of a record that are not known yet.
func newSigners(r map[string]any, known map[string]bool) []string {
	var ids []string
	for _, member := range signerMembers {
		if id, _ := r[member].(string); wwap.CheckDigestText(id) == nil && !known[id] {
			known[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// PrivateTypes gives the types of the private records in these frames, sorted. A
// carrier must not be able to read them (MSH-016, MSH-047).
func PrivateTypes(puts []Put) []string {
	var out []string
	for _, p := range puts {
		for _, r := range p.Records {
			if t, private := privateType(r); private && !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
	}
	slices.Sort(out)
	return out
}

// privateType: a registered type that this document does not list, except those that
// anybody may see. Nobody here can judge a type of another registry, so its sender
// decides.
func privateType(r map[string]any) (string, bool) {
	t, _ := r["type"].(string)
	open := publicTypes[t] || t == "wwap.card" || t == "wwap.parcel" || t == "wwap.manifest"
	return t, !open && wwap.KnownType(t)
}
