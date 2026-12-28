package wwap

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// This file has the forms of the records of WWAP Mesh as far as the schemas do
// not express them. A member that is wrong alone is MALFORMED. Members that are
// allowed alone and contradict each other are BINDING_MISMATCH (mesh.md 5).

// Sizes of mesh.md section 12.
const (
	PieceBytes      = 262144  // object and piece of a file
	MaxPutBytes     = 1048576 // together in one put
	MaxPutObjects   = 16      // MSH-021, excluding term evidence
	MaxTermEvidence = 80      // consents and stop or rescue statements about books in the put
	MaxPutRecords   = MaxPutObjects + MaxTermEvidence
	MaxListBytes    = 16777216 // MSH-070
	MaxParcelFrame  = 190000   // before the encoding
)

// SlotLife is the longest period of a record with a slot (MSH-007).
const SlotLife = 90 * day

// Slotted tells whether records of a type are replaced by revisions (MSH-006).
func Slotted(recordType string) bool {
	switch recordType {
	case "wwap.node", "wwap.listing", "wwap.feed", "wwap.held", "wwap.sealing-key":
		return true
	}
	return false
}

// meshStructure is done when the type belongs to mesh.md.
func (r *Record) meshStructure() (done bool, err error) {
	if Slotted(r.Type) {
		if err := r.slotStructure(); err != nil {
			return true, err
		}
	}
	switch r.Type {
	case "wwap.node":
		return true, r.nodeStructure()
	case "wwap.listing":
		return true, r.listingStructure()
	case "wwap.held":
		return true, r.heldStructure()
	case "wwap.feed":
		if r.Str("count") == "0" && r.Str("root") != RawDigest(nil) { // MSH-004
			return true, fail(BindingMismatch, "the root of an empty list is the digest of no bytes")
		}
		return true, nil
	case "wwap.witness": // MSH-014
		return true, sorted(r.Arr("subjects"), "subjects")
	case "wwap.card":
		return true, nil
	case "wwap.find":
		return true, r.findStructure()
	case "wwap.found":
		return true, r.foundStructure()
	case "wwap.parcel":
		return true, r.parcelStructure()
	}
	return false, nil
}

func sorted(a []any, name string) error {
	if !sortedStrings(a) {
		return fail(Malformed, "%s is not sorted without duplicates", name)
	}
	return nil
}

// slotStructure is MSH-006 and MSH-007: revision and period.
func (r *Record) slotStructure() error {
	if err := r.checkRevision(); err != nil {
		return err
	}
	life := r.Time("expires_at").Sub(r.Time("issued_at"))
	if life > SlotLife {
		return fail(Malformed, "a record with a slot lasts at most 90 days")
	}
	if r.Obj["withdrawn"] == true && life != SlotLife {
		return fail(Malformed, "a withdrawal lasts exactly 90 days")
	}
	return nil
}

// nodeStructure is MSH-008 and MSH-009. Roles and profiles are arrays of names,
// whose order the schema check has seen.
func (r *Record) nodeStructure() error {
	if err := checkProfiles(r.Arr("profiles")); err != nil {
		return err
	}
	for _, l := range r.Arr("at") {
		m := l.(map[string]any)
		if err := CheckAddress(m["binding"].(string), m["address"].(string)); err != nil {
			return err
		}
	}
	if s, ok := r.Obj["region"].(string); ok {
		if err := checkRegion(s); err != nil {
			return err
		}
	}
	// A withdrawal has listed true, so a holder can keep it and pass it on (MSH-008).
	if r.Obj["withdrawn"] == true && (len(r.Arr("at")) > 0 || r.Obj["region"] != nil || r.Obj["listed"] != true) {
		return fail(BindingMismatch, "a withdrawal has no address and no region, and listed is true")
	}
	return nil
}

// checkRegion is the form of MSH-003.
func checkRegion(s string) error {
	digits, count, _ := strings.Cut(s, "/")
	n, err := strconv.Atoi(count)
	if err != nil || n < 0 || n > 512 || strconv.Itoa(n) != count || len(digits) != (n+3)/4 {
		return fail(Malformed, "%.20q is not a region", s)
	}
	if n%4 != 0 {
		last, err := strconv.ParseUint(digits[len(digits)-1:], 16, 8)
		if err != nil || last&(0xf>>(n%4)) != 0 {
			return fail(Malformed, "the unused bits of a region are zero")
		}
	}
	return nil
}

var hostForm = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?\.?)(:([1-9][0-9]{0,4}))?$`)
var pathForm = regexp.MustCompile(`^(/[A-Za-z0-9._~!$&'()*+,;=:@%-]+)+$`)
var endpointForm = regexp.MustCompile(`^dtn://shake256-512\.[0-9a-f]{128}/msg$`)

// CheckAddress is the form of an address in a locator (MSH-057). A binding that
// is not known is ignored by whoever reads the record (MSH-061).
func CheckAddress(binding, address string) error {
	scheme := map[string]string{"https": "https://", "https-quic": "https://", "frame-websocket": "wss://", "frame-stream": "tls://"}[binding]
	switch {
	case binding == "mailbox":
		return CheckDigestText(address)
	case binding == "bpv7":
		if !endpointForm.MatchString(address) {
			return fail(Malformed, "%.40q is not an endpoint of MSH-051", address)
		}
		return nil
	case scheme == "":
		return nil
	}
	rest, ok := strings.CutPrefix(address, scheme)
	if !ok {
		return fail(Malformed, "an address of %s begins with %s", binding, scheme)
	}
	host, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	if path != "" && (scheme != "https://" || !pathForm.MatchString(path)) {
		return fail(Malformed, "%.60q has a path that %s does not allow", address, binding)
	}
	return checkHost(host)
}

func checkHost(host string) error {
	m := hostForm.FindStringSubmatch(host)
	if m == nil {
		return fail(Malformed, "%.60q is not a host with an optional port", host)
	}
	if port, _ := strconv.Atoi(m[4]); port > 65535 {
		return fail(Malformed, "port %d", port)
	}
	if strings.HasPrefix(host, "[") {
		if ip, err := netip.ParseAddr(strings.Trim(m[1], "[]")); err != nil || !ip.Is6() {
			return fail(Malformed, "%.60q is not an IPv6 address", m[1])
		}
	}
	return nil
}

// listingStructure is MSH-010 and MSH-011.
func (r *Record) listingStructure() error {
	for _, name := range []string{"topics", "nodes", "languages", "places"} {
		if err := sorted(r.Arr(name), name); err != nil {
			return err
		}
	}
	if !sortedBy(r.Arr("evidence"), "digest") {
		return fail(Malformed, "evidence is not sorted by digest without duplicates")
	}
	for _, t := range r.Arr("topics") {
		if strings.HasPrefix(t.(string), "/wwap/") {
			return fail(Malformed, "topics below /wwap/ are reserved for roles")
		}
	}
	ext := r.Map("extensions")
	if v, ok := ext[ExtRefusalList]; ok { // MSH-070
		_, contact := ext[ExtContact]
		if r.Str("kind") != "module" || r.Obj["withdrawn"] != true && (r.Str("summary") == "" || !contact) {
			return fail(Malformed, "a refusal list needs a module listing with its criteria and contact")
		}
		if file, ok := v.(map[string]any); ok {
			size := num(file["size"])
			if size.Sign() <= 0 || size.Cmp(big.NewInt(MaxListBytes)) > 0 {
				return fail(Malformed, "a refusal list must have 1 to %d bytes", MaxListBytes)
			}
			if PiecesOf(size).Cmp(num(file["count"])) != 0 {
				return fail(BindingMismatch, "the number of pieces does not fit this refusal list")
			}
		}
	}
	return nil
}

// checkLeftOut validates the count and the ordered list references (MSH-066).
func checkLeftOut(v any) error {
	if err := CheckForm(ExtLeftOut, v); err != nil {
		return err
	}
	var issuer, id string
	for _, item := range v.(map[string]any)["lists"].([]any) {
		ref := item.(map[string]any)
		who, which := ref["issuer"].(string), ref["listing_id"].(string)
		if who < issuer || who == issuer && which <= id {
			return fail(Malformed, "left-out lists must be ordered by issuer and listing_id")
		}
		issuer, id = who, which
	}
	return nil
}

// PiecesOf is the number of pieces of a file of size bytes (MSH-005, MSH-012).
func PiecesOf(size *big.Int) *big.Int {
	n := new(big.Int).Add(size, big.NewInt(PieceBytes-1))
	return n.Div(n, big.NewInt(PieceBytes))
}

// heldStructure is the table of MSH-012.
func (r *Record) heldStructure() error {
	of, size := r.Map("of"), r.Obj["size"]
	from, to, count := num(r.Str("from")), num(r.Str("to")), num(r.Str("count"))
	switch {
	case (of["kind"] == "set") != (of["name"] == nil):
		return fail(BindingMismatch, "name is null in a set only")
	case (of["kind"] == "file") != (size != nil):
		return fail(BindingMismatch, "size is null except in a file")
	case size != nil && PiecesOf(num(size)).Cmp(count) != 0:
		return fail(BindingMismatch, "count is not size divided by %d, rounded up", PieceBytes)
	case from.Cmp(to) >= 0:
		return fail(BindingMismatch, "from is not below to")
	case to.Cmp(count) > 0:
		return fail(BindingMismatch, "to is above count")
	case of["kind"] == "set" && (from.Sign() != 0 || to.Cmp(count) != 0):
		return fail(BindingMismatch, "a set is held from 0 to count")
	case of["kind"] != "set" && r.Str("state") == "delivered":
		return fail(BindingMismatch, "only a set is delivered")
	case r.Str("state") == "delivered" && count.Cmp(big.NewInt(1)) != 0:
		return fail(BindingMismatch, "delivered is a set of one name")
	}
	return nil
}

// findStructure is MSH-018.
func (r *Record) findStructure() error {
	if s, ok := r.Obj["region"].(string); ok {
		if err := checkRegion(s); err != nil {
			return err
		}
	}
	signed := r.Obj["issuer"] != nil
	if signed != (r.Obj["audience"] != nil) {
		return fail(BindingMismatch, "issuer and audience are both null or both set")
	}
	_, has := r.Obj["signatures"]
	if signed != has {
		return fail(BindingMismatch, "a question has signatures when, and only when, it names its issuer")
	}
	return nil
}

// foundStructure is MSH-019.
func (r *Record) foundStructure() error {
	if s, ok := r.Obj["region"].(string); ok {
		if err := checkRegion(s); err != nil {
			return err
		}
	}
	for _, n := range r.Arr("near") {
		if s, ok := n.(map[string]any)["region"].(string); ok {
			if err := checkRegion(s); err != nil {
				return err
			}
		}
	}
	if p, ok := r.Map("extensions")[ExtPlacement].([]any); ok && len(p) != len(r.Arr("items")) {
		return fail(BindingMismatch, "placement/1 has one object for each item")
	}
	return nil
}

// checkPlacement is the form of placement/1 in MSH-019.
func checkPlacement(v any) error {
	if err := checkByDef(ExtPlacement)(v); err != nil {
		return err
	}
	for _, x := range v.([]any) {
		m := x.(map[string]any)
		paid := m["status"] == "paid"
		if paid != (m["payer"] != nil) || paid != (m["amount"] != nil) {
			return fail(BindingMismatch, "payer and amount are set when, and only when, the place was paid")
		}
	}
	return nil
}

// CheckFilter is the form of filter/1 in MSH-040.
func CheckFilter(v any) error {
	if err := checkByDef(ExtFilter)(v); err != nil {
		return err
	}
	m := v.(map[string]any)
	for _, name := range []string{"kinds", "availability", "places", "languages", "evidence", "issuers"} {
		a, _ := m[name].([]any)
		if err := sorted(a, name); err != nil {
			return err
		}
	}
	facts, _ := m["facts"].([]any)
	for _, x := range facts {
		f := x.(map[string]any)
		if _, text := f["value"].(string); text && f["op"] != "eq" {
			return fail(Malformed, "le and ge compare integers only")
		}
	}
	return nil
}

// parcelStructure is the table of MSH-045.
func (r *Record) parcelStructure() error {
	frame, file := r.Obj["frame"], r.Map("file")
	if (frame == nil) == (r.Obj["file"] == nil) {
		return fail(BindingMismatch, "exactly one of frame and file is null")
	}
	if s, ok := frame.(string); ok {
		b, err := B64Decode(s)
		if err != nil {
			return err
		}
		if len(b) > MaxParcelFrame {
			return fail(Malformed, "a frame of %d bytes in a parcel", len(b))
		}
		if r.Obj["seal"] == nil && !wholeFrame(b) {
			return fail(Malformed, "a parcel without a seal carries one complete frame")
		}
		return nil
	}
	if num(file["size"]).Cmp(big.NewInt(MaxParcelFrame)) <= 0 {
		return fail(Malformed, "a message of at most %d bytes stands in frame", MaxParcelFrame)
	}
	if PiecesOf(num(file["size"])).Cmp(num(file["count"])) != 0 {
		return fail(BindingMismatch, "count is not size divided by %d, rounded up", PieceBytes)
	}
	return nil
}

// wholeFrame looks only at the magic and the length. Everything else in the frame is
// checked by the party to which it goes.
func wholeFrame(b []byte) bool {
	return len(b) >= frameHeader && bytes.Equal(b[:4], frameMagic) && int64(len(b)-frameHeader) == int64(binary.BigEndian.Uint32(b[8:]))
}

// ParcelAhead is the longest time from now to the end of a parcel (MSH-045).
const ParcelAhead = 2592300 * time.Second
