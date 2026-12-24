package wwap

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// Frame is one message of the frame binding, WIR-045.
type Frame struct {
	Op       byte
	Response bool
	Body     map[string]any
	Raw      []byte
}

const (
	frameHeader  = 12
	frameVersion = 0x53
	bodyDepth    = MaxDepth + MessageLevels
)

var frameMagic = []byte("WWAP")

type frameHead struct {
	op     byte
	name   string
	resp   bool
	length int
}

func parseFrameHeader(h []byte) (*frameHead, error) {
	if len(h) < frameHeader {
		return nil, fail(Malformed, "frame shorter than its header")
	}
	if !bytes.Equal(h[:4], frameMagic) {
		return nil, fail(Malformed, "not a WWAP frame")
	}
	if h[4] != frameVersion {
		return nil, fail(Malformed, "frame version 0x%02x", h[4])
	}
	flags := binary.BigEndian.Uint16(h[6:])
	if flags > 1 {
		return nil, fail(Malformed, "flags 0x%04x", flags)
	}
	op, ok := reg().frames[h[5]]
	if !ok || op.status != "active" {
		return nil, fail(UnsupportedRecord, "frame operation %d is not implemented", h[5])
	}
	n := binary.BigEndian.Uint32(h[8:])
	if int64(n) > op.maxBody {
		return nil, fail(TooLarge, "body of %d bytes, %s allows %d", n, op.name, op.maxBody)
	}
	return &frameHead{h[5], op.name, flags == 1, int(n)}, nil
}

// DecodeFrame decodes one whole message, such as one binary WebSocket message.
func DecodeFrame(b []byte) (*Frame, error) {
	h, err := parseFrameHeader(b)
	if err != nil {
		return nil, err
	}
	if len(b)-frameHeader != h.length {
		return nil, fail(Malformed, "length says %d bytes, the body has %d", h.length, len(b)-frameHeader)
	}
	return decodeBody(h, b[frameHeader:])
}

func decodeBody(h *frameHead, body []byte) (*Frame, error) {
	v, err := ParseStrictDepth(body, bodyDepth)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fail(Malformed, "the body is not a JSON object")
	}
	c, err := Canonical(m)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(c, body) {
		return nil, fail(Malformed, "the body is not in canonical form")
	}
	if h.name == "manifest" && !h.resp && len(m) != 0 {
		return nil, fail(Malformed, "the body of a manifest request is {}")
	}
	return &Frame{h.op, h.resp, m, body}, nil
}

// ReadFrame reads one message from a byte stream.
func ReadFrame(r io.Reader) (*Frame, error) {
	head := make([]byte, frameHeader)
	if _, err := io.ReadFull(r, head); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fail(Malformed, "stream ended inside a frame header")
	}
	h, err := parseFrameHeader(head)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(r, int64(h.length)))
	if err != nil || len(body) != h.length {
		return nil, fail(Malformed, "stream ended inside a frame body")
	}
	return decodeBody(h, body)
}

// EncodeFrame writes one message.
func EncodeFrame(f *Frame) ([]byte, error) {
	op, ok := reg().frames[f.Op]
	if !ok {
		return nil, fail(UnsupportedRecord, "frame operation %d is not registered", f.Op)
	}
	c, err := Canonical(f.Body)
	if err != nil {
		return nil, err
	}
	if int64(len(c)) > op.maxBody {
		return nil, fail(TooLarge, "body of %d bytes", len(c))
	}
	out := append(append([]byte{}, frameMagic...), frameVersion, f.Op, 0, 0)
	if f.Response {
		out[7] = 1
	}
	out = binary.BigEndian.AppendUint32(out, uint32(len(c)))
	return append(out, c...), nil
}

// CheckResponse: a response repeats the operation byte of its request.
func CheckResponse(req, resp *Frame) error {
	if !resp.Response || resp.Op != req.Op {
		return fail(BindingMismatch, "not the response to this request")
	}
	return nil
}

// Message is a request body of section 9.1.
type Message struct {
	Record   *Record
	With     []*Record // the other records that this version can read
	Evidence *Evidence
	Input    []byte
}

// withRecords are the requests that carry other records in with, WIR-043.
var withRecords = map[string]bool{"wwap.request": true, "wwap.acceptance": true, "wwap.close": true}

// ParseMessage reads a request body. Every record in it keeps its own size and
// nesting, WIR-047. limit is max_body_bytes of the receiver, 0 for the general one.
func ParseMessage(b []byte, recordType string, limit int) (*Message, error) {
	if limit <= 0 || limit > MaxMessageBytes {
		limit = MaxMessageBytes
	}
	if len(b) > limit {
		return nil, fail(TooLarge, "message of %d bytes", len(b))
	}
	m, err := splitObject(b, bodyDepth)
	if err != nil {
		return nil, err
	}
	names := []string{"record", "evidence"}
	if withRecords[recordType] {
		names = append(names, "with")
	}
	if recordType == "wwap.request" {
		names = append(names, "input")
	}
	if err := exactly(m, names...); err != nil {
		return nil, err
	}
	out := &Message{}
	if out.Record, err = ParseRecord(m["record"], recordType); err != nil {
		return nil, err
	}
	if out.Evidence, err = ParseEvidenceBytes(m["evidence"]); err != nil {
		return nil, err
	}
	if m["with"] != nil {
		if out.With, err = parseWith(m["with"]); err != nil {
			return nil, err
		}
	}
	if m["input"] != nil {
		if out.Input, err = parseBase64(m["input"], "input"); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// exactly refuses a body with another set of members than the table of WIR-043.
func exactly[T any](m map[string]T, names ...string) error {
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return fail(Malformed, "%s is missing in the body", n)
		}
	}
	if len(m) != len(names) {
		return fail(Malformed, "a body has the members %v and no other", names)
	}
	return nil
}

// parseWith reads the records of with. One of a type that this version does not know
// is ignored, because the receiver does not need it (WIR-043).
func parseWith(b []byte) ([]*Record, error) {
	list, err := splitArray(b, bodyDepth)
	if err != nil {
		return nil, err
	}
	if len(list) > 1024 {
		return nil, fail(TooLarge, "with has %d records", len(list))
	}
	var out []*Record
	for _, x := range list {
		r, err := ParseRecord(x, "")
		if CodeOf(err) == UnsupportedRecord {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func parseBase64(b []byte, name string) ([]byte, error) {
	v, err := ParseStrict(b)
	s, ok := v.(string)
	if err != nil || !ok {
		return nil, fail(Malformed, "%s is not a string", name)
	}
	out, err := B64Decode(s)
	if out == nil && err == nil {
		out = []byte{}
	}
	return out, err
}

// ParseEvidenceBytes is ParseEvidence on received bytes.
func ParseEvidenceBytes(b []byte) (*Evidence, error) {
	m, err := splitObject(b, bodyDepth)
	if err != nil {
		return nil, err
	}
	if len(m) != 3 {
		return nil, fail(Malformed, "evidence has three members")
	}
	e := &Evidence{}
	for _, name := range []string{"identity_records", "delegations", "revocations"} {
		if m[name] == nil {
			return nil, fail(Malformed, "evidence.%s is missing", name)
		}
		a, err := splitArray(m[name], bodyDepth)
		if err != nil {
			return nil, err
		}
		if len(a) > 1024 {
			return nil, fail(TooLarge, "evidence.%s has %d records", name, len(a))
		}
		for _, x := range a {
			r, err := ParseRecord(x, evidenceTypes[name])
			if err != nil {
				return nil, err
			}
			*e.list(name) = append(*e.list(name), r)
		}
	}
	return e, nil
}

// StatusOf is the status of a success body: 202 while accepted or unknown.
func StatusOf(state string) int {
	if state == "accepted" || state == "unknown" {
		return 202
	}
	return 200
}

// ReplyBody builds the success object of Accept, Lookup and Close.
func ReplyBody(op map[string]any, r *Reply, ev map[string]any) map[string]any {
	b := map[string]any{"operation": op, "answer": nil, "content": nil, "receipt": nil, "with": []any{}, "objects": []any{}, "evidence": ev}
	if r != nil {
		for _, x := range r.Papers {
			b["with"] = append(b["with"].([]any), x.Obj)
		}
		if r.Answer != nil {
			b["answer"] = r.Answer
			if r.Content != nil {
				b["content"] = base64.RawURLEncoding.EncodeToString(r.Content)
			}
		}
		if r.Receipt != nil {
			b["receipt"] = r.Receipt
		}
	}
	return b
}

// ReplyParts are the checked members of a success body.
type ReplyParts struct {
	Operation, Answer, Receipt *Record
	Content                    []byte
	With                       []*Record // the papers of the operation
	Evidence                   *Evidence
}

// ParseReply reads a success object of Accept, Lookup or Close and checks it
// against the stored quote and acceptance, WIR-050. closeReply and repeated say
// which exceptions apply. Signatures are checked by the caller.
func ParseReply(b []byte, q, a *Record, isClose, repeated bool) (*ReplyParts, error) {
	if len(b) > MaxMessageBytes {
		return nil, fail(TooLarge, "message of %d bytes", len(b))
	}
	v, err := ParseStrictDepth(b, bodyDepth)
	if err != nil {
		return nil, err
	}
	operation := "lookup"
	if isClose {
		operation = closeReply
	}
	_, isError, err := CheckBody(operation, true, obj(v))
	if err != nil {
		return nil, err
	}
	if isError {
		return nil, fail(Malformed, "an error object is not a reply")
	}
	m, err := splitObject(b, bodyDepth)
	if err != nil {
		return nil, err
	}
	out := &ReplyParts{}
	get := func(name, typ string) (*Record, error) {
		if string(m[name]) == "null" {
			return nil, nil
		}
		return ParseRecord(m[name], typ)
	}
	if out.Operation, err = get("operation", "wwap.operation"); err != nil {
		return nil, err
	}
	if out.Answer, err = get("answer", "wwap.answer"); err != nil {
		return nil, err
	}
	if out.Receipt, err = get("receipt", "wwap.receipt"); err != nil {
		return nil, err
	}
	if string(m["content"]) != "null" {
		if out.Content, err = parseBase64(m["content"], "content"); err != nil {
			return nil, err
		}
	}
	if out.With, err = parseWith(m["with"]); err != nil {
		return nil, err
	}
	if out.Evidence, err = ParseEvidenceBytes(m["evidence"]); err != nil {
		return nil, err
	}
	return out, CheckReply(out, q, a, isClose, repeated)
}

// CheckReply compares the members of a reply with the stored records and with each
// other.
func CheckReply(p *ReplyParts, q, a *Record, isClose, repeated bool) error {
	if p.Operation == nil {
		// A record keeper that holds an amount answers a close with the receipt.
		if isClose && p.Receipt != nil {
			return CheckReceipt(q, a, p.Receipt, nil)
		}
		return fail(BindingMismatch, "a reply without an operation")
	}
	if err := CheckOperation(q, a, p.Operation); err != nil {
		return err
	}
	if p.Receipt != nil {
		if err := CheckReceipt(q, a, p.Receipt, nil); err != nil {
			return err
		}
		if p.Operation.Obj["receipt_digest"] != any(p.Receipt.digest) {
			return fail(BindingMismatch, "receipt_digest names another receipt")
		}
	}
	if p.Answer != nil {
		if err := CheckAnswer(q, a, p.Answer, p.Content); err != nil {
			return err
		}
		if p.Operation.Obj["answer_digest"] != any(p.Answer.digest) {
			return fail(BindingMismatch, "answer_digest names another answer")
		}
	} else if p.Content != nil {
		return fail(BindingMismatch, "content without an answer")
	}
	st := p.Operation.Str("state")
	if (st == "ready" || st == "failed") && num(q.Map("price")["amount"]).Sign() > 0 {
		if p.Receipt == nil && !repeated && p.Operation.Obj["receipt_digest"] != nil {
			return fail(BindingMismatch, "a final operation with a price comes with its receipt")
		}
		if p.Receipt != nil && num(p.Receipt.Map("still_chargeable")["amount"]).Sign() != 0 {
			return fail(BindingMismatch, "still_chargeable is not zero in state %s", st)
		}
	}
	return nil
}

var titles = map[string]string{OperationNotFound: "No record of this operation", OperationKeyConflict: "The operation key is in use"}

// Problem is the error object of WIR-046.
func Problem(err error, retryAfter int64) map[string]any {
	code := CodeOf(err)
	status, ok := reg().errors[code]
	if !ok {
		code, status = Busy, 503
	}
	title := titles[code]
	if title == "" {
		title = code
	}
	p := map[string]any{"type": "about:blank", "title": title, "status": status, "code": code}
	var e *Error
	if errors.As(err, &e) {
		if e.OperationKey != "" {
			p["operation_key"] = e.OperationKey
		}
		if len(e.Missing) > 0 {
			var a []any
			for _, m := range e.Missing {
				a = append(a, m)
			}
			p["missing"] = a
		}
		if !e.ProviderTime.IsZero() {
			p["provider_time"] = FormatInstant(e.ProviderTime)
		}
	}
	if retryAfter > 0 {
		p["retry_after_seconds"] = retryAfter
	}
	return p
}

// ReadableError tells whether an error body is an error object with a registered
// code. Everything else is an unreadable reply (WIR-037).
func ReadableError(b []byte) (string, bool) {
	v, err := ParseStrictDepth(b, bodyDepth)
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return "", false
	}
	c, _ := m["code"].(string)
	_, ok = reg().errors[c]
	return c, ok
}

// Server is the HTTPS binding of WIR-043 for one provider. TLS is set outside.
type Server struct {
	P        *Provider
	Manifest map[string]any
	Limit    int
	Evidence func() map[string]any
	Quote    func(m *Message) (map[string]any, error)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	send := func(w http.ResponseWriter, status int, typ string, v map[string]any) {
		b, _ := json.Marshal(v)
		w.Header().Set("Content-Type", typ)
		w.WriteHeader(status)
		w.Write(b)
	}
	bad := func(w http.ResponseWriter, err error) {
		p := Problem(err, 0)
		send(w, int(p["status"].(int64)), "application/problem+json", p)
	}
	get := func(w http.ResponseWriter, _ *http.Request) { send(w, 200, "application/json", s.Manifest) }
	mux.HandleFunc("GET /wwap/manifest", get)
	mux.HandleFunc("GET /.well-known/wwap.json", get)
	post := func(path, typ string, f func(m *Message) (int, map[string]any, error)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			limit := s.Limit
			if limit <= 0 || limit > MaxMessageBytes {
				limit = MaxMessageBytes
			}
			b, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
			if err != nil {
				bad(w, fail(Malformed, "body"))
				return
			}
			m, err := ParseMessage(b, typ, limit)
			if err != nil {
				bad(w, err)
				return
			}
			st, v, err := f(m)
			if err != nil {
				bad(w, err)
				return
			}
			send(w, st, "application/json", v)
		})
	}
	reply := func(r *Reply) (int, map[string]any, error) {
		op, err := s.P.Record(r.Op)
		if err != nil {
			return 0, nil, err
		}
		return StatusOf(r.Op.State), ReplyBody(op, r, s.Evidence()), nil
	}
	post("/wwap/v1/quotes", "wwap.request", func(m *Message) (int, map[string]any, error) {
		q, err := s.Quote(m)
		return 200, map[string]any{"record": q, "with": []any{}, "objects": []any{}, "evidence": s.Evidence()}, err
	})
	post("/wwap/v1/consultations", "wwap.acceptance", func(m *Message) (int, map[string]any, error) {
		op, err := s.P.Accept(m.Record, m.Evidence)
		if err != nil {
			return 0, nil, err
		}
		return reply(&Reply{Op: op}) // the operation alone: anyone could hold a copy of the acceptance
	})
	post("/wwap/v1/operations/lookup", "wwap.lookup", func(m *Message) (int, map[string]any, error) {
		r, err := s.P.Lookup(m.Record, m.Evidence)
		if err != nil {
			return 0, nil, err
		}
		return reply(r)
	})
	post("/wwap/v1/operations/close", "wwap.close", func(m *Message) (int, map[string]any, error) {
		r, err := s.P.CloseOperation(m.Record, m.Evidence)
		if err != nil {
			return 0, nil, err
		}
		return reply(r)
	})
	post("/wwap/v1/operations/open", "wwap.open-operations", func(m *Message) (int, map[string]any, error) {
		l, err := s.P.OpenOperations(m.Record, m.Evidence, 256)
		return 200, map[string]any{"record": l, "with": []any{}, "evidence": s.Evidence()}, err
	})
	return mux
}
