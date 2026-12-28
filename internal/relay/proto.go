package relay

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	Binding = mesh.RelayBinding
	Role    = "urn:wwap:relay:1"

	PathReserve  = "/wwap/relay/reserve"
	PathConnect  = "/wwap/relay/connect"
	PathAccept   = "/wwap/relay/accept"
	UpgradeToken = "wwap-relay" // named inside TLS only

	MaxLine              = 16384 // with the line end
	MaxEvidence          = 65536 // with the line end
	ControlBytes         = 65536 // in a minute on one control stream
	MaxReservations      = 128
	MaxPerCaller         = 8
	MaxCircuits          = 64
	MaxCircuitsPerTarget = 16
	MaxCircuitsPerCaller = 4
	MaxCircuitBytes      = 2097152 // in each direction

	ReservationLife = 3600 * time.Second
	RenewMin        = 1800 * time.Second
	RenewMax        = 2250 * time.Second
	KeepaliveEvery  = 20 * time.Second
	SilenceFor      = 45 * time.Second
	AcceptWithin    = 10 * time.Second
	CircuitFor      = 120 * time.Second
	PollEvery       = 30 * time.Second
	RetryMin        = 30 * time.Second
	RetryMax        = 3600 * time.Second

	CodeNotReachable = "NOT_REACHABLE"
	CodeMalformed    = "MALFORMED"
	CodeNotWanted    = "NOT_WANTED"
	CodeBusy         = "BUSY"
	CodeSignature    = "SIGNATURE_INVALID"
	CodeNotCurrent   = "NOT_CURRENT"
	CodeTooLarge     = "TOO_LARGE"
)

var codes = []string{CodeNotReachable, CodeMalformed, CodeNotWanted, CodeBusy, CodeSignature, CodeNotCurrent, CodeTooLarge}

// Error is a code of the protocol. Its text is the code and nothing else, so it carries no identity into a log.
type Error struct{ Code string }

func (e *Error) Error() string { return e.Code }

func errCode(code string) error { return &Error{Code: code} }

// CodeOf gives the code of an error, or "" when it is none of ours.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// withCode keeps an error that has a code and puts the given code in place of any other.
func withCode(err error, code string) error {
	if CodeOf(err) != "" {
		return err
	}
	return errCode(code)
}

var (
	// ErrNotTried says that no connection to the relay was attempted, which is no failure of it.
	ErrNotTried = errors.New("relay not tried")

	errOff    = errors.New("relay is off")
	errDue    = errors.New("time is due")
	errSilent = errors.New("other side is silent")
)

// Clock gives the time for expires_at, and turns a limit into the time to wait in this run.
type Clock interface {
	Now() time.Time
	Real(d time.Duration) time.Duration
}

// in is the moment at which a limit ends. It is measured with the clock that only runs forward.
func in(clock Clock, limit time.Duration) time.Time { return time.Now().Add(clock.Real(limit)) }

// SignFunc signs with the key of this node. VerifyFunc checks a signature of the node id. evidence is what the other
// side sent with its first reserve, or nil.
type (
	SignFunc   func(payload []byte) ([]byte, error)
	VerifyFunc func(id string, payload, signature, evidence []byte) error
)

// Event is for the log. Relay is the address of a relay that this node chose. Nothing names another node or a caller.
type Event struct {
	Action string
	Code   string
	Relay  string
	Bytes  int64
	Millis int64
}

// SignedPayload is what the signatures of a reservation cover.
func SignedPayload(mesh, relayID, target string, expires time.Time) []byte {
	return []byte(mesh + "\x00" + relayID + "\x00" + target + "\x00" + wwap.FormatInstant(expires))
}

// GrantExpiry is the end that a target asks for. It leaves room for a clock of the relay that is behind.
func GrantExpiry(now time.Time) time.Time {
	return now.UTC().Truncate(time.Second).Add(ReservationLife - wwap.Skew)
}

type message struct {
	Op        string `json:"op"`
	Mesh      string `json:"mesh,omitempty"`
	Relay     string `json:"relay,omitempty"`
	Target    string `json:"target,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Signature string `json:"signature,omitempty"`
	Circuit   string `json:"circuit,omitempty"`
}

func (m message) line() []byte {
	b, _ := json.Marshal(m)
	return append(b, '\n')
}

// signedLine is a reserve or a reserved line with the signature of its sender.
func signedLine(op, mesh, relayID, target string, expires time.Time, sign SignFunc) ([]byte, error) {
	signature, err := sign(SignedPayload(mesh, relayID, target, expires))
	if err != nil {
		return nil, withCode(err, CodeNotReachable)
	}
	return message{Op: op, Mesh: mesh, Relay: relayID, Target: target, ExpiresAt: wwap.FormatInstant(expires),
		Signature: base64.RawURLEncoding.EncodeToString(signature)}.line(), nil
}

// parse reads one object of texts with exactly these members. Another member could carry an address.
func parse(line []byte, op string, members ...string) (map[string]string, error) {
	var m map[string]string
	if err := json.Unmarshal(line, &m); err != nil || m["op"] != op {
		return nil, errCode(CodeMalformed)
	}
	for name := range m {
		if name != "op" && !slices.Contains(members, name) {
			return nil, errCode(CodeNotWanted)
		}
	}
	if len(m) != len(members)+1 {
		return nil, errCode(CodeMalformed)
	}
	return m, nil
}

func parseSigned(line []byte, op, mesh, relayID string) (target string, expires time.Time, signature []byte, err error) {
	m, err := parse(line, op, "mesh", "relay", "target", "expires_at", "signature")
	if err != nil {
		return "", time.Time{}, nil, err
	}
	if m["mesh"] != mesh || m["relay"] != relayID {
		return "", time.Time{}, nil, errCode(CodeNotWanted)
	}
	target = m["target"]
	expires, err = wwap.ParseInstant(m["expires_at"])
	signature, bad := wwap.B64Decode(m["signature"])
	if err != nil || bad != nil || len(signature) == 0 || !validToken(target) {
		return "", time.Time{}, nil, errCode(CodeMalformed)
	}
	return target, expires, signature, nil
}

// refusal gives the code that a relay sent in place of an object, or nil.
func refusal(line []byte) error {
	if slices.Contains(codes, string(line)) {
		return errCode(string(line))
	}
	return nil
}

func validToken(s string) bool {
	return len(s) > 0 && len(s) <= 512 && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

func validCircuit(id string) bool {
	_, err := hex.DecodeString(id)
	return err == nil && len(id) == 32
}

// closeNow closes what lies below TLS first, because the goodbye of TLS waits up to 5 s for a silent peer.
func closeNow(c net.Conn) {
	if w, ok := c.(interface{ NetConn() net.Conn }); ok {
		closeNow(w.NetConn())
	}
	_ = c.Close()
}

// stream is a connection that begins with lines. A control stream has nothing but lines, others go on with raw bytes.
// One goroutine reads it, several may send.
type stream struct {
	net.Conn
	clock Clock
	r     *bufio.Reader
	part  []byte        // begin of a line whose end has not come
	turn  chan struct{} // one sender at a time

	heard, beat, minute time.Time
	taken, most         int // bytes in this minute, and their limit when it is not 0
}

func newStream(conn net.Conn, clock Clock) *stream {
	return &stream{Conn: conn, clock: clock, r: bufio.NewReader(conn), turn: make(chan struct{}, 1)}
}

func (s *stream) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *stream) NetConn() net.Conn          { return s.Conn }

// line gives the next line without its end. After a deadline it can go on where it stopped.
func (s *stream) line(max int) ([]byte, error) {
	for {
		chunk, err := s.r.ReadSlice('\n')
		now := time.Now()
		if len(chunk) > 0 {
			s.heard = now
		}
		if now.Sub(s.minute) >= s.clock.Real(time.Minute) {
			s.minute, s.taken = now, 0
		}
		s.taken += len(chunk)
		s.part = append(s.part, chunk...)
		switch {
		case len(s.part) > max:
			return nil, errCode(CodeTooLarge)
		case s.most > 0 && s.taken > s.most:
			return nil, errCode(CodeBusy)
		case err == nil:
			line := s.part
			s.part = nil
			return bytes.TrimRight(line, "\r\n"), nil
		case err != bufio.ErrBufferFull:
			return nil, err
		}
	}
}

// send writes one line. A reader that takes nothing for 10 s loses the connection.
func (s *stream) send(line []byte) error {
	s.turn <- struct{}{}
	defer func() { <-s.turn }()
	_ = s.SetWriteDeadline(in(s.clock, AcceptWithin))
	_, err := s.Conn.Write(line)
	if err != nil {
		closeNow(s.Conn)
	}
	return err
}

// control begins the control stream after its first grant. most is the limit for the bytes in a minute.
func (s *stream) control(most int) {
	now := time.Now()
	s.heard, s.minute, s.beat = now, now, now.Add(s.clock.Real(KeepaliveEvery))
	s.taken, s.most = 0, most
}

// next gives the next line of a control stream that is not empty, or errDue at the moment due. Meanwhile it sends an
// empty line every 20 s, and it ends after 45 s of silence.
func (s *stream) next(due time.Time) ([]byte, error) {
	for {
		now, silent := time.Now(), s.heard.Add(s.clock.Real(SilenceFor))
		switch {
		case !now.Before(due):
			return nil, errDue
		case !now.Before(silent):
			return nil, errSilent
		case !now.Before(s.beat):
			s.beat = now.Add(s.clock.Real(KeepaliveEvery))
			if err := s.send([]byte("\n")); err != nil {
				return nil, err
			}
			continue
		}
		until := slices.MinFunc([]time.Time{due, silent, s.beat}, time.Time.Compare)
		if err := s.SetReadDeadline(until); err != nil {
			return nil, err
		}
		line, err := s.line(MaxLine)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil || len(line) > 0 {
			return line, err
		}
	}
}

// upgrade asks a relay to turn the connection into a stream.
func (s *stream) upgrade(path string) error {
	_, err := io.WriteString(s.Conn, "GET "+path+" HTTP/1.1\r\nHost: relay\r\nConnection: Upgrade\r\nUpgrade: "+UpgradeToken+"\r\n\r\n")
	if err != nil {
		return err
	}
	status, err := s.line(MaxLine)
	for line := status; err == nil && len(line) > 0; {
		line, err = s.line(MaxLine)
	}
	switch {
	case err != nil:
		return err
	case bytes.HasPrefix(status, []byte("HTTP/1.1 101 ")):
		return nil
	case bytes.HasPrefix(status, []byte("HTTP/1.1 429 ")), bytes.HasPrefix(status, []byte("HTTP/1.1 503 ")):
		return errCode(CodeBusy)
	}
	return errCode(CodeNotWanted)
}
