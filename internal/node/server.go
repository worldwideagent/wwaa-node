package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Limits of one node against strangers (MSH-023). The text names no numbers.
const (
	groupFactor  = 16 // an address group may do this many times what one address may
	burstSeconds = 10
	openWaits    = 256           // questions that are held open, in all
	waitsGroup   = openWaits / 4 // and for one address group (MSH-023)
	waitsEach    = 8             // and for one address
	signedEach   = 0.1           // signed answers for one address in a second
	bucketsMax   = 4096
	connections  = 2048

	smallBody   = 16384 // a body up to this size is read without a place
	bodiesMost  = 64    // larger ones that are read at the same time, in all
	bodiesGroup = 32    // from one address group
	bodiesEach  = 8     // and from one address
	bodyWait    = 2 * time.Second
)

type server struct {
	n          *Node
	http       *http.Server
	mu         sync.Mutex
	at         map[string]net.Listener
	rate       map[string]*bucket
	waits      map[string]int
	waitGroups map[string]int
	total      int
	body       map[string]int // large bodies that are read now, by address and group. "" counts all of them
	freed      chan struct{}  // closed when one of them has ended
	check      chan struct{}  // signature checks that run at once
}

// bucket counts what one address or group may still do.
type bucket struct {
	left float64
	at   time.Time
}

func newServer(n *Node) *server {
	s := &server{n: n, at: map[string]net.Listener{}, rate: map[string]*bucket{}, waits: map[string]int{}, waitGroups: map[string]int{}, body: map[string]int{}, freed: make(chan struct{}), check: make(chan struct{}, 2)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /wwap/v1/mesh/find", s.find)
	mux.HandleFunc("GET /wwap/v1/mesh/objects/{algorithm}/{hex}", s.get)
	mux.HandleFunc("POST /wwap/v1/mesh/put", s.put)
	s.http = &http.Server{Handler: n.trackHTTP(mux), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return n.ctx },
		// An ordinary certificate and ordinary protocol names (MSH-058). No session
		// tickets, because a resumed session connects two visits.
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{n.self.Cert}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, NextProtos: []string{"h2", "http/1.1"}}}
	if _, _, idle := share(); idle > 0 {
		s.http.IdleTimeout = idle
	}
	return s
}

// listen opens an address. One that is open already stays so: a node can move back.
func (s *server) listen(addr string) error {
	s.mu.Lock()
	already := s.at[addr] != nil
	s.mu.Unlock()
	if already {
		return nil
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.n.closeMu.Lock()
	if s.n.closing {
		s.n.closeMu.Unlock()
		_ = l.Close()
		return errClosing
	}
	s.mu.Lock()
	if s.at[addr] != nil {
		s.mu.Unlock()
		s.n.closeMu.Unlock()
		_ = l.Close()
		return nil
	}
	s.at[addr] = l
	s.mu.Unlock()
	s.n.tasks.Add(1)
	s.n.closeMu.Unlock()
	inbound, _, _ := share()
	go func() {
		defer s.n.tasks.Done()
		_ = s.http.ServeTLS(&limited{Listener: l, n: &s.n.count, peaks: s.n.peaks, places: make(chan struct{}, inbound), done: s.n.ctx.Done()}, "", "")
	}()
	return nil
}

// close ends all listeners and connections.
func (s *server) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.at { // http.Server.Close forgets one whose Serve has not begun
		_ = l.Close()
	}
	_ = s.http.Close()
}

// limited is a listener with a limit for open connections that counts bytes.
type limited struct {
	net.Listener
	n      *Counters
	peaks  *peaks
	places chan struct{}
	done   <-chan struct{}
}

type placed struct {
	counted
	once sync.Once
	free func()
}

func (l *limited) Accept() (net.Conn, error) {
	select {
	case l.places <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.places
		return nil, err
	}
	l.peaks.accepted()
	return &placed{counted: counted{c, l.n}, free: func() { <-l.places }}, nil
}

func (p *placed) Close() error { defer p.once.Do(p.free); return p.counted.Close() }

// ---- limits for each address and address group ----

func (s *server) remote(r *http.Request) (address, group string) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "?", "?"
	}
	group = mesh.Group("https", "", ap.Addr())
	if ap.Addr().IsLoopback() && slices.ContainsFunc(s.n.cfg.Addresses, func(a string) bool { return s.n.addressBinding(a) == onion.GroupName }) {
		return r.RemoteAddr, group
	}
	return mesh.HostKey(ap.Addr()), group
}

// take uses one place of the address and of its group, or says BUSY.
func (s *server) take(kind, address, group string, perSecond float64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if len(s.rate) > bucketsMax {
		for k, b := range s.rate {
			if now.Sub(b.at) > burstSeconds*time.Second {
				delete(s.rate, k)
			}
		}
	}
	for _, x := range []struct {
		key  string
		rate float64
	}{{kind + " a " + address, perSecond}, {kind + " g " + group, perSecond * groupFactor}} {
		b := s.rate[x.key]
		most := max(x.rate*burstSeconds, 1)
		if b == nil {
			if len(s.rate) > 2*bucketsMax {
				return s.busy()
			}
			b = &bucket{left: most, at: now}
			s.rate[x.key] = b
		}
		b.left = min(most, b.left+now.Sub(b.at).Seconds()*x.rate)
		b.at = now
		if b.left < 1 {
			return s.busy()
		}
		b.left--
	}
	return nil
}

func (s *server) busy() error {
	s.n.count.Busy.Add(1)
	return wwap.Refuse(wwap.Busy, "too many questions from there")
}

// ---- the three operations ----

// read reads the body of a request. A large one needs a place, because many at the same time would fill the memory,
// also when each of them is allowed (MSH-023).
func (s *server) read(w http.ResponseWriter, r *http.Request, most int64) ([]byte, error) {
	body := http.MaxBytesReader(w, r.Body, most)
	b, err := io.ReadAll(io.LimitReader(body, smallBody))
	if err == nil && len(b) == smallBody {
		address, group := s.remote(r)
		if !s.enterBody(r.Context(), address, group) {
			return nil, s.busy()
		}
		defer s.leaveBody(address, group)
		var rest []byte
		rest, err = io.ReadAll(body)
		b = append(b, rest...)
	}
	var big *http.MaxBytesError
	if errors.As(err, &big) {
		return nil, wwap.Refuse(wwap.TooLarge, "body")
	}
	if err != nil {
		return nil, wwap.Refuse(wwap.Malformed, "the body cannot be read")
	}
	return b, nil
}

// enterBody waits a moment for a place, so that a burst of honest offers is not refused.
func (s *server) enterBody(ctx context.Context, address, group string) bool {
	late := time.NewTimer(bodyWait)
	defer late.Stop()
	for {
		s.mu.Lock()
		if s.body[""] < bodiesMost && s.body["g "+group] < bodiesGroup && s.body["a "+address] < bodiesEach {
			for _, k := range []string{"", "g " + group, "a " + address} {
				s.body[k]++
			}
			s.mu.Unlock()
			return true
		}
		freed := s.freed
		s.mu.Unlock()
		select {
		case <-freed:
		case <-late.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (s *server) leaveBody(address, group string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []string{"", "g " + group, "a " + address} {
		if s.body[k]--; s.body[k] <= 0 {
			delete(s.body, k)
		}
	}
	close(s.freed)
	s.freed = make(chan struct{})
}

func refuse(w http.ResponseWriter, err error) {
	var after int64
	if wwap.CodeOf(err) == wwap.Busy {
		after = 5
	}
	p := wwap.Problem(err, after)
	b, _ := json.Marshal(p)
	w.Header().Set("Content-Type", "application/problem+json")
	status := http.StatusInternalServerError
	switch v := p["status"].(type) {
	case int:
		status = v
	case int64:
		status = int(v)
	}
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func answerWith(w http.ResponseWriter, body obj) {
	b, err := wwap.Canonical(body)
	if err != nil {
		refuse(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (s *server) find(w http.ResponseWriter, r *http.Request) {
	s.n.count.MsgsIn.Add(1)
	s.n.count.Finds.Add(1)
	body, err := s.answerFind(w, r)
	if err != nil {
		refuse(w, err)
		return
	}
	answerWith(w, body)
}

// answerFind checks in the order of MSH-023: size, rate, encoding, structure,
// period, evidence, signature.
func (s *server) answerFind(w http.ResponseWriter, r *http.Request) (obj, error) {
	n := s.n
	b, err := s.read(w, r, wwap.MaxMessageBytes)
	if err != nil {
		return nil, err
	}
	address, group := s.remote(r)
	if err := s.take("find", address, group, n.cfg.Rate); err != nil {
		return nil, err
	}
	var m *wwap.Message
	if foreign(n, "find/parse", group, b, false, func() { m, err = wwap.ParseMessage(b, "wwap.find", 0) }) {
		return nil, wwap.Refuse(wwap.Malformed, "the question panicked its reader")
	}
	if err != nil {
		return nil, err
	}
	q := m.Record
	if q.Str("mesh") != n.cfg.Mesh {
		return nil, wwap.Refuse(wwap.NotWanted, "another mesh")
	}
	n.heardFrom(address)
	asker := q.Str("issuer")
	if asker != "" {
		if q.Str("audience") != n.self.ID {
			return nil, wwap.Refuse(wwap.BindingMismatch, "the question is for somebody else")
		}
		now := n.clock.Now()
		if d := now.Sub(q.Time("issued_at")); d > wwap.Skew || d < -wwap.Skew {
			return nil, &wwap.Error{Code: wwap.NotCurrent, Msg: "the question is more than 300 seconds from the clock of the receiver", ProviderTime: now}
		}
		if foreign(n, "find/evidence", group, b, false, func() { err = s.checkAsker(m, asker) }) {
			return nil, wwap.Refuse(wwap.Malformed, "the evidence panicked its reader")
		}
		if err != nil {
			return nil, err
		}
	}
	sign, _ := q.Obj["sign"].(bool)
	if sign {
		if err := s.take("sign", address, group, signedEach); err != nil {
			return nil, err
		}
	}
	found, with, evidence, at, err := s.look(r.Context(), q, asker, address)
	if err != nil {
		return nil, err
	}
	n.returned(found, with, at)
	if sign {
		rec, err := s.sign(found)
		if err != nil {
			return nil, err
		}
		found, evidence = rec.Obj, n.withOwn(evidence)
	}
	list := make([]any, 0, len(with))
	for _, o := range with {
		list = append(list, o)
	}
	if evidence == nil {
		evidence = emptyEvidence()
	}
	return obj{"record": found, "with": list, "evidence": evidence}, nil
}

// withOwn adds the evidence for the signature of the answer itself, each record once (MSH-022).
func (n *Node) withOwn(evidence obj) obj {
	ownEv := n.self.EvidenceSnapshot()
	out := emptyEvidence()
	for list := range out {
		all, _ := evidence[list].([]any)
		all = slices.Clone(all)
		for _, x := range ownEv[list].([]any) {
			if !slices.ContainsFunc(all, func(y any) bool { return wwap.Equal(x, y) }) {
				all = append(all, x)
			}
		}
		out[list] = append(out[list].([]any), all...)
	}
	return out
}

// sign signs an answer. While the node must not sign (MSH-031, MSH-064) it refuses the question with BUSY, because an
// answer without the signature that was asked for would break MSH-019. The text names no code for this.
func (s *server) sign(found obj) (*wwap.Record, error) {
	n := s.n
	n.mu.Lock()
	err := n.maySign()
	n.mu.Unlock()
	if err != nil {
		return nil, wwap.Refuse(wwap.Busy, "%v", err)
	}
	select {
	case s.check <- struct{}{}:
		defer func() { <-s.check }()
	case <-n.ctx.Done():
		return nil, n.ctx.Err()
	}
	r, err := n.self.signWork(found)
	if err == nil {
		n.signedRecord(r, true)
	}
	return r, err
}

func (s *server) checkAsker(m *wwap.Message, asker string) error {
	select {
	case s.check <- struct{}{}:
		defer func() { <-s.check }()
	default:
		return s.busy()
	}
	now := s.n.clock.Now()
	store := wwap.NewStore(Policy())
	if err := store.Merge(m.Evidence, now); err != nil {
		return err
	}
	_, err := store.Verify(m.Record, asker, now)
	return err
}

// look asks the store, and holds the question open when it has nothing new and
// the asker allows that. A signed question records its nonce once on the first
// pass, and re-queries with FindAgain after each wake-up (MSH-018, WIR-038).
func (s *server) look(ctx context.Context, q *wwap.Record, asker, address string) (_ obj, _ []obj, _ obj, at moment, _ error) {
	n := s.n
	var region *mesh.Region
	if t := q.Str("region"); t != "" {
		r, err := mesh.ParseRegion(t)
		if err != nil {
			return nil, nil, nil, at, err
		}
		region = &r
	}
	end := time.Now().Add(n.clock.Real(time.Duration(q.Int("wait")) * time.Second))
	held := false
	defer func() {
		if held {
			s.leave(address)
		}
	}()
	for first := true; ; first = false {
		var (
			found    obj
			with     []obj
			evidence obj
			err      error
			arrived  chan struct{}
		)
		if foreign(n, "find/store", "store", nil, true, func() {
			now := n.clock.Now()
			if first {
				found, with, evidence, err = n.hold.Find(q, asker, n.table.Near(region, now), n.covers.Covers(region, now), now)
			} else {
				found, with, evidence, err = n.hold.FindAgain(q, asker, n.table.Near(region, now), n.covers.Covers(region, now), now)
			}
			arrived = n.arrived
			at = n.outside.moment(now)
		}) {
			err = wwap.Refuse(wwap.Malformed, "stored foreign bytes panicked their reader")
		}
		if err != nil {
			return nil, nil, nil, at, err
		}
		items, _ := found["items"].([]any)
		left := time.Until(end)
		if len(items) > 0 || left <= 0 || region == nil {
			return found, with, evidence, at, nil
		}
		if !held && !s.enter(address) {
			return nil, nil, nil, at, s.busy()
		}
		held = true
		timer := time.NewTimer(left)
		select {
		case <-arrived:
			timer.Stop()
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, nil, at, ctx.Err()
		case <-n.ctx.Done():
			timer.Stop()
			return nil, nil, nil, at, n.ctx.Err()
		}
	}
}

func waitGroup(address string) string {
	if ip, err := netip.ParseAddr(address); err == nil {
		return mesh.Group("https", "", ip)
	}
	if ap, err := netip.ParseAddrPort(address); err == nil {
		return mesh.Group("https", "", ap.Addr())
	}
	return "?"
}

func (s *server) enter(address string) bool {
	group := waitGroup(address)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= openWaits || s.waits[address] >= waitsEach || s.waitGroups[group] >= waitsGroup {
		return false
	}
	s.total++
	s.waits[address]++
	s.waitGroups[group]++
	return true
}

func (s *server) leave(address string) {
	group := waitGroup(address)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.waits[address]--; s.waits[address] <= 0 {
		delete(s.waits, address)
	}
	if s.waitGroups[group]--; s.waitGroups[group] <= 0 {
		delete(s.waitGroups, group)
	}
}

func (s *server) get(w http.ResponseWriter, r *http.Request) {
	s.n.count.MsgsIn.Add(1)
	s.n.count.Gets.Add(1)
	address, group := s.remote(r)
	if err := s.take("get", address, group, s.n.cfg.Rate); err != nil {
		refuse(w, err)
		return
	}
	name := r.PathValue("algorithm") + ":" + r.PathValue("hex")
	var b []byte
	var ok bool
	if foreign(s.n, "get/store", group, []byte(name), true, func() { b, ok = s.n.hold.Get(name) }) || !ok {
		refuse(w, wwap.Refuse(wwap.NotHeld, "not here"))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
}

func (s *server) put(w http.ResponseWriter, r *http.Request) {
	s.n.count.MsgsIn.Add(1)
	s.n.count.Puts.Add(1)
	body, err := s.answerPut(w, r)
	if err != nil {
		refuse(w, err)
		return
	}
	answerWith(w, body)
}

// answerPut checks in the order of MSH-023: size, rate, encoding, structure,
// period, mark, evidence, signature. Over HTTPS a whole message can be 4 MiB (WIR-047).
func (s *server) answerPut(w http.ResponseWriter, r *http.Request) (obj, error) {
	b, err := s.read(w, r, wwap.MaxMessageBytes)
	if err != nil {
		return nil, err
	}
	address, group := s.remote(r)
	if err := s.take("put", address, group, s.n.cfg.Rate); err != nil {
		return nil, err
	}
	var v any
	var p mesh.Put
	if foreign(s.n, "put/parse", group, b, false, func() {
		if v, err = wwap.ParseStrictDepth(b, wwap.MaxDepth+wwap.MessageLevels); err == nil {
			p, err = mesh.ParsePut(v)
		}
	}) {
		err = wwap.Refuse(wwap.Malformed, "the put panicked its reader")
	}
	if err != nil {
		return nil, err
	}
	s.n.heardFrom(address)
	var (
		now     time.Time
		sources []string
		results []mesh.Result
	)
	if foreign(s.n, "put/offer", group, b, true, func() {
		now = s.n.clock.Now()
		if c := s.n.table.AtHost(address); c != nil { // an offer names no sender, so only the address tells that a contact made it
			sources = slices.Clone(c.Sources)
		}
		results = s.n.hold.Offer(p, group, now)
	}) {
		results = mesh.RefusePut(p)
	}
	s.n.applyResults(results, group, sources, b, now)
	list := make([]any, 0, len(results))
	for _, x := range results {
		list = append(list, obj{"name": x.Name, "status": x.Status, "code": text(x.Code), "known": text(x.Known)})
	}
	return obj{"results": list, "held": nil, "evidence": emptyEvidence()}, nil
}

func text(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

// get asks a node for the bytes of one object and checks them against the name.
func (n *Node) get(ctx context.Context, p mesh.Peer, name string) ([]byte, error) {
	algorithm, hex, ok := strings.Cut(name, ":")
	if !ok {
		return nil, errNoAddress
	}
	if n.waits(p.ID) {
		return nil, errWaiting
	}
	for i, a := range p.At {
		free := false
		if n.table.Now {
			n.mu.Lock()
			if c := n.table.Get(p.ID); c != nil && c.Used == a {
				free = true
			}
			n.mu.Unlock()
		}
		attemptCtx, att, ok := n.mayTry(ctx, a, p.ID, free)
		if !ok {
			continue
		}
		said := purposeOf(attemptCtx)
		said.room = wwap.PieceBytes
		attemptCtx = withPurpose(attemptCtx, said)
		pins := n.pinsOf(p.ID, a.Address)
		if a.Binding == onion.GroupName {
			var current bool
			if pins, current = n.currentTorPins(p.ID, a.Address); !current {
				n.cancelAttempt(att)
				continue
			}
		}
		attemptCtx, cancel := n.torTime(attemptCtx, p.ID, p.At, i)
		r, err := n.client.do(attemptCtx, http.MethodGet, a.Address, "/wwap/v1/mesh/objects/"+algorithm+"/"+hex, pins, nil, 0)
		cancel()
		if err == nil && r.status == http.StatusOK {
			if n.table.Now {
				n.replied(att, p.ID, pins, nil)
			} else {
				n.tried(att)
			}
			purposeOf(ctx).load.one(len(r.body))
			return r.body, nil
		}
		if skippedTor(err) {
			n.cancelAttempt(att)
			continue
		}
		if err == nil {
			var v any
			foreign(n, "get/error", group(a, r.ip), r.body, false, func() { v, _ = wwap.ParseStrict(r.body) })
			o, _ := v.(obj)
			if err := refused(o); isRefusal(err) {
				if n.table.Now {
					if busy, ok := isBusy(err); ok {
						n.busyAttempt(att, retrySeconds(busy))
					} else {
						n.tried(att)
					}
				} else {
					n.tried(att)
				}
				n.busyFor(p.ID, err)
				return nil, err
			}
		}
		n.tried(att)
	}
	return nil, wwap.Refuse(wwap.NotHeld, "nobody gave it")
}
