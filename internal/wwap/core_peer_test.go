package wwap

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

// TestCoreHTTPS normally runs both ends here. To replace either end, build
// the test binary and use the one-line control messages in CONTRIBUTING.md.
// Only the HTTPS connection carries protocol records.
func TestCoreHTTPS(t *testing.T) {
	paid, free := echoTerms{rail: "test-credit", amount: "40"}, echoTerms{rail: "none", amount: "0"}
	terms := paid
	switch os.Getenv("WWAA_CORE_RAIL") {
	case "", paid.rail:
	case free.rail:
		terms = free
	default:
		t.Fatal("WWAA_CORE_RAIL must be test-credit or none")
	}
	role := os.Getenv("WWAA_CORE_ROLE")
	terms.closeFirst = role == "close-provider" || role == "close-caller" || role == "close-on-segment"
	switch role {
	case "provider", "close-provider":
		addr, finish := echoProvider(t, terms)
		mustCore(t, json.NewEncoder(os.Stdout).Encode(addr))
		_, err := io.Copy(io.Discard, os.Stdin)
		mustCore(t, err)
		mustCore(t, json.NewEncoder(os.Stdout).Encode(finish()))
	case "caller", "recover", "recover-on-segment", "close-caller", "close-on-segment":
		in := json.NewDecoder(os.Stdin)
		address := func() coreAddress {
			var addr coreAddress
			mustCore(t, in.Decode(&addr))
			return addr
		}
		var reconnect func() coreAddress
		if role != "caller" {
			reconnect = address
		}
		mustCore(t, json.NewEncoder(os.Stdout).Encode(echoCaller(t, terms, address(), reconnect)))
	case "":
		for _, terms := range []echoTerms{paid, free} {
			for _, step := range []string{"accept", "close"} {
				terms.closeFirst = step == "close"
				t.Run(terms.rail+"/"+step, func(t *testing.T) {
					addr, finish := echoProvider(t, terms)
					bought := echoCaller(t, terms, addr, func() coreAddress { return addr })
					if sold := finish(); sold != bought {
						t.Fatalf("different views of the exchange: %+v and %+v", sold, bought)
					}
				})
			}
		}
	default:
		t.Fatal("unknown WWAA_CORE_ROLE", role)
	}
}

const closePath = "/wwap/v1/operations/close"

const echoType = "text/plain; charset=utf-8"

type echoTerms struct {
	rail, amount string
	closeFirst   bool
}

func (e echoTerms) payees(provider string) []any {
	if e.amount == "0" {
		return []any{}
	}
	return []any{M{"identity": provider, "role": "provider", "amount": e.amount}}
}

type coreAddress struct {
	URL      string `json:"url"`
	Identity string `json:"identity"`
	CA       []byte `json:"ca"` // DER, trusted for this test only
}

type outcome struct {
	Quote      string `json:"quote"`
	Acceptance string `json:"acceptance"`
	Answer     string `json:"answer"`
	Receipt    string `json:"receipt"`
	Content    string `json:"content"`
	Refusal    string `json:"refusal,omitempty"`
}

func mustCore(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testUnits(amount string) M {
	return M{"asset_id": "test:credit", "exponent": int64(2), "amount": amount}
}

func echoContent(b []byte) M {
	return M{"media_type": echoType, "size": strconv.Itoa(len(b)), "digest": RawDigest(b)}
}

func echoParty(t *testing.T, purposes ...any) *party {
	fresh := func() *SlhKey {
		var seed [48]byte
		rand.Read(seed[:])
		return NewSlhKey("slh-dsa-shake-128f", seed[:16], seed[16:32], seed[32:])
	}
	now := time.Now()
	p := &party{main: fresh(), work: fresh()}
	p.id = signed(t, p.main, M{"type": "wwap.identity", "version": int64(1), "sequence": "0", "identity": nil, "previous": nil,
		"keys": []any{p.main.KeyObject()}, "threshold": int64(1), "next": nil, "nonce": newID(), "issued_at": FormatInstant(now)})
	p.name = p.id.Digest()
	p.del = signed(t, p.main, M{"type": "wwap.delegation", "version": int64(1), "delegation_id": newID(), "identity": p.name,
		"identity_sequence": "0", "key": p.work.KeyObject(), "purposes": purposes,
		"limits":     []any{M{"asset_id": "test:credit", "exponent": int64(2), "record_keeper": nil, "max_per_operation": "40", "max_total": "40"}},
		"not_before": FormatInstant(now), "expires_at": FormatInstant(now.Add(time.Hour))})
	return p
}

func echoManifest(t *testing.T, terms echoTerms, p *party, address string) *Record {
	m := p.evidence()
	now := time.Now()
	m["type"], m["version"], m["issuer"], m["revision"] = "wwap.manifest", int64(1), p.name, "1"
	m["issued_at"], m["expires_at"] = FormatInstant(now), FormatInstant(now.Add(time.Hour))
	m["profiles"] = []any{"wwap:provider/1", "wwap:verify/1"}
	m["services"] = []any{M{"service_id": "echo", "kind": "answer", "title": "Echo", "description": "Return the supplied text.",
		"input_types": []any{echoType}, "output_types": []any{echoType}, "rights": []any{"read"}, "price_hint": testUnits(terms.amount)}}
	m["suites"] = []any{"shake256-512", "slh-dsa-shake-128f", "slh-dsa-shake-128s"}
	m["limits"] = M{"max_body_bytes": strconv.Itoa(MaxMessageBytes), "max_operation_seconds": int64(300)}
	m["endpoints"] = M{"https": []any{address}}
	m["assets"] = []any{M{"asset_id": "test:credit", "exponent": int64(2)}}
	m["payment"] = []any{M{"rail": terms.rail, "record_keeper": p.name}}
	return signed(t, p.work, m)
}

func issueEcho(p *Provider, m M) (*Record, error) {
	m["version"], m["issuer"] = int64(1), p.Identity
	if err := p.Sign(m); err != nil {
		return nil, err
	}
	return CheckRecord(m, m["type"].(string))
}

// Echo is deliberately a single purchase. Keep input only until delivery,
// then throw away the provider before a caller can recover the lost reply.
func echoProvider(t *testing.T, terms echoTerms) (coreAddress, func() outcome) {
	s := echoParty(t, "offer", "record-payment", "serve")
	path := filepath.Join(t.TempDir(), "journal")
	var journal *FileJournal
	var server *Server
	var manifest *Record
	var input []byte
	var dropped bool
	var mu sync.Mutex
	open := func() error {
		if journal != nil {
			if err := journal.Close(); err != nil {
				return err
			}
		}
		j, err := OpenFileJournal(path)
		if err != nil {
			return err
		}
		journal = j
		p := NewProvider(s.name, NewStore(Policy{}), j, time.Now)
		p.Sign = SignWith(s.work)
		p.Balances = func(string) []M { return []M{testUnits(terms.amount)} }
		if err := p.Replay(path); err != nil {
			return err
		}
		server = &Server{P: p, Evidence: s.evidence, Manifest: manifest.Obj, Quote: func(m *Message) (M, error) {
			now := time.Now()
			if err := p.Store.Merge(m.Evidence, now); err != nil {
				return nil, err
			}
			if _, err := p.Store.VerifyRecord(m.Record, now); err != nil {
				return nil, err
			}
			if err := CheckRequest(m.Record, m.Input, OfferOf(manifest), now); err != nil {
				return nil, err
			}
			if input != nil || dropped {
				return nil, fail(NotAvailable, "only one quote in this test")
			}
			q, err := issueEcho(p, M{"type": "wwap.quote", "quote_id": newID(), "caller": m.Record.Str("caller"), "request_digest": m.Record.Digest(),
				"service_id": "echo", "price": testUnits(terms.amount), "rail": terms.rail, "record_keeper": s.name, "selected_profiles": []any{},
				"terms": M{"rights": []any{"read"}, "deliver_within_seconds": int64(300), "retain_seconds": int64(86400),
					"refund": "full-if-undelivered", "documents": []any{}, "payees": terms.payees(s.name)},
				"issued_at": FormatInstant(now), "expires_at": FormatInstant(now.Add(10 * time.Minute))})
			if err != nil {
				return nil, err
			}
			if err = p.AddQuote(q); err != nil {
				return nil, err
			}
			input = m.Input
			return q.Obj, nil
		}}
		return nil
	}
	// The first decision uses the normal handler and journal. Reopen
	// the provider and cut the connection before the reply leaves.
	dropPath := "/wwap/v1/consultations"
	if terms.closeFirst {
		dropPath = closePath
	}
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		h := server.Handler()
		if dropped || r.URL.Path != dropPath {
			h.ServeHTTP(w, r)
			return
		}
		held := httptest.NewRecorder()
		h.ServeHTTP(held, r)
		ops := server.P.Operations()
		if len(ops) != 1 || held.Code != StatusOf(ops[0].State) {
			t.Errorf("decision failed: %d (operations: %d)", held.Code, len(ops))
		} else if terms.closeFirst {
			if ops[0].State != "refused" {
				t.Error("expected a refusal")
			}
		} else if err := deliverEcho(server.P, ops[0], input, terms); err != nil {
			t.Error(err)
		}
		dropped = true
		input = nil
		if err := open(); err != nil {
			t.Error(err)
		}
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(func() {
		peer.Close()
		if journal != nil {
			journal.Close()
		}
	})
	address := "https://" + peer.Listener.Addr().String()
	manifest = echoManifest(t, terms, s, address)
	mustCore(t, open())
	peer.StartTLS()
	return coreAddress{peer.URL, s.name, peer.Certificate().Raw}, func() outcome {
		peer.Close()
		ops := server.P.Operations()
		if len(ops) != 1 || !dropped {
			t.Fatal("expected one durable decision and one lost reply")
		}
		if terms.closeFirst {
			op := ops[0]
			if op.State != "refused" || op.Code != "CLOSED_BY_CALLER" || op.Receipt != nil || op.AnswerDigest != "" || op.QuoteDigest != "" || op.Content != nil {
				t.Fatal("a delayed acceptance took effect")
			}
			record, err := server.P.Record(op)
			mustCore(t, err)
			name, err := RecordDigest(record)
			mustCore(t, err)
			return outcome{Acceptance: op.AcceptanceDigest, Refusal: name}
		}
		if ops[0].State != "ready" || (ops[0].Receipt == nil) != (terms.amount == "0") {
			t.Fatal("expected one completed purchase")
		}
		op := ops[0]
		if op.exposure().total().String() != terms.amount || op.stillChargeable().Sign() != 0 {
			t.Fatal("wrong provider totals")
		}
		return outcome{Quote: op.QuoteDigest, Acceptance: op.AcceptanceDigest, Answer: op.AnswerDigest, Receipt: op.ReceiptDigest, Content: RawDigest(op.Content)}
	}
}

func deliverEcho(p *Provider, op *Operation, input []byte, terms echoTerms) error {
	now := FormatInstant(time.Now())
	ans, err := issueEcho(p, M{"type": "wwap.answer", "operation_key": op.Key, "acceptance_digest": op.AcceptanceDigest, "audience": op.Caller,
		"content": echoContent(input), "sources": []any{}, "limits": []any{}, "issued_at": now})
	if err != nil {
		return err
	}
	result := Result{State: "ready", Answer: ans, Content: input}
	if terms.amount != "0" {
		result.Receipt, err = issueEcho(p, M{"type": "wwap.receipt", "operation_key": op.Key, "acceptance_digest": op.AcceptanceDigest, "receipt_id": newID(),
			"revision": "1", "previous": nil, "caller": op.Caller, "provider": p.Identity, "answer_digest": ans.Digest(), "rail": terms.rail,
			"charged": testUnits(terms.amount), "returned": testUnits("0"), "still_chargeable": testUnits("0"), "payees": terms.payees(p.Identity),
			"status": "booked", "recorded_at": now})
		if err != nil {
			return err
		}
	}
	_, err = p.Finish(op.Caller, op.Key, result)
	return err
}

func peerHTTP(t *testing.T, addr coreAddress) func(string, M, int) []byte {
	// Only the explicit two-host fixture uses the same isolated subnet
	// as TestSeparateHosts. A control message cannot choose another host.
	host := "127.0.0.1"
	if role := os.Getenv("WWAA_CORE_ROLE"); role == "recover-on-segment" || role == "close-on-segment" {
		host = "192.0.2.1"
	}
	u, err := url.Parse(addr.URL)
	mustCore(t, err)
	if u.Scheme != "https" || u.Hostname() != host || u.Port() == "" || u.User != nil || u.String() != "https://"+u.Host || addr.Identity == "" {
		t.Fatalf("expected an HTTPS origin on %s and a provider identity", host)
	}
	ca, err := x509.ParseCertificate(addr.CA)
	mustCore(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	return func(path string, body M, status int) []byte {
		t.Helper()
		var res *http.Response
		var err error
		if body == nil {
			res, err = client.Get(addr.URL + path)
		} else {
			raw, e := Canonical(body)
			mustCore(t, e)
			res, err = client.Post(addr.URL+path, "application/json", bytes.NewReader(raw))
		}
		if status == 0 && errors.Is(err, io.EOF) {
			return nil
		}
		mustCore(t, err)
		defer res.Body.Close()
		b, err := io.ReadAll(io.LimitReader(res.Body, MaxMessageBytes+1))
		mustCore(t, err)
		media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
		mustCore(t, err)
		want := "application/json"
		if status >= 400 {
			want = "application/problem+json"
		}
		if len(b) > MaxMessageBytes || res.StatusCode != status || media != want {
			code, _ := ReadableError(b)
			t.Fatalf("%s: got %d %s %s; want %d %s", path, res.StatusCode, media, code, status, want)
		}
		return b
	}
}

func echoCaller(t *testing.T, terms echoTerms, addr coreAddress, reconnect func() coreAddress) outcome {
	const accept = "/wwap/v1/consultations"
	const lookup = "/wwap/v1/operations/lookup"
	send := peerHTTP(t, addr)
	c := echoParty(t, "ask", "spend")
	store := NewStore(Policy{})
	own, err := ParseEvidence(c.evidence())
	mustCore(t, err)
	mustCore(t, store.Merge(own, time.Now()))
	manifest, err := ParseRecord(send("/wwap/manifest", nil, 200), "wwap.manifest")
	mustCore(t, err)
	mustCore(t, CheckManifest(store, manifest, addr.Identity, nil, time.Now()))
	input := []byte("café / 東京 " + newID())
	now := time.Now()
	req := signed(t, c.work, M{"type": "wwap.request", "version": int64(1), "request_id": newID(), "caller": c.name, "audience": addr.Identity,
		"service_id": "echo", "input": echoContent(input), "usage": []any{"read"}, "required_profiles": []any{}, "optional_profiles": []any{},
		"payment":   []any{M{"rail": terms.rail, "record_keeper": addr.Identity}},
		"issued_at": FormatInstant(now), "expires_at": FormatInstant(now.Add(10 * time.Minute))})
	mustCore(t, CheckRequest(req, input, OfferOf(manifest), time.Now()))
	request := func(r *Record) M {
		m := M{"record": r.Obj, "evidence": c.evidence()}
		if withRecords[r.Type] {
			m["with"] = []any{}
		}
		return m
	}
	message := request(req)
	message["input"] = base64.RawURLEncoding.EncodeToString(input)
	body := func(b []byte) M {
		v, err := ParseStrictDepth(b, bodyDepth)
		mustCore(t, err)
		return obj(v)
	}
	offer := body(send("/wwap/v1/quotes", message, 200))
	_, problem, err := CheckBody("quote", true, offer)
	mustCore(t, err)
	if problem {
		t.Fatal("quote returned an error")
	}
	ev, err := ParseEvidence(offer["evidence"])
	mustCore(t, err)
	mustCore(t, store.Merge(ev, time.Now()))
	quote, err := CheckRecord(offer["record"], "wwap.quote")
	mustCore(t, err)
	_, err = store.VerifyRecord(quote, time.Now())
	mustCore(t, err)
	mustCore(t, CheckQuote(req, quote, AssetsOf(manifest), time.Now()))
	mustCore(t, CheckDocuments(quote, nil))
	if quote.Str("rail") != terms.rail || !maps.Equal(quote.Map("price"), testUnits(terms.amount)) {
		t.Fatal("unexpected price or rail")
	}
	acceptance := func(key string) *Record {
		return signed(t, c.work, M{"type": "wwap.acceptance", "version": int64(1), "operation_key": key, "caller": c.name, "audience": addr.Identity,
			"quote_digest": quote.Digest(), "max_total": testUnits(terms.amount), "issued_at": FormatInstant(time.Now()), "expires_at": quote.Str("expires_at")})
	}
	key := newID()
	a := acceptance(key)
	mustCore(t, CheckAcceptance(quote, a, time.Now()))
	account := NewAccount(quote, a)
	query := func(kind string) M {
		return request(signed(t, c.work, M{"type": kind, "version": int64(1), "caller": c.name, "audience": addr.Identity,
			"operation_key": key, "acceptance_digest": a.Digest(), "nonce": newID(), "issued_at": FormatInstant(time.Now())}))
	}

	read := func(raw []byte, closeReply, repeat bool) *ReplyParts {
		t.Helper()
		r, err := ParseReply(raw, quote, a, closeReply, repeat)
		mustCore(t, err)
		mustCore(t, store.Merge(r.Evidence, time.Now()))
		for _, item := range []*Record{r.Operation, r.Answer, r.Receipt} {
			if item == nil {
				continue
			}
			_, err := store.VerifyRecord(item, time.Now())
			mustCore(t, err)
		}
		if r.Operation == nil {
			t.Fatal("missing operation")
		}
		mustCore(t, account.ApplyOperation(r.Operation))
		if terms.closeFirst {
			if r.Operation.Str("state") != "refused" || r.Operation.Str("code") != "CLOSED_BY_CALLER" ||
				r.Answer != nil || r.Receipt != nil || r.Content != nil || len(r.With) != 0 {
				t.Fatal("expected only a refusal")
			}
			return r
		}
		if r.Operation.Str("state") != "ready" {
			t.Fatal("missing ready operation")
		}
		// A repeated acceptance can return the operation alone (WIR-033).
		if !repeat && (r.Receipt == nil) != (terms.amount == "0") {
			t.Fatal("unexpected presence or absence of the receipt")
		}
		if r.Receipt != nil {
			mustCore(t, account.ApplyReceipt(r.Receipt))
		}
		return r
	}
	var first *ReplyParts
	var closeRequest M
	if reconnect != nil {
		if terms.closeFirst {
			// Hold the original acceptance in transit. A miss proves nothing (WIR-039).
			missing := body(send(lookup, query("wwap.lookup"), 404))
			if code, err := readProblem(missing); err != nil || code != OperationNotFound {
				t.Fatal("expected a missing operation")
			}
			closeRequest = query("wwap.close")
			send(closePath, closeRequest, 0)
			if totals := account.Totals(); totals.Held.String() != terms.amount || totals.Spent.Sign() != 0 {
				t.Fatal("released without a signed decision", totals)
			}
		} else {
			send(accept, request(a), 0)
		}
		next := reconnect()
		if next.Identity != addr.Identity {
			t.Fatal("identity changed after restart")
		}
		send = peerHTTP(t, next)
		m, err := ParseRecord(send("/wwap/manifest", nil, 200), "wwap.manifest")
		mustCore(t, err)
		mustCore(t, CheckManifest(store, m, addr.Identity, manifest, time.Now()))
	} else {
		first = read(send(accept, request(a), 200), false, false)
		if first.Answer == nil || !bytes.Equal(first.Content, input) {
			t.Fatal("missing first result")
		}
	}
	if terms.closeFirst {
		// Repeat the very same close after restart, then let the original acceptance arrive.
		stopped := read(send(closePath, closeRequest, 200), true, false).Operation.Digest()
		late := read(send(accept, request(a), 200), false, true)
		check := read(send(lookup, query("wwap.lookup"), 200), false, false)
		if late.Operation.Digest() != stopped || check.Operation.Digest() != stopped {
			t.Fatal("refusal changed")
		}
		if totals := account.Totals(); totals.Free.String() != terms.amount || totals.Spent.Sign() != 0 || totals.Held.Sign() != 0 {
			t.Fatal("wrong totals after refusal", totals)
		}
		return outcome{Acceptance: a.Digest(), Refusal: stopped}
	}
	look := query("wwap.lookup")
	r := read(send(lookup, look, 200), false, false)
	// WIR-038 specifies the papers to recover, not their order.
	missing := map[string]bool{quote.Digest(): true, a.Digest(): true}
	for _, paper := range r.With {
		if missing[paper.Digest()] {
			_, err := store.VerifyRecord(paper, time.Now())
			mustCore(t, err)
			delete(missing, paper.Digest())
		}
	}
	if r.Answer == nil || !bytes.Equal(r.Content, input) || len(missing) != 0 {
		t.Fatal("lookup did not recover the answer and original papers")
	}
	receipt := func(reply *ReplyParts) string {
		if reply.Receipt == nil {
			return ""
		}
		return reply.Receipt.Digest()
	}
	if first != nil && (first.Operation.Digest() != r.Operation.Digest() || receipt(first) != receipt(r)) {
		t.Fatal("operation changed on lookup")
	}
	stale := body(send(lookup, look, 422))
	if code, err := readProblem(stale); err != nil || code != NotCurrent || stale["provider_time"] == nil {
		t.Fatal("reused nonce was not rejected with the provider time")
	}
	repeated := read(send(accept, request(a), 200), false, true)
	if repeated.Operation.Digest() != r.Operation.Digest() || repeated.Answer != nil || repeated.Content != nil {
		t.Fatal("wrong replay")
	}
	conflict := body(send(accept, request(acceptance(newID())), 409))
	if code, err := readProblem(conflict); err != nil || code != OperationKeyConflict || conflict["operation_key"] != key {
		t.Fatal("one quote accepted with two keys")
	}
	closed := read(send(closePath, query("wwap.close"), 200), true, false)
	if closed.Operation.Digest() != r.Operation.Digest() || closed.Answer != nil || closed.Content != nil || receipt(closed) != receipt(r) {
		t.Fatal("wrong close reply")
	}
	if totals := account.Totals(); totals.Spent.String() != terms.amount || totals.Held.Sign() != 0 {
		t.Fatal("wrong caller totals", totals)
	}
	return outcome{Quote: quote.Digest(), Acceptance: a.Digest(), Answer: r.Answer.Digest(), Receipt: receipt(r), Content: RawDigest(r.Content)}
}
