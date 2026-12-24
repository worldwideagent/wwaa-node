package node

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"math/rand/v2"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Each check of outside.go has to be able to fail: these tests make the mistakes that it looks for.

func TestReturnedAfterWithdrawal(t *testing.T) {
	n, log := opened(t, config(t, 1))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	old := n.own("wwap.listing")
	before := n.outside.moment(n.clock.Now())
	n.returned(obj{}, []obj{old.Obj}, before)
	if _, err := n.withdraw("lab"); err != nil {
		t.Fatal(err)
	}
	n.returned(obj{}, []obj{old.Obj}, before) // the answer was made before
	if l := events(log, "returned_withdrawn"); len(l) != 0 {
		t.Fatalf("%v", l)
	}
	after := n.outside.moment(n.clock.Now())
	n.returned(obj{}, []obj{n.own("wwap.node").Obj, n.own("wwap.listing").Obj}, after)
	if l := events(log, "returned_withdrawn"); len(l) != 0 {
		t.Fatalf("the withdrawal itself: %v", l)
	}
	n.returned(obj{}, []obj{old.Obj}, after)
	l := events(log, "returned_withdrawn")
	if len(l) != 1 || l[0]["slot"] != "lab" || l[0]["revision"] != old.Str("revision") || l[0]["id"] != n.self.ID {
		t.Fatalf("%v", l)
	}
	given := 0
	for _, h := range n.held(false) {
		if h.Type == "wwap.listing" && h.Slot == "lab" {
			given = len(h.Given)
		}
	}
	if given != 2 {
		t.Fatalf("/held names %d revisions that were in an answer, want 2", given)
	}
	n.save() // a restart with the same store still knows the withdrawal
	again, log := opened(t, n.cfg)
	again.returned(obj{}, []obj{old.Obj}, again.outside.moment(again.clock.Now()))
	if len(events(log, "returned_withdrawn")) != 1 {
		t.Fatal("the restart has forgotten the withdrawal")
	}
}

func TestNearNamesTheUnheard(t *testing.T) {
	n, log := opened(t, config(t, 1))
	now := n.clock.Now()
	n.outside.answered("a", now.Add(-23*time.Hour))
	n.outside.answered("b", now.Add(-25*time.Hour))
	n.returned(obj{"near": []any{obj{"id": "a"}, obj{"id": "b"}, obj{"id": "c"}}}, nil, n.outside.moment(now))
	l := events(log, "near_unheard")
	if len(l) != 2 || l[0]["id"] != "b" || number(l[0], "hours") != 25 || l[1]["id"] != "c" || l[1]["hours"] != nil {
		t.Fatalf("%v", l)
	}
	n.save()
	again, log := opened(t, n.cfg)
	again.returned(obj{"near": []any{obj{"id": "a"}, obj{"id": "b"}}}, nil, again.outside.moment(now))
	if l := events(log, "near_unheard"); len(l) != 1 || l[0]["id"] != "b" {
		t.Fatalf("after a restart: %v", l)
	}
}

func TestPrivateWithoutPin(t *testing.T) {
	a := start(t, config(t, 1))
	b := start(t, config(t, 2, a.cfg.Listen))
	defer b.kill()
	eventually(t, "a contact", 10*time.Second, func() bool { return contacts(b) == 1 })
	defer a.kill()
	if l := events(b.log, "private_sent"); len(l) != 0 {
		t.Fatalf("an honest node: %v", l)
	}
	q, err := b.findRecord(question{limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	q.Obj["issuer"] = b.self.ID
	ctx, base := context.Background(), httpsAddress(a.cfg.Listen)
	body := obj{"record": q.Obj, "evidence": emptyEvidence()}
	_, _, _ = b.client.call(ctx, base, "/wwap/v1/mesh/find", []string{a.self.Pin}, body, 0)
	if l := events(b.log, "private_sent"); len(l) != 0 {
		t.Fatalf("with a pin: %v", l)
	}
	_, _, _ = b.client.call(ctx, base, "/wwap/v1/mesh/find", nil, body, 0)
	_, _, _ = b.client.call(ctx, base, "/wwap/v1/mesh/put", nil, obj{"records": []any{obj{"type": "wwap.request"}, obj{"type": "wwap.parcel", "seal": nil}, obj{"type": "wwap.parcel", "seal": "x"}, obj{"type": "wwap.node"}}}, 0)
	if l := events(b.log, "private_sent"); len(l) != 3 {
		t.Fatalf("%v", l)
	}
}

func TestBadSignatureIsShown(t *testing.T) {
	n, _ := opened(t, config(t, 1))
	if err := n.signRecords(); err != nil {
		t.Fatal(err)
	}
	for _, h := range n.held(true) {
		if h.Signature != "ok" {
			t.Fatalf("%+v", h)
		}
	}
	v := &verifier{n: n, now: n.clock.Now(), known: map[string]*wwap.Store{}, wrong: map[string]string{}}
	bad, err := wwap.CheckRecord(flipped(n.own("wwap.node").Obj, rand.New(rand.NewPCG(1, 2))), "")
	if err != nil {
		t.Fatal(err)
	}
	if code := v.check(bad); code != wwap.SignatureInvalid {
		t.Fatalf("a changed signature gives %q", code)
	}
}

// silentAt accepts connections and does nothing, or speaks TLS and then sends the header of an answer slowly.
func silentAt(t *testing.T, n *Node, slowly bool) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			if slowly {
				go func() {
					s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{n.self.Cert}, NextProtos: []string{"http/1.1"}})
					_, _ = s.Read(make([]byte, 4096))
					_, _ = s.Write([]byte("HTTP/1.1 200 OK\r\n"))
					for i := range 30 {
						if _, err := s.Write([]byte("X-" + strconv.Itoa(i) + ": 1\r\n")); err != nil {
							return
						}
						time.Sleep(time.Second)
					}
				}()
			}
		}
	}()
	return "https://" + l.Addr().String()
}

func TestSilenceOfAnAttempt(t *testing.T) {
	t.Parallel()
	n, log := opened(t, config(t, 1))
	worst := func() (ms float64) {
		for _, e := range events(log, "most") {
			if e["what"] == "attempt_silent_ms" {
				ms = max(ms, number(e, "n"))
			}
		}
		return ms
	}
	begin := time.Now()
	if _, err := n.client.do(context.Background(), "GET", silentAt(t, n, false), "/", nil, nil, 0); err == nil || time.Since(begin) < 9*time.Second {
		t.Fatal(err, time.Since(begin))
	}
	eventually(t, "the end of the handshake", 3*time.Second, func() bool { return worst() >= 9900 })
	if ms := worst(); ms >= 11000 {
		t.Fatalf("%v ms without a byte", ms)
	}
	if l := events(log, "ended_early"); len(l) != 0 {
		t.Fatalf("%v", l)
	}
	if _, err := n.client.do(context.Background(), "GET", silentAt(t, n, true), "/", nil, nil, 0); err == nil {
		t.Fatal("no error")
	}
	if l := events(log, "ended_early"); len(l) != 1 || l[0]["what"] != "question" || number(l[0], "silent_ms") > 2000 {
		t.Fatalf("a question that ends while bytes come: %v", l)
	}
	if ms := worst(); ms >= 11000 {
		t.Fatalf("%v ms without a byte", ms)
	}
	// longer than MSH-028 allows: the measurement has to show it
	_, done, l := lineFor(n)
	l.last = time.Now().Add(-15 * time.Second)
	done()
	if ms := worst(); ms < 15000 {
		t.Fatalf("a silence of 15 s is shown as %v ms", ms)
	}
}

func lineFor(n *Node) (context.Context, func(), *line) {
	l := &line{counted: counted{nil, &n.count}, peaks: n.peaks, last: time.Now(), open: 1}
	return context.Background(), l.done, l
}

// flipped changes one character of one signature.
func flipped(o obj, rnd *rand.Rand) obj {
	c := obj{}
	for k, v := range o {
		c[k] = v
	}
	list, _ := o["signatures"].([]any)
	if len(list) == 0 {
		return c
	}
	s := list[0].(obj)
	b, err := base64.RawURLEncoding.DecodeString(s["value"].(string))
	if err != nil || len(b) == 0 {
		return c
	}
	i := rnd.IntN(len(b) * 8)
	b[i/8] ^= 1 << (i % 8)
	c["signatures"] = []any{obj{"suite": s["suite"], "key_id": s["key_id"], "value": base64.RawURLEncoding.EncodeToString(b)}}
	return c
}
