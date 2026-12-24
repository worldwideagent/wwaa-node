package node

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// A search opens new connections (MSH-027). None may stay open after its answer, or a node that many ask has no place left.
func TestFreshConnectionsEnd(t *testing.T) {
	var mu sync.Mutex
	open := map[net.Conn]bool{}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{}")) }))
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	s.Config.ConnState = func(c net.Conn, k http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		if k == http.StateNew {
			open[c] = true
		} else if k == http.StateClosed {
			delete(open, c)
		}
	}
	s.StartTLS()
	defer s.Close()
	c := NewClient(netip.MustParseAddr("127.0.0.1"), "wwapmesh-lab", &Counters{}, newPeaks(func(string, obj) {}))
	c.opening = func(context.Context, netip.Addr, time.Duration) func() { return func() {} }
	for range 200 {
		f := c.fresh()
		if _, err := f.do(context.Background(), "POST", s.URL, "/", nil, []byte("{}"), 0); err != nil {
			t.Fatal(err)
		}
		f.close()
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(open) > 0 {
		t.Fatalf("%d of 200 connections are still open", len(open))
	}
}
