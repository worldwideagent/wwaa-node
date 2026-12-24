package carrier

import (
	"bytes"
	"context"
	"crypto/sha1"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestReviewHTTPServiceRateLimit429 kills mutant R5-a for Row 5 of JOIN.md.
func TestReviewHTTPServiceRateLimit429(t *testing.T) {
	now := time.Unix(1000, 0)
	svc := NewHTTPService()
	svc.Now = func() time.Time { return now }
	svc.Enable()
	path := "/bep44/" + strings.Repeat("aa", 20)
	for i := 0; i < HTTPRequestsMinute; i++ {
		if resp := serveRequest(svc, http.MethodGet, path, "198.51.100.1:1", nil); resp.Code == http.StatusTooManyRequests {
			t.Fatalf("limited early at request %d", i+1)
		}
	}
	if resp := serveRequest(svc, http.MethodGet, path, "198.51.100.2:1", nil); resp.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 61st request from address group, got %d", resp.Code)
	}
}

type blockingResponseWriter struct {
	header  http.Header
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	code    int
}

func (b *blockingResponseWriter) Header() http.Header { return b.header }
func (b *blockingResponseWriter) WriteHeader(code int) {
	b.code = code
	b.once.Do(func() { close(b.entered) })
	<-b.release
}
func (b *blockingResponseWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return len(p), nil
}

// TestFaultHTTPPutHoldsLockDuringResponseWrite demonstrates Fault 6:
// HTTPService.putHTTP holds s.mu across w.WriteHeader / http.Error, so a slow
// PUT client stalls every concurrent GET/PUT handler on /bep44/.
func TestFaultHTTPPutHoldsLockDuringResponseWrite(t *testing.T) {
	svc := NewHTTPService()
	svc.Enable()
	item, err := NewItem(testKey(t, 201), 1, []byte("card"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := item.Encode()
	if err != nil {
		t.Fatal(err)
	}
	path := targetPath(item)

	bw := &blockingResponseWriter{
		header:  make(http.Header),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	putDone := make(chan struct{})
	go func() {
		defer close(putDone)
		req := httptest.NewRequest(http.MethodPut, "https://relay"+path, bytes.NewReader(body))
		req.RemoteAddr = "198.51.100.1:1"
		svc.ServeHTTP(bw, req)
	}()

	select {
	case <-bw.entered:
	case <-time.After(time.Second):
		t.Fatal("PUT did not reach response write")
	}

	getDone := make(chan int, 1)
	go func() {
		resp := serveRequest(svc, http.MethodGet, path, "203.0.113.1:1", nil)
		getDone <- resp.Code
	}()

	select {
	case <-getDone:
		close(bw.release)
		<-putDone
	case <-time.After(150 * time.Millisecond):
		close(bw.release)
		<-putDone
		<-getDone
		t.Fatal("GET blocked while PUT held HTTPService.mu during network response write")
	}
}

// TestFaultLookupIgnoresStartTaskFalse demonstrates that Client.lookup ignores
// c.startTask returning false (during Close) and still increments result.Asked.
func TestFaultLookupIgnoresStartTaskFalse(t *testing.T) {
	starts := []Node{
		{ID: sha1.Sum([]byte("a")), Address: "192.0.2.1:6881"},
		{ID: sha1.Sum([]byte("b")), Address: "192.0.2.2:6881"},
	}
	c := &Client{
		Transport: TransportFunc(func(context.Context, string, []byte) ([]byte, error) {
			t.Error("transport called despite StartTask returning false")
			return nil, errors.New("unexpected")
		}),
		Starts:    starts,
		StartTask: func(func()) bool { return false },
	}
	c.Enable()
	res, _ := c.Lookup(context.Background(), testKey(t, 202)[32:])
	if res.Asked != 0 {
		t.Fatalf("Client.lookup ignored StartTask()==false and counted Asked=%d", res.Asked)
	}
}
