package carrier

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func targetPath(item Item) string {
	target := Target(item.Key)
	return "/bep44/" + hex.EncodeToString(target[:])
}

func serveRequest(service *HTTPService, method, path, remote string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://relay"+path, bytes.NewReader(body))
	req.RemoteAddr = remote
	response := httptest.NewRecorder()
	service.ServeHTTP(response, req)
	return response
}

func TestHTTPSItemService(t *testing.T) {
	now := time.Unix(1000, 0)
	service := NewHTTPService()
	service.Now = func() time.Time { return now }
	item, _ := NewItem(testKey(t, 70), 1, []byte("card"))
	body, _ := item.Encode()
	path := targetPath(item)
	if response := serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("zero service status %d", response.Code)
	}
	service.Enable()
	if response := serveRequest(service, http.MethodPut, path, "198.51.100.1:1", body); response.Code != http.StatusNoContent {
		t.Fatalf("put status %d: %s", response.Code, response.Body.String())
	}
	response := serveRequest(service, http.MethodGet, path, "198.51.100.2:1", nil)
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), body) {
		t.Fatalf("get status %d", response.Code)
	}
	lower, _ := NewItem(testKey(t, 70), 0, []byte("lower"))
	lowerBody, _ := lower.Encode()
	if response := serveRequest(service, http.MethodPut, path, "198.51.100.1:1", lowerBody); response.Code != http.StatusConflict {
		t.Fatalf("lower status %d", response.Code)
	}
	conflict, _ := NewItem(testKey(t, 70), 1, []byte("other"))
	conflictBody, _ := conflict.Encode()
	if response := serveRequest(service, http.MethodPut, path, "198.51.100.1:1", conflictBody); response.Code != http.StatusConflict {
		t.Fatalf("conflict status %d", response.Code)
	}
	if response := serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil); response.Code != http.StatusConflict {
		t.Fatalf("conflicted get status %d", response.Code)
	}
	bad := cloneItem(item)
	bad.Sig[0]++
	badBody, _ := bad.Encode()
	if response := serveRequest(service, http.MethodPut, path, "198.51.100.1:1", badBody); response.Code != http.StatusBadRequest {
		t.Fatalf("bad signature status %d", response.Code)
	}
	other, _ := NewItem(testKey(t, 71), 1, []byte("other"))
	otherBody, _ := other.Encode()
	if response := serveRequest(service, http.MethodPut, path, "198.51.100.1:1", otherBody); response.Code != http.StatusBadRequest {
		t.Fatalf("wrong target status %d", response.Code)
	}
	if response := serveRequest(service, http.MethodPost, path, "198.51.100.1:1", nil); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("method status %d", response.Code)
	}
	if response := serveRequest(service, http.MethodGet, "/bep44/xyz", "198.51.100.1:1", nil); response.Code != http.StatusNotFound {
		t.Fatalf("path status %d", response.Code)
	}
	if response := serveRequest(service, http.MethodPut, path, "198.51.100.1:1", make([]byte, 1201)); response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large status %d", response.Code)
	}
}

func TestHTTPServiceExpiry(t *testing.T) {
	now := time.Unix(0, 0)
	service := NewHTTPService()
	service.Now = func() time.Time { return now }
	service.Enable()
	item, _ := NewItem(testKey(t, 72), 1, []byte("card"))
	body, _ := item.Encode()
	path := targetPath(item)
	serveRequest(service, http.MethodPut, path, "198.51.100.1:1", body)
	now = now.Add(2*time.Hour - time.Nanosecond)
	if response := serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil); response.Code != http.StatusOK {
		t.Fatalf("just before expiry: %d", response.Code)
	}
	now = now.Add(time.Nanosecond)
	if response := serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil); response.Code != http.StatusNotFound {
		t.Fatalf("at expiry: %d", response.Code)
	}
}

func TestHTTPServiceExpiryAfterBackwardClock(t *testing.T) {
	now := time.Unix(100000, 0)
	service := NewHTTPService()
	service.Now = func() time.Time { return now }
	service.Enable()
	item, _ := NewItem(testKey(t, 77), 1, []byte("card"))
	body, _ := item.Encode()
	path := targetPath(item)
	serveRequest(service, http.MethodPut, path, "198.51.100.1:1", body)
	now = now.Add(-24 * time.Hour)
	now = now.Add(2 * time.Hour)
	if response := serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil); response.Code != http.StatusOK {
		t.Fatalf("after backward jump: %d", response.Code)
	}
	now = now.Add(2 * time.Hour)
	if response := serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil); response.Code != http.StatusNotFound {
		t.Fatalf("at rebased expiry: %d", response.Code)
	}
}

func TestHTTPAddressGroupRate(t *testing.T) {
	now := time.Unix(0, 0)
	service := NewHTTPService()
	service.Now = func() time.Time { return now }
	service.Enable()
	path := "/bep44/" + strings.Repeat("00", 20)
	for i := 1; i <= 60; i++ {
		remote := "198.51.100." + string(rune('1'+i%2)) + ":1"
		if response := serveRequest(service, http.MethodGet, path, remote, nil); response.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d was limited", i)
		}
	}
	if response := serveRequest(service, http.MethodGet, path, "198.51.77.1:1", nil); response.Code != http.StatusTooManyRequests {
		t.Fatalf("request 61 status %d", response.Code)
	}
	if response := serveRequest(service, http.MethodGet, path, "203.0.113.1:1", nil); response.Code != http.StatusNotFound {
		t.Fatalf("another group status %d", response.Code)
	}
	now = now.Add(time.Minute)
	if response := serveRequest(service, http.MethodGet, path, "198.51.100.1:1", nil); response.Code != http.StatusNotFound {
		t.Fatalf("next minute status %d", response.Code)
	}
}

func TestAddressGroupMappings(t *testing.T) {
	ipv4 := addressGroup("192.0.2.4:123")
	if got := addressGroup("[::ffff:192.0.2.9]:999"); got != ipv4 {
		t.Fatalf("mapped group %q != %q", got, ipv4)
	}
	if got := addressGroup("[64:ff9b::192.0.2.9]:999"); got != ipv4 {
		t.Fatalf("NAT64 group %q != %q", got, ipv4)
	}
	if addressGroup("[2001:db8:0:1::1]:1") != addressGroup("[2001:db8:0:2::1]:1") {
		t.Fatal("same IPv6 /28 group was split")
	}
	if addressGroup("[2001:db8:1::1]:1") == addressGroup("[2001:da8:2::1]:1") {
		t.Fatal("different IPv6 /28 groups were joined")
	}
}

func TestHTTPCapacity(t *testing.T) {
	service := NewHTTPService()
	service.Enable()
	for i := 0; i < MaxHTTPItems-1; i++ {
		var raw [8]byte
		binary.BigEndian.PutUint64(raw[:], uint64(i))
		id := sha1.Sum(raw[:])
		service.expiry[id] = time.Now().Add(time.Hour)
	}
	one, _ := NewItem(testKey(t, 73), 1, []byte("one"))
	oneBody, _ := one.Encode()
	onePath := targetPath(one)
	if response := serveRequest(service, http.MethodPut, onePath, "198.51.100.1:1", oneBody); response.Code != http.StatusNoContent {
		t.Fatalf("item 100000: %d", response.Code)
	}
	two, _ := NewItem(testKey(t, 74), 1, []byte("two"))
	twoBody, _ := two.Encode()
	twoPath := targetPath(two)
	if response := serveRequest(service, http.MethodPut, twoPath, "198.51.100.1:1", twoBody); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("item 100001: %d", response.Code)
	}
	updated, _ := NewItem(testKey(t, 73), 2, []byte("updated"))
	updatedBody, _ := updated.Encode()
	if response := serveRequest(service, http.MethodPut, onePath, "198.51.100.1:1", updatedBody); response.Code != http.StatusNoContent {
		t.Fatalf("update at capacity: %d", response.Code)
	}
}

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(req *http.Request) (*http.Response, error) { return f(req) }

func directDoer(service *HTTPService) HTTPDoer {
	return doerFunc(func(req *http.Request) (*http.Response, error) {
		req.RemoteAddr = "198.51.100.1:1"
		recorder := httptest.NewRecorder()
		service.ServeHTTP(recorder, req)
		return recorder.Result(), nil
	})
}

func TestHTTPSClientInMemory(t *testing.T) {
	service := NewHTTPService()
	service.Enable()
	client := &HTTPClient{Doer: directDoer(service)}
	item, _ := NewItem(testKey(t, 75), 1, []byte("card"))
	if _, err := client.Get(context.Background(), "https://relay", item.Key); !errors.Is(err, ErrOff) {
		t.Fatalf("zero client: %v", err)
	}
	client.Enable()
	if err := client.Put(context.Background(), "https://relay", item); err != nil {
		t.Fatal(err)
	}
	got, err := client.Get(context.Background(), "https://relay", item.Key)
	if err != nil || !bytes.Equal(got.Value, item.Value) {
		t.Fatalf("get: %+v, %v", got, err)
	}
	if _, err := client.Get(context.Background(), "http://relay", item.Key); !errors.Is(err, ErrMalformed) {
		t.Fatalf("plain HTTP: %v", err)
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestHTTPResponseReadError(t *testing.T) {
	want := errors.New("read failed")
	client := &HTTPClient{Doer: doerFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(failingReader{want}), Header: make(http.Header)}, nil
	})}
	client.Enable()
	if _, err := client.Get(context.Background(), "https://relay", testKey(t, 78)[32:]); !errors.Is(err, want) {
		t.Fatalf("read error: %v", err)
	}
}

func TestHTTPResponseBodyLimit(t *testing.T) {
	client := &HTTPClient{Doer: doerFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(make([]byte, 1201))), Header: make(http.Header)}, nil
	})}
	client.Enable()
	if _, err := client.Get(context.Background(), "https://relay", testKey(t, 76)[32:]); !errors.Is(err, ErrSize) {
		t.Fatalf("oversize response: %v", err)
	}
}
