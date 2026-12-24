package carrier

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

const (
	MaxHTTPItems       = 8000
	HTTPItemLifetime   = 2 * time.Hour
	HTTPRequestsMinute = 60
	maxHTTPGroups      = 4096
	httpPurgeBatch     = 64
)

type rateWindow struct{ questions []time.Time }

type HTTPService struct {
	Now    func() time.Time
	Verify VerifyFunc

	mu      sync.Mutex
	on      bool
	reader  *Reader
	expiry  map[ID]time.Time
	rates   map[string]rateWindow
	lastNow time.Time
}

func NewHTTPService() *HTTPService { return &HTTPService{} }

func (s *HTTPService) Enable() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.on = true
	if s.reader == nil {
		s.reader = NewReader(s.Verify)
	}
	if s.expiry == nil {
		s.expiry = make(map[ID]time.Time)
	}
	if s.rates == nil {
		s.rates = make(map[string]rateWindow)
	}
}

func (s *HTTPService) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *HTTPService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	status := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.on {
			return http.StatusServiceUnavailable
		}
		now := s.now()
		s.rebase(now)
		s.purge(now)
		group := addressGroup(r.RemoteAddr)
		window, exists := s.rates[group]
		if !exists && len(s.rates) >= maxHTTPGroups || len(window.questions) >= HTTPRequestsMinute {
			return http.StatusTooManyRequests
		}
		window.questions = append(window.questions, now)
		s.rates[group] = window
		return 0
	}()
	if status != 0 {
		msg := "rate"
		if status == http.StatusServiceUnavailable {
			msg = "off"
		}
		http.Error(w, msg, status)
		return
	}
	target, ok := requestTarget(r.URL.Path)
	if !ok {
		http.Error(w, "path", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.getHTTP(w, target)
	case http.MethodPut:
		s.putHTTP(w, r, target)
	default:
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

func (s *HTTPService) rebase(now time.Time) {
	if !s.lastNow.IsZero() && now.Before(s.lastNow) {
		for target, expiry := range s.expiry {
			s.expiry[target] = now.Add(expiry.Sub(s.lastNow))
		}
		clear(s.rates)
	}
	s.lastNow = now
}

func (s *HTTPService) purge(now time.Time) {
	checked := 0
	for target, expiry := range s.expiry {
		if !now.Before(expiry) {
			delete(s.expiry, target)
			s.reader.forget(target)
		}
		if checked++; checked == httpPurgeBatch {
			break
		}
	}
	for group, window := range s.rates {
		window.questions = slices.DeleteFunc(window.questions, func(q time.Time) bool { return !now.Before(q.Add(time.Minute)) })
		if len(window.questions) == 0 {
			delete(s.rates, group)
		} else {
			s.rates[group] = window
		}
	}
}

func (s *HTTPService) getHTTP(w http.ResponseWriter, target ID) {
	held, item, ok := func() (bool, Item, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if expires, ok := s.expiry[target]; ok && !s.now().Before(expires) {
			delete(s.expiry, target)
			s.reader.forget(target)
		}
		_, held := s.expiry[target]
		item, ok := s.reader.get(target)
		return held, item, ok
	}()
	if held && !ok {
		http.Error(w, "conflict", http.StatusConflict)
		return
	}
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	body, err := item.Encode()
	if err != nil {
		http.Error(w, "item", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-bittorrent")
	w.Write(body)
}

func (s *HTTPService) putHTTP(w http.ResponseWriter, r *http.Request, target ID) {
	if r.Body == nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxItemBytes+1))
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	if len(body) > MaxItemBytes {
		http.Error(w, "large", http.StatusRequestEntityTooLarge)
		return
	}
	item, err := ParseItem(body)
	if err != nil || Target(item.Key) != target {
		http.Error(w, "item", http.StatusBadRequest)
		return
	}
	if err := VerifyItem(item, target, s.Verify); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	status, response := http.StatusNoContent, ""
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		now := s.now()
		if expires, ok := s.expiry[target]; ok && !now.Before(expires) {
			delete(s.expiry, target)
			s.reader.forget(target)
		}
		if _, update := s.expiry[target]; !update && len(s.expiry) >= MaxHTTPItems {
			status, response = http.StatusServiceUnavailable, "full"
		} else if err := s.reader.addVerified(item); err != nil {
			status, response = http.StatusBadRequest, err.Error()
			if err == ErrSequence || err == ErrConflict {
				status = http.StatusConflict
			}
		} else {
			s.expiry[target] = now.Add(HTTPItemLifetime)
		}
	}()
	if response != "" {
		http.Error(w, response, status)
		return
	}
	w.WriteHeader(status)
}

func requestTarget(path string) (ID, bool) {
	var target ID
	if !strings.HasPrefix(path, "/bep44/") || len(path) != len("/bep44/")+40 {
		return target, false
	}
	raw, err := hex.DecodeString(path[len("/bep44/"):])
	if err != nil {
		return target, false
	}
	copy(target[:], raw)
	return target, true
}

func addressGroup(remote string) string { return mesh.Group("https", "https://"+remote, netip.Addr{}) }

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type HTTPClient struct {
	Doer   HTTPDoer
	Verify VerifyFunc
	Items  *Reader
	mu     sync.Mutex
	on     bool
}

func (c *HTTPClient) Enable() {
	c.mu.Lock()
	c.on = true
	if c.Items == nil {
		c.Items = NewReader(c.Verify)
	}
	c.mu.Unlock()
}

func (c *HTTPClient) enabled() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.on && c.Doer != nil }

func (c *HTTPClient) do(ctx context.Context, method, base string, target ID, body []byte) (*http.Response, error) {
	if !c.enabled() {
		return nil, ErrOff
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, ErrMalformed
	}
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+"/bep44/"+hex.EncodeToString(target[:]), r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-bittorrent")
	}
	resp, err := c.Doer.Do(req)
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		return nil, ErrMalformed
	}
	return resp, nil
}

func (c *HTTPClient) Get(ctx context.Context, base string, key []byte) (Item, error) {
	if !c.enabled() {
		return Item{}, ErrOff
	}
	if len(key) != 32 {
		return Item{}, ErrKey
	}
	ctx, cancel := context.WithTimeout(ctx, LookupTimeout)
	defer cancel()
	target := Target(key)
	resp, err := c.do(ctx, http.MethodGet, base, target, nil)
	if err != nil {
		return Item{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		return Item{}, ErrNotFound
	case http.StatusConflict:
		return Item{}, ErrConflict
	case http.StatusOK:
	default:
		return Item{}, fmt.Errorf("carrier: HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxItemBytes+1))
	if err != nil {
		return Item{}, err
	}
	if len(body) > MaxItemBytes {
		return Item{}, ErrSize
	}
	item, err := ParseItem(body)
	if err != nil {
		return Item{}, err
	}
	if Target(item.Key) != target {
		return Item{}, ErrTarget
	}
	if err := c.Items.Add(item); err != nil {
		return Item{}, err
	}
	return item, nil
}

func (c *HTTPClient) Put(ctx context.Context, base string, item Item) error {
	if !c.enabled() {
		return ErrOff
	}
	body, err := item.Encode()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, LookupTimeout)
	defer cancel()
	resp, err := c.do(ctx, http.MethodPut, base, Target(item.Key), body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		return ErrSequence
	}
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("carrier: HTTP status %d", resp.StatusCode)
	}
	return nil
}
