package carrier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestReviewThirdPublishWaitHonorsContext(t *testing.T) {
	network := newTestDHT(2)
	client := testClient(network, firstNodes(network, 0, 2))
	entered := make(chan struct{})
	var calls atomic.Int32
	client.Transport = TransportFunc(func(ctx context.Context, address string, request []byte) ([]byte, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return network.Query(ctx, address, request)
	})
	firstCtx, cancelFirst := context.WithCancel(context.Background())
	firstDone := make(chan struct{})
	go func() {
		_, _ = client.Publish(firstCtx, mustItem(t, 80))
		close(firstDone)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		cancelFirst()
		t.Fatal("first publish did not enter transport")
	}
	secondCtx, cancelSecond := context.WithTimeout(context.Background(), 30*time.Millisecond)
	secondDone := make(chan error, 1)
	go func() {
		_, err := client.Publish(secondCtx, mustItem(t, 81))
		secondDone <- err
	}()
	select {
	case err := <-secondDone:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second publish error = %v", err)
		}
	case <-time.After(200 * time.Millisecond):
		cancelFirst()
		<-firstDone
		<-secondDone
		t.Fatal("second publish waited for network I/O without honoring its context")
	}
	cancelSecond()
	cancelFirst()
	<-firstDone
}

func mustItem(t *testing.T, seed byte) Item {
	t.Helper()
	item, err := NewItem(testKey(t, seed), 1, []byte("card"))
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func TestReviewThirdHTTPServiceSingleVerification(t *testing.T) {
	service := NewHTTPService()
	var calls atomic.Int32
	service.Verify = func(key, message, signature []byte) bool {
		calls.Add(1)
		return ed25519.Verify(ed25519.PublicKey(key), message, signature)
	}
	service.Enable()
	item := mustItem(t, 82)
	body, _ := item.Encode()
	response := serveRequest(service, http.MethodPut, targetPath(item), "198.51.100.1:1", body)
	if response.Code != http.StatusNoContent || calls.Load() != 1 {
		t.Fatalf("PUT status = %d, signature checks = %d", response.Code, calls.Load())
	}
}

func TestReviewThirdHTTPServiceBoundedPurge(t *testing.T) {
	now := time.Unix(1000, 0)
	service := NewHTTPService()
	service.Enable()
	for i := 0; i < 2*httpPurgeBatch; i++ {
		key := bytes.Repeat([]byte{byte(i)}, 32)
		item := Item{Key: key, Seq: 1, Value: []byte("card")}
		if err := service.reader.addVerified(item); err != nil {
			t.Fatal(err)
		}
		service.expiry[Target(key)] = now.Add(-time.Second)
	}
	before := len(service.expiry)
	service.purge(now)
	if removed := before - len(service.expiry); removed != httpPurgeBatch {
		t.Fatalf("one purge removed %d entries, want bounded batch %d", removed, httpPurgeBatch)
	}
}
