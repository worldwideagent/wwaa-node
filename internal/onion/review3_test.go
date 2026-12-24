package onion

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
)

func TestReview3LocalTorErrors(t *testing.T) {
	t.Run("connect", func(t *testing.T) {
		d, _ := pipeDialer(nil, goodServer(nil))
		d.DialLocal = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("local proxy refused")
		}
		if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrLocal) {
			t.Fatalf("local connect error = %v, want ErrLocal", err)
		}
	})
	for _, login := range []bool{false, true} {
		t.Run(map[bool]string{false: "greeting", true: "login"}[login], func(t *testing.T) {
			d, _ := pipeDialer(nil, func(conn net.Conn) error {
				_, _ = io.ReadFull(conn, make([]byte, 3))
				if !login {
					_, err := conn.Write([]byte{4, 2})
					return err
				}
				_, _ = conn.Write([]byte{5, 2})
				_, _ = io.ReadFull(conn, make([]byte, 44))
				_, err := conn.Write([]byte{1, 1})
				return err
			})
			if _, err := d.DialContext(context.Background(), testURL); !errors.Is(err, ErrLocal) {
				t.Fatalf("local negotiation error = %v, want ErrLocal", err)
			}
		})
	}
	t.Run("remote refusal", func(t *testing.T) {
		d, result := pipeDialer(nil, func(conn net.Conn) error {
			_, err := serverNegotiate(conn, 1)
			return err
		})
		_, err := d.DialContext(context.Background(), testURL)
		var socks *SOCKSError
		if !errors.As(err, &socks) || errors.Is(err, ErrLocal) {
			t.Fatalf("remote SOCKS refusal was misclassified: %v", err)
		}
		if err := waitError(t, result); err != nil {
			t.Fatal(err)
		}
	})
}

func TestReview3PooledConnectionOutlivesAttemptTimers(t *testing.T) {
	clock := newFakeClock()
	send := make(chan struct{})
	d, result := pipeDialer(clock, func(conn net.Conn) error {
		if _, err := serverNegotiate(conn, 0); err != nil {
			return err
		}
		<-send
		_, err := conn.Write([]byte("ok"))
		return err
	})
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := d.DialContext(ctx, testURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	clock.waitTimers(t, 2)
	conn.(interface{ AttemptDone() }).AttemptDone()
	clock.Advance(AttemptTimeout)
	cancel()
	close(send)
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("pooled connection ended with the opening attempt: %v", err)
	}
	if err := waitError(t, result); err != nil {
		t.Fatal(err)
	}
}

func TestReview3DefaultIsolationUsesRandom(t *testing.T) {
	exchanges := make(chan exchange, 2)
	d, result := pipeDialer(nil, goodServer(exchanges))
	var passwords []string
	for range 2 {
		conn, err := d.DialContext(context.Background(), testURL)
		if err != nil {
			t.Fatal(err)
		}
		got := <-exchanges
		passwords = append(passwords, got.password)
		conn.Close()
		if err := waitError(t, result); err != nil {
			t.Fatal(err)
		}
	}
	if passwords[0] == passwords[1] {
		t.Fatal("default stream isolation reused constant credentials")
	}
}
