package carrier

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func rememberedKey(i int) []byte {
	key := make([]byte, 32)
	binary.BigEndian.PutUint64(key, uint64(i))
	return key
}

func TestRecoverySilenceAndHourlyLimits(t *testing.T) {
	clock := &fakeClock{now: time.Unix(0, 0)}
	looked := 0
	recovery := &Recovery{Clock: clock, Lookup: func(context.Context, []byte) (Item, error) {
		looked++
		return Item{}, nil
	}}
	if _, err := recovery.Recover(context.Background()); !errors.Is(err, ErrOff) {
		t.Fatalf("zero recovery: %v", err)
	}
	for i := 0; i < 17; i++ {
		if err := recovery.Remember(rememberedKey(i)); err != nil {
			t.Fatal(err)
		}
	}
	recovery.Enable()
	clock.Advance(59 * time.Second)
	result, err := recovery.Recover(context.Background())
	if err != nil || result.Attempted != 0 {
		t.Fatalf("at 59 seconds: %+v, %v", result, err)
	}
	clock.Advance(time.Second)
	shuffled := 0
	recovery.Shuffle = func(n int, swap func(int, int)) {
		shuffled = n
		for i := n - 1; i > 0; i-- {
			swap(i, n-1-i)
		}
	}
	result, err = recovery.Recover(context.Background())
	if err != nil || result.Attempted != recoveryBurst || result.Found != recoveryBurst || looked != recoveryBurst || shuffled != 17 {
		t.Fatalf("at 60 seconds: %+v, looked %d, shuffled %d, %v", result, looked, shuffled, err)
	}
	for i := recoveryBurst; i < MaxKeysHour; i++ {
		clock.Advance(recoveryStep)
		result, err = recovery.Recover(context.Background())
		if err != nil || result.Attempted != 1 {
			t.Fatalf("spaced lookup %d: %+v, %v", i+1, result, err)
		}
	}
	if looked != MaxKeysHour {
		t.Fatalf("looked = %d, want %d", looked, MaxKeysHour)
	}
	result, err = recovery.Recover(context.Background())
	if err != nil || result.Attempted != 0 || looked != MaxKeysHour {
		t.Fatalf("seventeenth lookup: %+v, %v", result, err)
	}
	recovery.Disable()
	recovery.Enable()
	result, err = recovery.Recover(context.Background())
	if err != nil || result.Attempted != 0 || looked != MaxKeysHour {
		t.Fatalf("reenable reset budget: %+v, %v", result, err)
	}
	clock.Advance(time.Hour)
	result, err = recovery.Recover(context.Background())
	if err != nil || result.Attempted != recoveryBurst {
		t.Fatalf("next hour: %+v, %v", result, err)
	}
}

func TestRecoveryContactStopsCycle(t *testing.T) {
	clock := &fakeClock{now: time.Unix(0, 0)}
	recovery := &Recovery{Clock: clock}
	for i := 0; i < 3; i++ {
		recovery.Remember(rememberedKey(i))
	}
	recovery.Lookup = func(context.Context, []byte) (Item, error) {
		recovery.Contact()
		return Item{}, nil
	}
	recovery.Enable()
	clock.Advance(time.Minute)
	result, err := recovery.Recover(context.Background())
	if err != nil || result.Attempted != 1 {
		t.Fatalf("contact did not stop cycle: %+v, %v", result, err)
	}
}

func TestRememberedLimit(t *testing.T) {
	recovery := &Recovery{}
	for i := 0; i < MaxRemembered; i++ {
		if err := recovery.Remember(rememberedKey(i)); err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
	}
	if err := recovery.Remember(rememberedKey(0)); err != nil {
		t.Fatalf("duplicate at capacity: %v", err)
	}
	if err := recovery.Remember(rememberedKey(MaxRemembered)); !errors.Is(err, ErrLimit) {
		t.Fatalf("key 1089: %v", err)
	}
	if recovery.Remembered() != 1088 {
		t.Fatalf("remembered %d", recovery.Remembered())
	}
	if err := recovery.Remember(make([]byte, 31)); !errors.Is(err, ErrKey) {
		t.Fatalf("short key: %v", err)
	}
	if err := recovery.Forget(rememberedKey(0)); err != nil {
		t.Fatal(err)
	}
	if err := recovery.Remember(rememberedKey(MaxRemembered)); err != nil {
		t.Fatalf("remember after forget: %v", err)
	}
	if recovery.Remembered() != MaxRemembered {
		t.Fatalf("remembered after replacement %d", recovery.Remembered())
	}
}

func TestRecoveryRunUsesTestClock(t *testing.T) {
	clock := &fakeClock{now: time.Unix(0, 0)}
	ctx, cancel := context.WithCancel(context.Background())
	recovery := &Recovery{Clock: clock, Lookup: func(context.Context, []byte) (Item, error) {
		return Item{}, nil
	}}
	recovery.Remember(rememberedKey(1))
	recovery.OnResult = func([]byte, Item, error) { cancel() }
	recovery.Enable()
	if err := recovery.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("run: %v", err)
	}
	if clock.Now().Before(time.Unix(60, 0)) {
		t.Fatalf("lookup ran before 60 seconds: %v", clock.Now())
	}
}

func TestRecoveryHonorsLookupErrors(t *testing.T) {
	clock := &fakeClock{now: time.Unix(0, 0)}
	recovery := &Recovery{Clock: clock, Lookup: func(context.Context, []byte) (Item, error) {
		return Item{}, ErrNotFound
	}}
	recovery.Remember(rememberedKey(100))
	recovery.Enable()
	clock.Advance(time.Minute)
	result, err := recovery.Recover(context.Background())
	if err != nil || result.Attempted != 1 || result.Found != 0 {
		t.Fatalf("errors: %+v, %v", result, err)
	}
}
