package carrier

import (
	"context"
	"errors"
	"math/rand"
	"slices"
	"sync"
	"time"
)

const (
	ContactSilence = 60 * time.Second
	MaxKeysHour    = 16
	MaxRemembered  = 1088
	recoveryBurst  = 4
	recoveryStep   = 5 * time.Minute
)

type Clock interface {
	Now() time.Time
	Sleep(context.Context, time.Duration) error
}

type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now() }
func (RealClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type LookupFunc func(context.Context, []byte) (Item, error)

type RecoveryResult struct{ Attempted, Found int }

type Recovery struct {
	Clock    Clock
	Lookup   LookupFunc
	Live     func() bool
	Shuffle  func(int, func(int, int))
	OnResult func([]byte, Item, error)

	mu                    sync.Mutex
	on                    bool
	keys                  map[string][]byte
	known                 map[string]bool
	lastContact, nextPass time.Time
	attempts              []time.Time
}

func (r *Recovery) Enable() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.on = true
	if r.Clock == nil {
		r.Clock = RealClock{}
	}
	if r.lastContact.IsZero() {
		r.lastContact = r.Clock.Now()
	}
	if r.keys == nil {
		r.keys = make(map[string][]byte)
	}
}

func (r *Recovery) Disable() { r.mu.Lock(); r.on = false; r.mu.Unlock() }

func (r *Recovery) Contact() {
	r.mu.Lock()
	if r.Clock != nil {
		r.lastContact = r.Clock.Now()
	}
	r.mu.Unlock()
}

func (r *Recovery) Remember(key []byte) error      { return r.remember(key, false) }
func (r *Recovery) RememberKnown(key []byte) error { return r.remember(key, true) }

func (r *Recovery) remember(key []byte, known bool) error {
	if len(key) != 32 {
		return ErrKey
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.keys == nil {
		r.keys = make(map[string][]byte)
	}
	if known && r.known == nil {
		r.known = make(map[string]bool)
	}
	if _, ok := r.keys[string(key)]; !ok {
		if len(r.keys) == MaxRemembered {
			return ErrLimit
		}
		r.keys[string(key)] = slices.Clone(key)
	}
	if known {
		r.known[string(key)] = true
	}
	return nil
}

func (r *Recovery) Forget(key []byte) error {
	if len(key) != 32 {
		return ErrKey
	}
	r.mu.Lock()
	delete(r.keys, string(key))
	delete(r.known, string(key))
	r.mu.Unlock()
	return nil
}

func (r *Recovery) Remembered() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.keys) }

// State returns the contact instant and sliding hourly budget for persistence.
func (r *Recovery) State() (time.Time, []time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastContact, slices.Clone(r.attempts)
}

// Restore resumes a persisted budget without retaining stale or excess entries.
func (r *Recovery) Restore(lastContact time.Time, attempts []time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Clock == nil {
		r.Clock = RealClock{}
	}
	now := r.Clock.Now()
	r.lastContact, r.attempts = lastContact, nil
	for _, at := range attempts {
		if len(r.attempts) < MaxKeysHour && !at.After(now) && now.Sub(at) < time.Hour {
			r.attempts = append(r.attempts, at)
		}
	}
	r.observe(now)
}

func (r *Recovery) observe(now time.Time) {
	if now.Before(r.lastContact) {
		r.lastContact = time.Time{}
	}
	if len(r.attempts) != 0 && now.Before(r.attempts[len(r.attempts)-1]) {
		r.attempts = nil
	}
	if !r.nextPass.IsZero() && r.nextPass.Sub(now) > time.Hour {
		r.nextPass = time.Time{}
	}
	r.attempts = slices.DeleteFunc(r.attempts, func(at time.Time) bool { return !now.Before(at.Add(time.Hour)) })
}

func (r *Recovery) checkLocked(live bool) (time.Time, time.Duration) {
	now := r.Clock.Now()
	r.observe(now)
	if live {
		r.lastContact = now
	}
	if d := ContactSilence - now.Sub(r.lastContact); d > 0 {
		return now, d
	}
	if len(r.attempts) >= MaxKeysHour {
		return now, r.attempts[0].Add(time.Hour).Sub(now)
	}
	if len(r.attempts) >= recoveryBurst {
		if d := r.attempts[len(r.attempts)-1].Add(recoveryStep).Sub(now); d > 0 {
			return now, d
		}
	}
	return now, max(r.nextPass.Sub(now), 0)
}

func (r *Recovery) Recover(ctx context.Context) (RecoveryResult, error) {
	var result RecoveryResult
	live := r.Live != nil && r.Live()
	r.mu.Lock()
	if !r.on || r.Clock == nil || r.Lookup == nil {
		r.mu.Unlock()
		return result, ErrOff
	}
	if _, wait := r.checkLocked(live); wait > 0 {
		r.mu.Unlock()
		return result, nil
	}
	knownKeys, keys := make([][]byte, 0, len(r.known)), make([][]byte, 0, len(r.keys))
	for key, value := range r.keys {
		if r.known[key] {
			knownKeys = append(knownKeys, slices.Clone(value))
		} else {
			keys = append(keys, slices.Clone(value))
		}
	}
	r.mu.Unlock()
	shuffle := r.Shuffle
	if shuffle == nil {
		shuffle = rand.Shuffle
	}
	shuffle(len(knownKeys), func(i, j int) { knownKeys[i], knownKeys[j] = knownKeys[j], knownKeys[i] })
	shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
	offline := false
	for _, key := range append(knownKeys, keys...) {
		live := r.Live != nil && r.Live()
		r.mu.Lock()
		now, wait := r.checkLocked(live)
		allowed := r.on && wait == 0
		if allowed {
			r.attempts = append(r.attempts, now)
			result.Attempted++
		}
		r.mu.Unlock()
		if !allowed {
			break
		}
		item, err := r.Lookup(ctx, key)
		if errors.Is(err, ErrOffline) {
			r.mu.Lock()
			if len(r.attempts) > 0 {
				r.attempts = r.attempts[:len(r.attempts)-1]
			}
			r.nextPass = r.Clock.Now().Add(time.Minute)
			r.mu.Unlock()
			result.Attempted--
			offline = true
		} else if err == nil {
			result.Found++
		}
		if r.OnResult != nil {
			r.OnResult(slices.Clone(key), item, err)
		}
		if offline {
			break
		}
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
	}
	if !offline && result.Attempted > 0 {
		r.mu.Lock()
		if len(r.attempts) < recoveryBurst {
			r.nextPass = r.Clock.Now().Add(time.Duration(result.Attempted) * (time.Hour / MaxKeysHour))
		}
		r.mu.Unlock()
	}
	return result, nil
}

func (r *Recovery) Run(ctx context.Context) error {
	for {
		live := r.Live != nil && r.Live()
		r.mu.Lock()
		if !r.on || r.Clock == nil {
			r.mu.Unlock()
			return ErrOff
		}
		_, wait := r.checkLocked(live)
		r.mu.Unlock()
		if wait > 0 {
			if err := r.Clock.Sleep(ctx, min(wait, time.Second)); err != nil {
				return err
			}
			continue
		}
		if _, err := r.Recover(ctx); err != nil {
			return err
		}
		if err := r.Clock.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}
