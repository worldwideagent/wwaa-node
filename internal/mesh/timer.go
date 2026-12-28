package mesh

import (
	"math"
	"math/rand/v2"
	"time"
)

// Tasks of the one timer (MSH-036).
const (
	TaskNone      = -1 // nothing to do
	TaskCandidate = 0  // fewer than 4 live contacts: the next candidate, or a former contact
	TaskPublish   = 1  // publish or read back one key of an own record
	TaskCopy      = 2  // copy what is new from one node that covers the same region
	TaskCheck     = 3  // check one neighbour region
	TaskParcel    = 4  // hand over one waiting parcel
	TaskFetch     = 5  // fetch one object that it agreed to keep
	TaskNear      = 6  // ask one random contact for `near` and try one new candidate
	TaskDirectory = 7  // reconcile directory sets, sign heads, and exchange heads (MSH-036, MSH-041)

	taskMax       = TaskDirectory
	enoughLive    = 4
	formerEvery   = 12
	actionBytes   = 262144
	actionBytesLo = 65536
)

// Timer gives the tasks of the background work their turns.
type Timer struct {
	Last      int  `json:"last"`       // the task that had the last turn
	NearTurns int  `json:"near_turns"` // turns of task 6 so far
	Odd       bool `json:"odd"`        // the last action with few contacts tried a candidate
	Former    bool `json:"former"`     // this turn of task 6 tries a former contact in place of a candidate
}

// Next gives the next task. work tells which of the tasks 1 to 6 have work. Task 6
// has work as long as the node has a contact, a candidate or a former contact: with
// 4 live contacts it is the only one that finds new ones. With fewer than 4 live
// contacts every second action, beginning with the first, is TaskCandidate. When no
// task has work it is TaskNone. rnd is not needed.
//
// A live count of 0 is treated like any other count below 4. NextFinal is the present
// text, where no live contact makes every action a try.
func (t *Timer) Next(work map[int]bool, live int, _ *rand.Rand) (task int) {
	t.Former = false
	if live >= enoughLive {
		t.Odd = false
	} else if t.Odd = !t.Odd; t.Odd {
		return TaskCandidate
	}
	for i := 1; i <= taskMax; i++ {
		task = (t.Last+i-1)%taskMax + 1
		if !work[task] {
			continue
		}
		t.Last = task
		if task == TaskNear {
			t.NearTurns++
			t.Former = t.NearTurns%formerEvery == 0 // one turn in 12
		}
		return task
	}
	return TaskNone
}

// NextFinal is Next under the present MSH-036. Without a live contact every action
// tries a candidate, or a former contact when the caller has no candidate. An action
// with fewer than 4 live contacts still moves Odd, including one with none, so the
// every-second turn is the same count the reference program keeps.
func (t *Timer) NextFinal(work map[int]bool, live int, rnd *rand.Rand) int {
	if live > 0 {
		return t.Next(work, live, rnd)
	}
	t.Former = false
	t.Odd = !t.Odd
	return TaskCandidate
}

// Turn gives the task of the next action under the present MSH-036. fresh tells that the
// node is new: it publishes in place of a task, which keeps its turn. first is the turn
// after the first contact since the start, which comes at once and publishes. It counts
// as one of the actions with few contacts, so the action after it is no try.
func (t *Timer) Turn(work map[int]bool, live int, fresh, first bool, rnd *rand.Rand) int {
	before := *t
	if first && live > 0 {
		t.Former, t.Odd = false, live < enoughLive && !t.Odd
		return TaskPublish
	}
	task := t.NextFinal(work, live, rnd)
	if fresh && task != TaskCandidate {
		t.Replaced(before)
		return TaskPublish
	}
	return task
}

// ActionLimit is how many bytes one action may move.
func ActionLimit(live int) int64 {
	if live < enoughLive {
		return actionBytesLo
	}
	return actionBytes
}

// Wait is the random time after an action: 30 to 90 s, or 5 to 15 s with fewer
// than 4 live contacts. After an action that went above the limit, because one
// object is sent whole, it is longer in the same proportion.
func Wait(live int, moved int64, rnd *rand.Rand) time.Duration {
	least, most := 30*time.Second, 90*time.Second
	if live < enoughLive {
		least, most = 5*time.Second, 15*time.Second
	}
	return longer(least+randomUpTo(most-least, rnd), live, moved)
}

// WaitNew is the random time after an action of a new node: 1 to 3 s, however many live
// contacts it has.
func WaitNew(live int, moved int64, rnd *rand.Rand) time.Duration {
	return longer(time.Second+randomUpTo(2*time.Second, rnd), live, moved)
}

func longer(wait time.Duration, live int, moved int64) time.Duration {
	if limit := ActionLimit(live); moved > limit {
		more := float64(wait) * float64(moved) / float64(limit)
		wait = time.Duration(min(more, math.MaxInt64/2)) // never a negative wait
	}
	return wait
}

// Replaced gives the turn of a task back that did not have it, because a new node
// published in its place (MSH-036). before is the timer as it was before Next. The turns
// of the candidates go on.
func (t *Timer) Replaced(before Timer) {
	before.Odd = t.Odd
	*t = before
}
