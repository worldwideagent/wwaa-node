package mesh

import "testing"

func TestNextFinalTriesEveryActionWithoutALiveContact(t *testing.T) {
	work := map[int]bool{TaskPublish: true, TaskCopy: true, TaskCheck: true, TaskNear: true}
	var timer Timer
	for i := range 4 {
		if task := timer.NextFinal(work, 0, nil); task != TaskCandidate {
			t.Fatalf("action %d with no live contact is %d", i, task)
		}
	}
	// Four actions with no live contact leave Odd as it started, so the next action
	// with fewer than 4 live contacts is a try, the same count as the reference program.
	if task := timer.NextFinal(work, 3, nil); task != TaskCandidate {
		t.Fatalf("the next action with 3 live contacts is %d", task)
	}
	if task := timer.NextFinal(work, 3, nil); task == TaskCandidate {
		t.Fatal("the action after that is a try as well")
	}
	var old Timer
	if old.Next(work, 0, nil) != TaskCandidate || old.Next(work, 0, nil) == TaskCandidate {
		t.Fatal("without the present rule, no live contact is still every second action")
	}
}
