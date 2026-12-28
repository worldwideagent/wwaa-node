package node

import (
	"slices"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// Watch actual find requests. Ordinary work is always due in this test.
// The tenth copying turn falls immediately after a restart.
func TestNoticeTurnsOnTheWire(t *testing.T) {
	cfg := config(t, 1)
	cfg.Final, cfg.Speed = true, 1
	a := quietly(t, cfg).goes()
	other := config(t, 2)
	other.Speed = cfg.Speed
	b := quietly(t, other).goes()
	a.meets(t, b)
	copyOne := func(wantNotice bool) {
		t.Helper()
		b.forget()
		a.actCopy(withPurpose(t.Context(), purpose{load: newLoad(262144)}), "")
		queries := b.bodies("find")
		want := [][]string{
			{"wwap.identity", "wwap.revocation"},
			{"wwap.book", "wwap.book-consent", "wwap.checkpoint", "wwap.cosign", "wwap.turn"},
			{"wwap.node"},
			{"wwap.delegation", "wwap.feed", "wwap.held", "wwap.listing", "wwap.sealing-key", "wwap.witness"},
		}
		if wantNotice {
			want = [][]string{{"wwap.notice"}}
		}
		if len(queries) != len(want) {
			t.Fatalf("got %d questions, want %d", len(queries), len(want))
		}
		for i, q := range queries {
			types := q["record"].(obj)["types"].([]any)
			if !slices.EqualFunc(types, want[i], func(x any, y string) bool { return x == y }) {
				t.Fatalf("question %d types %v, want %v", i, types, want[i])
			}
		}
	}
	for i := range 9 {
		if i > 0 {
			a.Node.mu.Lock()
			a.copies[b.self.ID].Waits = mesh.Waits{}
			a.Node.mu.Unlock()
		}
		copyOne(false)
	}
	a.Node.mu.Lock()
	before := a.copies[b.self.ID]
	before.Waits = mesh.Waits{}
	cursors := before.After
	a.Node.mu.Unlock()
	if err := a.save(); err != nil {
		t.Fatal(err)
	}
	a.stop()
	a.server.close()
	a = quietly(t, cfg).goes()
	if a.sinceNotices != 9 || a.copies[b.self.ID] == nil {
		t.Fatal("lost the copying turn")
	}
	copyOne(true)
	if state := a.copies[b.self.ID]; state.After != cursors || state.Notices == nil || state.Notices.Last.IsZero() {
		t.Fatal("the notices did not keep separate progress")
	}
	copyOne(false)
}

func TestCopyOnlyNoticesDue(t *testing.T) {
	n := caseNode(t)
	syntheticLiveContact(n, "a")
	now := n.clock.Now()
	copy := &copyFrom{Region: "/0", Notices: &copyProgress{}}
	copy.Waits.Next = now.Add(time.Hour)
	n.copies["a"] = copy
	n.heldBack = n.covers.Held
	if c, notices := n.nextCopyLong(now); c == nil || !notices {
		t.Fatal("notices waited with no ordinary records due")
	}
	copy.Notices.Waits.Next = now.Add(time.Hour)
	if c, _ := n.nextCopyLong(now); c != nil {
		t.Fatal("both waits are in the future")
	}
	copy.Waits.Next = now
	n.sinceNotices = 9
	if c, notices := n.nextCopyLong(now); c == nil || notices {
		t.Fatal("no notices due on the tenth turn")
	}
}

// A filtered copy cannot reuse an old cursor. A restart partway through
// the new copy should then continue with the next group of records.
func TestCopyGroupsAcrossRestart(t *testing.T) {
	cfg := config(t, 1)
	cfg.Final, cfg.Speed = true, 1
	a := quietly(t, cfg).goes()
	other := config(t, 2)
	other.Speed = cfg.Speed
	b := quietly(t, other).goes()
	a.meets(t, b)
	old := &copyFrom{Region: "/0"}
	old.Step, old.Whole = 2, true
	old.After[0] = "old cursor"
	a.copies[b.self.ID] = old
	one := func(want string) {
		t.Helper()
		b.forget()
		// The first answer leaves less than the reserve for another question.
		a.actCopy(withPurpose(t.Context(), purpose{load: newLoad(2 * copyReserve)}), "")
		queries := b.bodies("find")
		if len(queries) != 1 {
			t.Fatalf("got %d questions, want one for %s", len(queries), want)
		}
		q := queries[0]["record"].(obj)
		types := q["types"].([]any)
		if len(types) == 0 || types[0] != want || q["after"] == "old cursor" {
			t.Fatalf("types %v, after %v", types, q["after"])
		}
	}
	one("wwap.identity")
	if p := a.copies[b.self.ID]; !p.Filtered || p.Step != 1 || p.Whole {
		t.Fatal("first part did not finish")
	}
	if err := a.save(); err != nil {
		t.Fatal(err)
	}
	a.stop()
	a.server.close()
	a = quietly(t, cfg).goes()
	one("wwap.book")
	if p := a.copies[b.self.ID]; p.Step != 2 || p.Notices != nil || p.Whole {
		t.Fatal("did not resume after restart")
	}
}
