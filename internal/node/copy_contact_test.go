package node

import "testing"

// Task 6 can ask a contact while the copy under task 2 still waits.
func TestContactDuringCopyWait(t *testing.T) {
	a, b := overlappingPeers(t)
	b.Node.mu.Lock()
	b.choosing = false
	b.hold.SetRegion(b.table.Own())
	b.Node.mu.Unlock()
	copyNext := func() {
		ctx, _ := limitedTo(262144)
		a.actCopy(ctx, "")
	}
	copyNext()
	copyNext() // notices
	progress := a.copies[b.self.ID]
	if c, _ := a.nextCopyLong(a.clock.Now()); c != nil || progress == nil || !progress.Whole || progress.Notices == nil {
		t.Fatal("ordinary records and notices should both be waiting")
	}
	before, wait, notice := progress.After, progress.Waits, progress.Notices.Waits
	ask := func() {
		t.Helper()
		b.forget()
		ctx, load := limitedTo(65536)
		a.actNearLong(ctx)
		queries := b.bodies("find")
		t.Logf("contact check: %d finds, %s", len(queries), sized(load))
		if len(queries) != 1 {
			t.Fatalf("asked %d questions during an ordinary copy wait", len(queries))
		}
		q := queries[0]["record"].(obj)
		if q["after"] != before[0] || q["bytes"] != float64(0) || progress.After != before || progress.Notices.Waits != notice {
			t.Fatal("the question must ask for names at the saved position and leave both copies in place")
		}
	}
	ask()
	if progress.Waits != wait {
		t.Fatal("an unchanged answer moved the next copy")
	}
	record, err := b.signSlot(b.listing("later", "/lab/later", "later"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.keepOwn(record, true); err != nil {
		t.Fatal(err)
	}
	name := record.Digest()
	ask()
	if c, notices := a.nextCopyLong(a.clock.Now()); c == nil || c.ID != b.self.ID || notices {
		t.Fatalf("ordinary copy not due after the change, wait %+v", progress.Waits)
	}
	if a.has(name) {
		t.Fatal("a question for names cannot have copied the listing")
	}
	copyNext()
	if !a.has(name) {
		t.Fatal("new listing lost between contact answer and copy")
	}
}
