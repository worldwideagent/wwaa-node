package mesh

import (
	"slices"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func advisoryNotice(t *testing.T, p *person, label Advisory, at, start time.Time, reason string) obj {
	t.Helper()
	value := obj{"name": label.Name, "target": label.Target, "effect": label.Effect}
	data, err := wwap.Canonical(value)
	if err != nil {
		t.Fatal(err)
	}
	m := notice(p.id, wwap.RawDigest(data), reason, at)
	m["extensions"] = obj{advisoryExtension: value}
	if !start.IsZero() {
		m["applies_from"] = wwap.FormatInstant(start)
	}
	return signWith(t, m, p.work)
}

func TestAdvisoryFeed(t *testing.T) {
	now := testStart
	p := newPerson(t, "editor")
	label := Advisory{"profile", "wwap:directory/1", "stop-feature"}
	m := advisoryNotice(t, p, label, now, now, "Please review.")
	a := NewAdvisories(nil)
	receive := func(source string) *AdvisoryNotice {
		t.Helper()
		shown, err := a.Receive(m, "d1", source, now)
		if err != nil {
			t.Fatal(err)
		}
		return shown
	}
	if receive("updates") != nil {
		t.Fatal("followed by default")
	}
	a.Follow(p.id, "updates", now)
	for _, feed := range []string{"", "other"} {
		if receive(feed) == nil || len(a.Status(now).Kept) > 0 {
			t.Fatal("proof from the wrong feed")
		}
	}
	shown := receive("updates")
	shown.Name = "changed"
	if !a.Status(now).Effects[label].Equal(now) {
		t.Fatal("lost the proved copy")
	}
	a.Follow(p.id, "replacement", now)
	if receive("updates") == nil || len(a.Status(now).Effects) > 0 {
		t.Fatal("counted the old feed")
	}
	receive("replacement")
	m = advisoryNotice(t, p, label, now, now, "Another reason.")
	receive("replacement")
	if len(a.Status(now).Effects) != 0 {
		t.Fatal("both positions at the same instant counted")
	}
	now = now.Add(time.Second)
	m = advisoryNotice(t, p, label, now, now, "Newer.")
	receive("replacement")
	if !a.Status(now).Effects[label].Equal(now) {
		t.Fatal("a later position did not end the tie")
	}
}

func TestAdvisoryTimeline(t *testing.T) {
	p := newPerson(t, "editor")
	suites := []string{"one", "two"}
	for _, order := range [][]string{{"one", "two"}, {"two", "one"}} {
		a := NewAdvisories(suites)
		a.Follow(p.id, "releases", testStart)
		when := testStart.Add(time.Hour)
		end := when.Add(time.Minute)
		for _, name := range order {
			m := advisoryNotice(t, p, Advisory{"suite", name, "retire-suite"}, testStart, when, "Check later")
			if _, err := a.Receive(m, name, "releases", testStart); err != nil {
				t.Fatal(err)
			}
		}
		a.EndDelegation(p.id, "two", end, testStart)
		s := a.Status(when)
		if len(s.Blocked) != 2 || len(s.Effects) != 0 || !slices.Equal(s.Suites, suites) {
			t.Fatal(s)
		}
		s = a.Status(end.Add(time.Hour))
		if len(s.Effects) != 1 || !s.Effects[Advisory{"suite", "one", "retire-suite"}].Equal(end) || !slices.Equal(s.Suites, []string{"two"}) {
			t.Fatal(s)
		}
	}
}

func TestAdvisoryDoesNotReturn(t *testing.T) {
	p := newPerson(t, "editor")
	label := Advisory{"program", "update", "warn"}
	now := testStart
	for _, delay := range []time.Duration{0, time.Hour} {
		a := NewAdvisories(nil)
		a.Follow(p.id, "notes", now)
		put := func(m obj, by string, at time.Time) {
			t.Helper()
			if _, err := a.Receive(m, by, "notes", at); err != nil {
				t.Fatal(err)
			}
		}
		old := advisoryNotice(t, p, label, now, now, "First")
		put(old, "", now)
		next := now.Add(delay)
		put(advisoryNotice(t, p, label, next, next, "Updated"), "d1", next)
		end := next.Add(time.Minute)
		a.EndDelegation(p.id, "d1", end, next)
		if st := a.Status(end); len(st.Kept) != 0 || len(st.Effects) != 0 {
			t.Fatal(st)
		}
		put(old, "", end)
		if st := a.Status(end); len(st.Kept) != 0 || len(st.Effects) != 0 {
			t.Fatal(st)
		}
		put(advisoryNotice(t, p, label, end, end, "Again"), "", end)
		if st := a.Status(end); !st.Effects[label].Equal(end) {
			t.Fatal(st)
		}
	}
}
