package mesh

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func privateReport(id, class string, about obj) obj {
	return obj{"report_id": id, "class": class, "about": about, "reason": "The item description needs checking.", "reply_to": nil}
}

func TestReportRoom(t *testing.T) {
	h := openWide(t)
	now := testStart
	raw := []byte("one piece")
	name, file := wwap.RawDigest(raw), nameFor("whole file")
	c := Choices{Files: map[string][]string{name: {file}}}
	if err := h.ApplyChoices(c, now); err != nil {
		t.Fatal(err)
	}
	wantResult(t, "piece", h.Offer(Put{Evidence: newEvidence(), Objects: [][]byte{raw}}, "g", now)[0], "kept", "")
	b := NewReports(h, nil)
	makeOne := func(i int) obj { return privateReport(fmt.Sprintf("report-%020d", i), "fraud", obj{"object": file}) }
	submit := func(i int, g string, want string, at time.Time) obj {
		t.Helper()
		body := makeOne(i)
		reply, err := b.Receive(body, g, at)
		if want == wwap.Busy {
			if wwap.CodeOf(err) != want || reply != nil {
				t.Fatal(reply, err)
			}
			return nil
		}
		if err != nil || reply["state"] != want || CheckReportReply(body["report_id"].(string), reply) != nil {
			t.Fatal(reply, err)
		}
		body["about"].(obj)["object"] = "changed"
		return reply
	}
	for i := range 256 {
		submit(i, fmt.Sprint(i/64), "received", now)
		if i == 63 {
			submit(999, "0", wwap.Busy, now)
		}
	}
	submit(999, "5", wwap.Busy, now)
	if reply := submit(0, "0", "received", now.Add(time.Second)); reply["at"] != wwap.FormatInstant(now) {
		t.Fatal(reply)
	}
	target := RefusalSubject{Object: file}
	rows := b.Pending(&target)
	if len(rows) != 256 || len(rows[0]) != 5 || rows[0]["about"].(obj)["object"] != file || !h.Has(name) {
		t.Fatal(len(rows))
	}
	rows[0]["about"].(obj)["object"] = "changed"
	bad := strings.Repeat("x", 1001)
	if err := b.Decide(target, Decision{Refuse: true}, &bad, now); err == nil || len(b.Pending(&target)) != 256 || !h.Has(name) {
		t.Fatal("applied invalid decision")
	}
	note := "Checked"
	then := now.Add(time.Hour)
	if err := b.Decide(target, Decision{}, &note, then); err != nil {
		t.Fatal(err)
	}
	note = "changed"
	if len(b.Pending(nil)) != 0 || len(b.answers) != 256 {
		t.Fatal("pending reports still held")
	}
	for i := range 256 {
		if reply := submit(i, "0", "kept", then.Add(30*day-time.Second)); reply["text"] != "Checked" || reply["at"] != wwap.FormatInstant(then) {
			t.Fatal(reply)
		}
	}
	altered := makeOne(0)
	altered["reason"] = "Different report"
	if _, err := b.Receive(altered, "5", then); wwap.CodeOf(err) != wwap.BindingMismatch {
		t.Fatal(err)
	}
	submit(0, "0", "received", then.Add(30*day))
	if len(b.answers) != 0 {
		t.Fatal("expired decisions not released")
	}
}

func TestReportReceiptClock(t *testing.T) {
	now := testStart.Add(time.Hour)
	for _, seconds := range []int{300, 301} {
		h := openTest(t, wwap.Policy{})
		h.SetRegion(&Region{})
		b := NewReports(h, nil)
		anna := newPerson(t, "supplier")
		listing := signWith(t, plainListing(anna.id, "pumps", "/ops/cryo", holdNode, testStart), anna.work)
		wantResult(t, "listing", putOne(h, listing, anna.evidence(true), now), "kept", "")
		key := RefusalSubject{Issuer: anna.id, ListingID: "pumps"}
		if err := h.ApplyChoices(Choices{Local: map[RefusalSubject]Decision{key: {Refuse: true, Reason: "child-abuse"}}}, now); err != nil {
			t.Fatal(err)
		}
		id := "objection-00000000000000000001"
		complaint := privateReport(id, "objection", obj{"object": digestOf(t, listing)})
		query := searchFor(t, "/0", []any{}, 1, now.Add(90*time.Second)).Obj
		query["issuer"], query["audience"], query["nonce"] = anna.id, holdNode, id
		q, err := wwap.CheckRecord(signWith(t, query, anna.work), "wwap.find")
		if err != nil {
			t.Fatal(err)
		}
		// Find accepts the identity checked by the caller. A mismatch must
		// not register the proof and a replay must not extend it.
		if _, _, _, err := h.Find(q, "", nil, true, now); err == nil {
			t.Fatal("identity mismatch accepted")
		}
		if r, err := b.Receive(complaint, "a", now); err != nil || r["state"] != "not-held" {
			t.Fatal(r, err)
		}
		if _, _, _, err := h.Find(q, anna.id, nil, true, now); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := h.Find(q, anna.id, nil, true, now.Add(time.Minute)); wwap.CodeOf(err) != wwap.NotCurrent {
			t.Fatal(err)
		}
		r, err := b.Receive(complaint, "a", now.Add(time.Duration(seconds)*time.Second))
		want := "received"
		if seconds > 300 {
			want = "not-held"
		}
		if err != nil || r["state"] != want {
			t.Fatal(r, err)
		}
		h.Expire(now.Add(7 * time.Minute))
		if len(h.reportTimes) != 0 {
			t.Fatal("kept expired proofs")
		}
	}
}
