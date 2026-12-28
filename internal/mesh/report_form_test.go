package mesh

import (
	"strings"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestPrivateReportForm(t *testing.T) {
	id := "Hq7sT2vN4xZ8bK1mW5cR9y"
	r := map[string]any{"report_id": id, "about": map[string]any{"object": wwap.RawDigest([]byte("a file"))}, "class": "fraud", "reason": "An incorrect description", "reply_to": nil}
	for _, name := range []string{"fraud", "objection", "urn:example:label"} {
		r["class"] = name
		if err := CheckBody("report", r); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a-new-class", "1:abc", "uri name"} {
		r["class"] = name
		if err := CheckBody("report", r); wwap.CodeOf(err) != wwap.Malformed {
			t.Fatalf("%q: %v", name, err)
		}
	}
	r["class"] = "fraud"
	r["reason"] = strings.Repeat("x", 2000)
	if err := CheckBody("report", r); err != nil {
		t.Fatal(err)
	}
	r["reason"] = "statement"
	r["file"] = "not allowed"
	if err := CheckBody("report", r); wwap.CodeOf(err) != wwap.Malformed {
		t.Fatal(err)
	}
	reply := map[string]any{"report_id": id, "state": "received", "at": "2026-12-22T00:00:00Z", "text": nil}
	if err := CheckReportReply(id, reply); err != nil {
		t.Fatal(err)
	}
	if err := CheckReportReply(id+"x", reply); wwap.CodeOf(err) != wwap.BindingMismatch {
		t.Fatal(err)
	}
	reply["state"] = "pending"
	if err := CheckReportReply(id, reply); wwap.CodeOf(err) != wwap.Malformed {
		t.Fatal(err)
	}
}
