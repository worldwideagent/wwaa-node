package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalDecisions(t *testing.T) {
	a := makeNode(t, folder(t), "holder", strings.Repeat("9", 32), "")
	defer a.stop(t)
	listing, b := signedListing(t, mustStatus(t, a.dir)["id"].(string))
	file := filepath.Join(a.dir, "offer.json")
	if err := os.WriteFile(file, b, 0600); err != nil {
		t.Fatal(err)
	}
	id := listing.Str("issuer")
	name := listing.Digest()
	decide := func(args ...string) string {
		t.Helper()
		return mustCommand(t, append([]string{"decide", "-data", a.dir}, args...)...)
	}
	see := func(want int) {
		t.Helper()
		var rows []map[string]any
		if err := json.Unmarshal([]byte(decide("list")), &rows); err != nil || len(rows) != want {
			t.Fatalf("decisions %v, want %d: %v", rows, want, err)
		}
	}
	put := func(kept bool) {
		t.Helper()
		out, err := command(t, "", "put", "-data", a.dir, file)
		if kept != (err == nil) || !kept && !strings.Contains(out, "NOT_WANTED") {
			t.Fatalf("put %s: %v", out, err)
		}
	}
	listed := func(want bool) {
		t.Helper()
		result := mustCommand(t, "find", "-data", a.dir, "-topic", "/integration/test", "-json")
		var reply struct {
			Items []map[string]any
		}
		if err := json.Unmarshal([]byte(result), &reply); err != nil {
			t.Fatal(err)
		}
		if !want && len(reply.Items) != 0 || want && (len(reply.Items) != 1 ||
			reply.Items[0]["digest"] != name || reply.Items[0]["issuer"] != id ||
			reply.Items[0]["listing_id"] != "integration") {
			t.Fatalf("expected listing %v: %s", want, result)
		}
	}
	see(0)
	put(true)
	listed(true)
	a.start(t)
	decide("refuse", "issuer", id)
	listed(false)
	put(false)
	decide("keep", "listing", id, "integration")
	listed(false)
	put(true)
	decide("refuse", "object", name)
	put(false)
	see(3)
	a.stop(t)
	see(3)
	put(false)
	decide("end", "object", name)
	put(true)
	decide("end", "listing", id, "integration")
	listed(false)
	put(false)
	see(1)
	a.start(t)
	decide("end", "issuer", id)
	put(true)
	see(0)
	for _, args := range [][]string{{"remove", "issuer", id}, {"refuse", "issuer", "oops"}, {"refuse", "listing", id}, {"refuse", "listing", id, ""}, {"keep", "object", name, "extra"}, {"list", "object", name}} {
		if _, err := command(t, "", append([]string{"decide", "-data", a.dir}, args...)...); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	see(0)
}
