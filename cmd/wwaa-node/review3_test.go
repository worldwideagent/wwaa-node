package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/node"
)

func TestReview3StatusTextReflectsCarrier(t *testing.T) {
	var out bytes.Buffer
	printStatus(&out, map[string]any{
		"state": "off", "reasons": []any{}, "id": "id", "region": "0/0", "delegation_ends": "never",
		"storage": map[string]any{}, "counters": map[string]any{}, "held": map[string]any{},
	})
	text := out.String()
	if strings.Contains(text, "outside carriers, and the ledger are unavailable") {
		t.Fatalf("status text still claims outside carriers are unavailable:\n%s", text)
	}
	if !strings.Contains(text, "outside carrier is optional") {
		t.Fatalf("status text does not describe optional outside carrier:\n%s", text)
	}
}

func TestNotes5InitCarrierConsentAndDefaultOff(t *testing.T) {
	root := folder(t)
	dirOff := filepath.Join(root, "off")
	var out, errOut bytes.Buffer
	if err := run([]string{"init", "-data", dirOff, "-listen", "127.0.0.1:0", "-yes"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("default init failed: %v\n%s", err, errOut.String())
	}
	cfgOff, err := node.LoadConfig(dirOff)
	if err != nil {
		t.Fatal(err)
	}
	if cfgOff.Carrier {
		t.Fatal("default init enabled carrier")
	}
	if strings.Contains(out.String(), "strangers in the outside network") {
		t.Fatalf("default init printed carrier notice:\n%s", out.String())
	}

	dirNo := filepath.Join(root, "no")
	out.Reset()
	errOut.Reset()
	if err := run([]string{"init", "-data", dirNo, "-listen", "127.0.0.1:0", "-carrier"}, strings.NewReader("no\n"), &out, &errOut); err == nil {
		t.Fatal("init -carrier succeeded without yes confirmation")
	}
	notice := out.String()
	if !strings.Contains(notice, "everybody who has the node record can follow the node to each new address") ||
		!strings.Contains(notice, "strangers in the outside network see the item") {
		t.Fatalf("init -carrier missing required privacy notice before confirmation:\n%s", notice)
	}

	dirOn := filepath.Join(root, "on")
	out.Reset()
	errOut.Reset()
	if err := run([]string{"init", "-data", dirOn, "-listen", "127.0.0.1:0", "-carrier"}, strings.NewReader("yes\n"), &out, &errOut); err != nil {
		t.Fatalf("init -carrier with yes failed: %v\n%s", err, errOut.String())
	}
	cfgOn, err := node.LoadConfig(dirOn)
	if err != nil {
		t.Fatal(err)
	}
	if !cfgOn.Carrier {
		t.Fatal("init -carrier did not persist carrier=true in config.json")
	}
}

func TestNotes6StatusCommandLine(t *testing.T) {
	dir := folder(t)
	var out, errOut bytes.Buffer
	if err := run([]string{"init", "-data", dir, "-listen", "127.0.0.1:0", "-yes"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("init failed: %v\n%s", err, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if err := run([]string{"status", "-data", dir}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("status failed: %v\n%s", err, errOut.String())
	}
	text := out.String()
	if strings.Contains(text, "outside carriers, and the ledger are unavailable") {
		t.Fatalf("status command still claims outside carriers are unavailable:\n%s", text)
	}
	want := "Local discovery and the ledger are unavailable; outside carrier is optional (off by default)."
	if !strings.Contains(text, want) {
		t.Fatalf("status command missing %q:\n%s", want, text)
	}
}
