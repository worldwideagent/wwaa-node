package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnswerExport(t *testing.T) {
	input := `{
		"core/conversions":{"cases":[{"id":"one","amount":"25","exponent":1,"target_exponent":3}]},
		"trade/reservations":{"cases":[{"id":"two","steps":[
			{"do":"decided","result":"committed"},{"do":"decided","result":"committed"}
		]}]},
		"other/group":{"cases":[{"id":"unused"}]}
	}`
	var out bytes.Buffer
	code, err := run([]string{"-stdin"}, strings.NewReader(input), &out)
	if code != 0 || err != nil {
		t.Fatalf("exit %d: %v", code, err)
	}
	// Only supported groups, actual JSON values, and one result per step.
	const want = `{"core/conversions":{"one":"2500"},"trade/reservations":{"two":[{"answers":{},"state":"reduced"},{"answers":{},"state":"reduced"}]}}`
	if strings.TrimSpace(out.String()) != want {
		t.Fatalf("answers: %s", out.String())
	}
}

func TestNoAnswerLeaks(t *testing.T) {
	for _, input := range []string{
		`{}`, `[]`, `{"core/forms":{"cases":[]}}`,
		`{"core/forms":{"cases":[{"id":"x","expect":null}]}}`,
		`{"core/forms":{"cases":[{"id":"x","steps":[{"expect":1}]}]}}`,
		`{"core/forms":{"cases":[{"id":"x"},{"id":"x"}]}}`,
	} {
		var out bytes.Buffer
		if err := answer(strings.NewReader(input), &out); err == nil || out.Len() > 0 {
			t.Fatalf("unexpected output for %s: %q, %v", input, out.String(), err)
		}
	}
}

func TestHandlerFailureIsNotAnOmission(t *testing.T) {
	var out bytes.Buffer
	input := `{"core/conversions":{"cases":[{"id":"missing-exponent"}]}}`
	err := answer(strings.NewReader(input), &out)
	var got map[string]map[string]M
	if err != nil || json.Unmarshal(out.Bytes(), &got) != nil || got["core/conversions"]["missing-exponent"]["panic"] == nil {
		t.Fatalf("missing failure: %v, %s", err, out.String())
	}
}

func TestLocalVectors(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "core")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(file, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, file+".json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	write("conversions", `{"cases":[
		{"id":"ok","amount":"25","exponent":1,"target_exponent":3,"expect":"2500"},
		{"id":"bad","amount":"25","exponent":1,"target_exponent":3,"expect":2500}
	]}`)
	write("unknown", `{"cases":[{"id":"unsupported","expect":null}]}`)
	code, err := run([]string{root, "core/"}, nil, &out)
	if err != nil || code != 1 || !strings.Contains(out.String(), "pass 1, fail 1, unsupported 1") {
		t.Fatalf("exit %d: %v, %s", code, err, out.String())
	}
	write("broken", `{`)
	write("incomplete", `{"cases":[{"id":"no-answer"}]}`)
	for _, filter := range []string{"broken", "not-found", "incomplete"} {
		if _, err := run([]string{root, filter}, nil, &out); err == nil {
			t.Fatalf("expected input error for %q", filter)
		}
	}
}
