package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

func main() {
	code, err := run(os.Args[1:], os.Stdin, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "corevectors:", err)
		os.Exit(2)
	}
	os.Exit(code)
}

var draftGroups = map[string]func(env, M) any{}

func run(args []string, in io.Reader, out io.Writer) (int, error) {
	draft := len(args) > 0 && args[0] == "-draft"
	if draft {
		args = args[1:]
	}
	if len(args) == 1 && args[0] == "-stdin" {
		return 0, answerEdition(in, out, draft)
	}
	if len(args) == 0 || len(args) > 3 || args[0] == "-stdin" {
		return 0, fmt.Errorf("usage: corevectors [-draft] (-stdin | ROOT [FILTER [v]])")
	}
	filter := ""
	if len(args) > 1 {
		filter = args[1]
	}
	files, err := filepath.Glob(filepath.Join(args[0], "*", "*.json"))
	if err != nil {
		return 0, err
	}
	passed, failed, unsupported := 0, 0, 0
	for _, file := range files {
		name := filepath.Base(filepath.Dir(file)) + "/" + strings.TrimSuffix(filepath.Base(file), ".json")
		if !strings.Contains(name, filter) {
			continue
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return 0, err
		}
		group, err := w.ParseStrictDepth(b, 300)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", file, err)
		}
		results, err := evaluate(name, group, false, draft)
		if err != nil {
			return 0, err
		}
		good := 0
		for _, r := range results {
			switch {
			case !r.supported:
				unsupported++
			case w.Equal(r.got, r.want):
				good++
				if len(args) == 3 {
					fmt.Fprintln(out, "   ok", r.id)
				}
			default:
				failed++
				got, _ := w.Canonical(r.got)
				want, _ := w.Canonical(r.want)
				fmt.Fprintf(out, "   FAIL %s\n      got  %.900s\n      want %.900s\n", r.id, got, want)
			}
		}
		passed += good
		fmt.Fprintf(out, "%-24s %d of %d\n", name, good, len(results))
	}
	if passed+failed+unsupported == 0 {
		return 0, fmt.Errorf("no vectors selected under %q for %q", args[0], filter)
	}
	fmt.Fprintf(out, "pass %d, fail %d, unsupported %d\n", passed, failed, unsupported)
	if failed+unsupported != 0 {
		return 1, nil
	}
	return 0, nil
}

// answer leaves absent groups for the external scorer to count as unsupported.
// A failure inside a known handler is an answer, so it cannot become an omission.
func answer(in io.Reader, out io.Writer) error { return answerEdition(in, out, false) }
func answerEdition(in io.Reader, out io.Writer, draft bool) error {
	b, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	value, err := w.ParseStrictDepth(b, 301)
	if err != nil {
		return err
	}
	input, ok := value.(M)
	if !ok || len(input) == 0 {
		return fmt.Errorf("expected one or more exported groups")
	}
	output := M{}
	for name, group := range input {
		results, err := evaluate(name, group, true, draft)
		if err != nil {
			return err
		}
		answers := M{}
		for _, r := range results {
			if r.supported {
				answers[r.id] = r.got
			}
		}
		if len(answers) > 0 {
			output[name] = answers
		}
	}
	return json.NewEncoder(out).Encode(output)
}

type caseResult struct {
	id        string
	got, want any
	supported bool
}

func evaluate(name string, value any, blind, draft bool) ([]caseResult, error) {
	d, _ := value.(M)
	cases, _ := d["cases"].([]any)
	if name == "" || len(cases) == 0 {
		return nil, fmt.Errorf("%q: expected a named group with cases", name)
	}
	recs, _ := d["records"].(M)
	f := groups[name]
	if draft && draftGroups[name] != nil {
		f = draftGroups[name]
	}
	seen := map[string]bool{}
	var results []caseResult
	for _, item := range cases {
		c, _ := item.(M)
		id := s(c["id"])
		if id == "" || seen[id] {
			return nil, fmt.Errorf("%s: missing or duplicate case ID %q", name, id)
		}
		seen[id] = true
		want, err := takeExpected(c, blind)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", name, id, err)
		}
		r := caseResult{id: id, want: want, supported: f != nil}
		if r.supported {
			r.got = attempt(f, env{recs}, c)
		}
		results = append(results, r)
	}
	return results, nil
}

// Remove the answer before dispatch in file mode. In stdin mode the caller
// must already have stripped it. Nested records remain unchanged.
func takeExpected(c M, blind bool) (any, error) {
	if raw, ok := c["steps"]; ok {
		steps, _ := raw.([]any)
		if _, hasAnswer := c["expect"]; hasAnswer || len(steps) == 0 {
			return nil, fmt.Errorf("expected nonempty steps with no case-level answer")
		}
		var answers []any
		for _, step := range steps {
			st, ok := step.(M)
			if !ok {
				return nil, fmt.Errorf("expected a step object")
			}
			v, err := takeAnswer(st, blind)
			if err != nil {
				return nil, err
			}
			answers = append(answers, v)
		}
		return answers, nil
	}
	return takeAnswer(c, blind)
}

func takeAnswer(obj M, blind bool) (any, error) {
	v, present := obj["expect"]
	if blind && present {
		return nil, fmt.Errorf("stdin must not contain expect")
	}
	if !blind && !present {
		return nil, fmt.Errorf("missing expect")
	}
	delete(obj, "expect")
	return v, nil
}
