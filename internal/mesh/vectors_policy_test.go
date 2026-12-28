package mesh

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The original edition shipped with the node predates these groups. Run
// them when comparing against a newer directory of published Mesh inputs.
func TestVectorsPolicy(t *testing.T) {
	for _, g := range []struct {
		name string
		run  func(*testing.T, *holdFile, obj) any
	}{
		{"refusal-lists", policyFile},
		{"refusals", policySteps},
		{"followed-lists", policySteps},
	} {
		t.Run(g.name, func(t *testing.T) {
			if _, err := os.Stat(filepath.Join("..", "..", "spec", "vectors", "mesh", g.name+".json")); os.IsNotExist(err) {
				t.Skip("absent from this edition")
			}
			file := readVectors(t, g.name)
			for _, c := range file.Cases {
				t.Run(c["id"].(string), func(t *testing.T) {
					holdCompare(t, c["expect"], g.run(t, file, c))
				})
			}
		})
	}
}

func policyFile(t *testing.T, _ *holdFile, c obj) any {
	listing, _ := c["listing"].(obj)
	entries, err := ReadRefusalList(listing, []byte(c["file"].(string)))
	if err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	return obj{"entries": len(entries)}
}

func policySteps(t *testing.T, _ *holdFile, c obj) any {
	h := openWide(t)
	operator := Choices{Local: map[RefusalSubject]Decision{}, Files: map[string][]string{}}
	signers, only := c["signers"].([]any)
	for _, id := range signers {
		know(t, h, id.(string), 0)
	}
	apply := func(now time.Time) any {
		if err := h.ApplyChoices(operator, now); err != nil {
			t.Fatal(err)
		}
		return obj{"accepted": true}
	}
	result := func(r Result) obj { m := r.JSON(); delete(m, "name"); return m }
	apply(testStart)
	for i, x := range c["steps"].([]any) {
		step := x.(obj)
		now := testStart
		if step["at"] != nil {
			now = instantOf(t, step["at"])
		}
		h.Expire(now)
		var got any
		switch step["do"] {
		case "new-revision":
			var lines [][]byte
			for _, v := range step["entries"].([]any) {
				raw, err := wwap.Canonical(v)
				if err != nil {
					t.Fatal(err)
				}
				lines = append(lines, append(raw, '\n'))
			}
			slices.SortFunc(lines, bytes.Compare)
			var classes []string
			if step["classes"] != nil {
				classes = texts(step["classes"])
			}
			impact, err := h.ReviewList(step["listing"].(obj), bytes.Join(lines, nil), classes, step["agreed"] == true, now)
			if err != nil {
				t.Fatal(err)
			}
			got = obj{"would_refuse": impact.WouldRefuse, "asks_the_operator": impact.Ask}
		case "leave-list":
			got = accepted(h.LeaveList(ListName{step["issuer"].(string), step["listing_id"].(string)}, now))
		case "offered-many":
			// Preload the listed records without extra evidence records. The
			// denominator in this group is the exact number supplied.
			for j := range step["count"].(int64) {
				m := maps.Clone(step["record"].(obj))
				m["listing_id"] = fmt.Sprintf("offer-%d", j)
				r, err := wwap.CheckRecord(m, "wwap.listing")
				if err != nil {
					t.Fatal(err)
				}
				raw, err := wwap.Canonical(m)
				if err != nil {
					t.Fatal(err)
				}
				it := h.newItem(r, raw, "", now)
				it.Right = wwap.Forever
				if err := h.commit(&change{Add: it}, raw, false); err != nil {
					t.Fatal(err)
				}
			}
			got = obj{"accepted": true}
		case "offered":
			r := signedBy(step["record"].(obj), step["by"])
			if id := signerIn(r); !only && id != "" && !h.knows(id) {
				know(t, h, id, 0)
			}
			got = result(h.Offer(Put{Records: []obj{r}, Evidence: newEvidence()}, "192.0.0.0/16", now)[0])
		case "asked":
			q, err := wwap.CheckRecord(step["question"], "wwap.find")
			if err != nil {
				t.Fatal(err)
			}
			if audience := q.Str("audience"); audience != "" {
				h.self = audience
			}
			found, with, _, err := h.Find(q, q.Str("issuer"), nil, true, now)
			if err != nil {
				t.Fatal(err)
			}
			m := obj{"items": namesOf(found), "with": len(with), "more": found["more"], "covers": found["covers"]}
			if ext, ok := found["extensions"].(obj); ok {
				m[wwap.ExtLeftOut] = ext[wwap.ExtLeftOut]
			}
			got = m
		case "refuse", "keep-by-choice", "refusal-ends":
			key := refusalSubject(step["about"].(obj))
			if step["do"] == "refusal-ends" {
				delete(operator.Local, key)
			} else {
				reason, _ := step["reason"].(string)
				d := Decision{Refuse: step["do"] == "refuse", Reason: reason}
				if step["until"] != nil {
					d.Until = instantOf(t, step["until"])
				}
				operator.Local[key] = d
			}
			got = apply(now)
		case "agrees-to-keep":
			for _, part := range step["pieces"].([]any) {
				k := part.(string)
				operator.Files[k] = append(operator.Files[k], step["file"].(string))
			}
			got = apply(now)
		case "offered-object":
			// This group supplies the names of checked pieces, with no bytes.
			got = result(h.keepCheckedObject(step["name"].(string), []byte{0}, "192.0.0.0/16", now))
		case "get-object":
			_, err := h.GetAt(step["name"].(string), now)
			got = accepted(err)
		default:
			t.Fatalf("unrecognized step %v", step["do"])
		}
		t.Logf("step %d %s", i, step["do"])
		holdCompare(t, step["expect"], got)
	}
	return nil
}
