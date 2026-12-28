package mesh

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func labelFields(v Advisory) obj {
	return obj{"target": v.Target, "name": v.Name, "effect": v.Effect}
}

func orderedLabels[V any](values map[Advisory]V) []Advisory {
	return slices.SortedFunc(maps.Keys(values), func(x, y Advisory) int {
		return cmp.Or(cmp.Compare(x.Target, y.Target), cmp.Compare(x.Name, y.Name), cmp.Compare(x.Effect, y.Effect))
	})
}

func advisoryState(s AdvisoryStatus, shown []obj, step obj) obj {
	effects, kept, told := []obj{}, []obj{}, []obj{}
	for _, label := range orderedLabels(s.Effects) {
		m := labelFields(label)
		m["since"] = wwap.FormatInstant(s.Effects[label])
		effects = append(effects, m)
	}
	for _, n := range s.Kept {
		m := labelFields(n.Advisory)
		m["issuer"] = n.Issuer
		kept = append(kept, m)
	}
	for _, issuer := range slices.Sorted(maps.Keys(s.Dropped)) {
		told = append(told, obj{"about": "limit", "issuer": issuer, "dropped": s.Dropped[issuer]})
	}
	for _, label := range orderedLabels(s.Blocked) {
		m := labelFields(label)
		m["about"], m["issuers"] = "no-effect", s.Blocked[label]
		told = append(told, m)
	}
	if step["do"] == "kept-of" {
		names := map[string]bool{}
		for _, m := range s.Kept {
			if m.Issuer == step["issuer"] {
				names[m.Name] = true
			}
		}
		which := slices.DeleteFunc(texts(step["names"]), func(k string) bool { return !names[k] })
		return obj{"effects": effects, "kept": len(names), "told": told, "of_these": which}
	}
	return obj{"effects": effects, "kept": kept, "shown": shown, "suites": s.Suites, "told": told}
}

func policyAdvisories(t *testing.T, _ *holdFile, c obj) any {
	if notice, ok := c["notice"].(obj); ok {
		_, fits, err := AdvisoryFrom(notice)
		if err != nil {
			return accepted(err)
		}
		return obj{"fits": fits}
	}
	suites := texts(c["suites"])
	if suites == nil {
		suites = []string{"ml-dsa-65", "slh-dsa-shake-128s"}
	}
	a := NewAdvisories(suites)
	shown := []obj{}
	for i, x := range c["steps"].([]any) {
		step := x.(obj)
		get := func(key string) string { s, _ := step[key].(string); return s }
		now := instantOf(t, step["at"])
		issuer := get("issuer")
		got := accepted(nil)
		switch step["do"] {
		case "follow":
			a.Follow(issuer, get("feed"), now)
		case "leave":
			a.Leave(issuer, now)
		case "keep":
			a.Keep(get("target"), get("name"), now)
		case "choose":
			a.Choose(int(step["number"].(int64)), now)
		case "delegation-ends":
			a.EndDelegation(issuer, get("delegation"), instantOf(t, step["effective_at"]), now)
		case "advisory-arrives":
			n, err := a.Receive(step["notice"].(obj), get("by"), get("feed"), now)
			got = accepted(err)
			if n != nil {
				m := labelFields(n.Advisory)
				m["issuer"], m["reason"], m["issued_at"] = n.Issuer, n.Reason, wwap.FormatInstant(n.IssuedAt)
				shown = append(shown, m)
			}
		case "many-arrive":
			m := maps.Clone(step["notice"].(obj))
			v := maps.Clone(m["extensions"].(obj)[advisoryExtension].(obj))
			m["extensions"] = obj{advisoryExtension: v}
			for j := range step["count"].(int64) {
				at := now.Add(time.Duration(j) * time.Second)
				v["name"] = fmt.Sprintf("w%04d", j)
				data, err := wwap.Canonical(v)
				if err != nil {
					t.Fatal(err)
				}
				m["issued_at"], m["subject"] = wwap.FormatInstant(at), wwap.RawDigest(data)
				if _, err := a.Receive(m, "", get("feed"), at); err != nil {
					t.Fatal(err)
				}
			}
		case "state", "kept-of":
			got = advisoryState(a.Status(now), shown, step)
		default:
			t.Fatalf("unknown advisory step %v", step["do"])
		}
		t.Logf("step %d %s", i, step["do"])
		holdCompare(t, step["expect"], got)
	}
	return nil
}
