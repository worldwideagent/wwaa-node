package main

import (
	"strings"
	"testing"
)

func TestMemoryLateDelegationAfterOverflow(t *testing.T) {
	const now = "2027-03-01T00:00:00Z"
	grant := func(id, seq string) M {
		return M{"delegation_id": id, "identity_sequence": seq, "expires_at": "2027-03-02T00:00:00Z"}
	}
	use := func(id string) M {
		return M{"do": "use", "at": now, "delegation_id": id, "recent_seconds": int64(0), "spend": true}
	}
	// Crossing a decimal boundary must advance the sequence. A late
	// delegation kept from the older sequence remains subject to overflow.
	c := M{"room": int64(0), "steps": []any{
		M{"do": "receive", "at": now, "sequence": "9", "revocations": []any{
			M{"digest": "r", "identity_sequence": "9", "delegation_ids": []any{"a"}},
		}},
		M{"do": "receive", "at": now, "sequence": "10", "keeps": []any{"a"}},
		M{"do": "receive", "at": now, "delegations": []any{grant("a", "9"), grant("b", "10")}},
		use("a"), use("b"),
		M{"do": "lose", "at": now}, use("a"), use("b"),
	}}
	out := memories(env{}, c).([]any)
	if out[3].(M)["error"] != "NOT_AUTHORIZED" || out[4].(M)["report"] != "current" ||
		out[6].(M)["error"] != "NOT_AUTHORIZED" || out[7].(M)["error"] != "BUSY" {
		t.Fatalf("spending after rotation and loss: %v", out)
	}
}

func TestMemoryMalformedSteps(t *testing.T) {
	for field, st := range map[string]M{
		"sequence":       {"do": "receive", "sequence": "01"},
		"revocations":    {"do": "receive", "revocations": false},
		"recent_seconds": {"do": "use", "delegation_id": "a", "recent_seconds": int64(-1)},
		"unknown step":   {"do": "erase"},
	} {
		st["at"] = "2027-03-01T00:00:00Z"
		c := M{"room": int64(1), "steps": []any{st}}
		got, _ := attempt(groups["core/memories"], env{}, c).(M)
		if !strings.Contains(s(got["panic"]), field) {
			t.Errorf("%s: %v", field, got)
		}
	}
}

func TestMemoryAgeStartsWithTheQuestion(t *testing.T) {
	const start = "2027-03-01T00:00:00Z"
	const asked = "2027-03-01T00:01:00Z"
	use := func(at string) M {
		return M{"do": "use", "at": at, "delegation_id": "device", "recent_seconds": int64(30)}
	}
	c := M{"room": int64(1), "steps": []any{
		M{"do": "receive", "at": start, "sequence": "0", "delegations": []any{
			M{"delegation_id": "device", "identity_sequence": "0", "expires_at": "2027-03-02T00:00:00Z"},
		}},
		M{"do": "receive", "asked_at": asked, "at": "2027-03-01T00:01:19Z"},
		use("2027-03-01T00:01:30Z"),
		M{"do": "receive", "at": "2027-03-01T00:01:31Z", "sequence": "1", "keeps": []any{"device"}},
		use("2027-03-01T00:01:31Z"),
	}}
	out := memories(env{}, c).([]any)
	if out[2].(M)["report"] != "current" || out[4].(M)["report"] != "as-of" || out[4].(M)["time"] != asked {
		t.Fatalf("reply delay or unsolicited change refreshed the report: %v", out)
	}
}
