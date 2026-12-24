package wwap

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"
)

func sampleNodeObj(t *testing.T) map[string]any {
	t.Helper()
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	issuer := RawDigest([]byte("review-node-issuer"))
	sig := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 3309))
	return map[string]any{
		"type":       "wwap.node",
		"version":    int64(1),
		"issuer":     issuer,
		"mesh":       "wwapmesh-test",
		"revision":   "1",
		"at":         []any{map[string]any{"binding": "https", "address": "https://192.0.2.1:443", "pins": []any{}}},
		"region":     "0/1",
		"listed":     true,
		"roles":      []any{},
		"profiles":   []any{},
		"log_days":   int64(0),
		"place":      nil,
		"withdrawn":  false,
		"issued_at":  FormatInstant(now),
		"expires_at": FormatInstant(now.Add(SlotLife)),
		"signatures": []any{map[string]any{"suite": "ml-dsa-65", "key_id": KeyID("ml-dsa-65", []byte("k")), "value": sig}},
	}
}

func outsideCarriersVal(entries ...map[string]any) []any {
	out := make([]any, len(entries))
	for i, e := range entries {
		out[i] = e
	}
	return out
}

// TestReviewNodeCarrierValidation exercises the non-critical outside-carriers/1 extension on wwap.node.
func TestReviewNodeCarrierValidation(t *testing.T) {
	validKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	bep44 := map[string]any{"carrier": "bep44", "key": validKey}

	// Valid outside-carriers/1 extension with bep44 and unknown carrier name/URI passes base schema and CheckRecord.
	good := sampleNodeObj(t)
	good["extensions"] = map[string]any{
		ExtOutsideCarriers: outsideCarriersVal(
			bep44,
			map[string]any{"carrier": "other-carrier", "key": strings.Repeat("k", 256)},
			map[string]any{"carrier": "urn:example:carrier", "key": "opaque-key"},
		),
	}
	if _, err := ValidateDef("wwap.node", good); err != nil {
		t.Fatalf("base schema rejected wwap.node with outside-carriers/1 extension: %v", err)
	}
	if _, err := CheckRecord(good, "wwap.node"); err != nil {
		t.Fatalf("valid outside-carriers/1 extension rejected: %v", err)
	}

	// Top-level carrier member is refused by the base schema.
	topLevel := sampleNodeObj(t)
	topLevel["carrier"] = validKey
	if _, err := CheckRecord(topLevel, "wwap.node"); CodeOf(err) != Malformed {
		t.Fatalf("top-level carrier member: got %v (%s), want %s", err, CodeOf(err), Malformed)
	}

	// Bad outside-carriers/1 values must fail Malformed.
	badValues := map[string]any{
		"nil":            nil,
		"string":         validKey,
		"empty list":     []any{},
		"too many (5)":   outsideCarriersVal(map[string]any{"carrier": "a", "key": "1"}, map[string]any{"carrier": "b", "key": "1"}, map[string]any{"carrier": "c", "key": "1"}, map[string]any{"carrier": "d", "key": "1"}, map[string]any{"carrier": "e", "key": "1"}),
		"unsorted":       outsideCarriersVal(map[string]any{"carrier": "z", "key": "1"}, bep44),
		"duplicate":      outsideCarriersVal(bep44, bep44),
		"extra field":    outsideCarriersVal(map[string]any{"carrier": "bep44", "key": validKey, "extra": true}),
		"bad carrier":    outsideCarriersVal(map[string]any{"carrier": "BAD NAME", "key": "1"}),
		"empty key":      outsideCarriersVal(map[string]any{"carrier": "other", "key": ""}),
		"key > 256":      outsideCarriersVal(map[string]any{"carrier": "other", "key": strings.Repeat("k", 257)}),
		"bep44 bad bits": outsideCarriersVal(map[string]any{"carrier": "bep44", "key": validKey[:42] + "B"}),
		"bep44 padded":   outsideCarriersVal(map[string]any{"carrier": "bep44", "key": validKey + "="}),
		"bep44 short":    outsideCarriersVal(map[string]any{"carrier": "bep44", "key": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 31))}),
	}
	for name, val := range badValues {
		rec := sampleNodeObj(t)
		rec["extensions"] = map[string]any{ExtOutsideCarriers: val}
		if _, err := CheckRecord(rec, "wwap.node"); CodeOf(err) != Malformed {
			t.Fatalf("%s: got %v (%s), want %s", name, err, CodeOf(err), Malformed)
		}
	}

	// outside-carriers/1 must never be critical.
	crit := sampleNodeObj(t)
	crit["extensions"] = map[string]any{ExtOutsideCarriers: outsideCarriersVal(bep44)}
	crit["critical_extensions"] = []any{ExtOutsideCarriers}
	if _, err := CheckRecord(crit, "wwap.node"); CodeOf(err) != Malformed {
		t.Fatalf("critical outside-carriers/1: got %v (%s), want %s", err, CodeOf(err), Malformed)
	}

	// Withdrawal without outside-carriers/1 is valid.
	wd := maps.Clone(sampleNodeObj(t))
	wd["withdrawn"] = true
	wd["at"] = []any{}
	wd["region"] = nil
	wd["listed"] = true
	if _, err := CheckRecord(wd, "wwap.node"); err != nil {
		t.Fatalf("valid withdrawal without outside-carriers/1 rejected: %v", err)
	}

	// Withdrawal with outside-carriers/1 MUST fail with BindingMismatch.
	wdBad := maps.Clone(wd)
	wdBad["extensions"] = map[string]any{ExtOutsideCarriers: outsideCarriersVal(bep44)}
	if _, err := CheckRecord(wdBad, "wwap.node"); CodeOf(err) != BindingMismatch {
		t.Fatalf("withdrawal with outside-carriers/1: got %v (%s), want %s", err, CodeOf(err), BindingMismatch)
	}
}

// TestReview3CarrierExtensionPassesBaseSchema verifies mesh.schema.json has no top-level
// carrier member in wwap.node and validates a record with extensions["outside-carriers/1"].
func TestReview3CarrierExtensionPassesBaseSchema(t *testing.T) {
	b, err := dataFS.ReadFile("data/schemas/mesh.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	props := doc["$defs"].(map[string]any)["wwap.node"].(map[string]any)["properties"].(map[string]any)
	if _, exists := props["carrier"]; exists {
		t.Fatal("mesh.schema.json still defines top-level carrier member in wwap.node")
	}
	rec := sampleNodeObj(t)
	rec["extensions"] = map[string]any{
		ExtOutsideCarriers: outsideCarriersVal(map[string]any{
			"carrier": "bep44",
			"key":     base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)),
		}),
	}
	f, err := ValidateDef("wwap.node", rec)
	if err != nil {
		t.Fatalf("base schema refused record with outside-carriers/1 extension: %v", err)
	}
	if err := f.check(); err != nil {
		t.Fatalf("base schema checks failed for record with outside-carriers/1 extension: %v", err)
	}
}
