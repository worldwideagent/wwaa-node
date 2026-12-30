package node

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestPrivateChoiceAcrossReopen(t *testing.T) {
	issuer, _ := opened(t, config(t, 1))
	cfg := config(t, 2)
	desk, _ := opened(t, cfg)
	listing, err := issuer.self.Slot(issuer.listing("beam", "/ops/beams", "Storage rack"), issuer.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	body, err := wwap.Canonical(obj{"record": listing.Obj, "evidence": issuer.self.EvidenceSnapshot()})
	if err != nil {
		t.Fatal(err)
	}
	put := func(want string) {
		t.Helper()
		result, err := desk.PutBytes(body)
		if err != nil || len(result) != 1 {
			t.Fatalf("put %v: %v", result, err)
		}
		got := result[0].(obj)
		if got["status"] != want || want == "refused" && got["code"] != wwap.NotWanted {
			t.Fatalf("put %v, wanted %s", got, want)
		}
	}
	get := func(want string) {
		t.Helper()
		alg, hex, _ := strings.Cut(listing.Digest(), ":")
		req := httptest.NewRequest(http.MethodGet, "/wwap/v1/mesh/objects/"+alg+"/"+hex, nil)
		req.SetPathValue("algorithm", alg)
		req.SetPathValue("hex", hex)
		req.RemoteAddr = "192.0.2.16:12345"
		w := httptest.NewRecorder()
		desk.server.get(w, req)
		if w.Code == http.StatusOK || !strings.Contains(w.Body.String(), want) || strings.Contains(w.Body.String(), "Storage rack") {
			t.Errorf("get got HTTP %d, want %s", w.Code, want)
		}
	}
	put("kept")
	policy := mesh.Choices{Local: map[mesh.RefusalSubject]mesh.Decision{
		{Issuer: issuer.self.ID, ListingID: "beam"}: {Refuse: true},
	}}
	if err := desk.hold.ApplyChoices(policy, desk.clock.Now()); err != nil {
		t.Fatal(err)
	}
	get(wwap.NotWanted)
	if err := desk.save(); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(desk.file())
	if err != nil || bytes.Contains(saved, []byte("Storage rack")) {
		t.Fatal("unexpected contents in node state", err)
	}
	desk.Close()
	desk, _ = opened(t, cfg)
	get(wwap.NotWanted)
	put("refused")
	if err := desk.hold.ApplyChoices(mesh.Choices{}, desk.clock.Now()); err != nil {
		t.Fatal(err)
	}
	get(wwap.NotHeld)
	put("kept")
}
