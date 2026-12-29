package node

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const labPolicy = "No discretionary refusals. No refusal lists."

// A temporary identity can sign both the node record and a policy listing.
func labDirectory(t *testing.T) *Node {
	t.Helper()
	cfg := config(t, 1)
	cfg.Final = true // Start without a region, as in the signed node record below.
	cfg.Mesh = base64.RawURLEncoding.EncodeToString(random(16))
	cfg.Seed, cfg.Speed = random(32), 1
	cfg.Out = io.Discard
	n, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		n.stop()
		n.server.close()
		if err := n.hold.Close(); err != nil {
			t.Error(err)
		}
	})
	n.hold.Directory = true
	n.stated = n.listen
	node := obj{"type": "wwap.node", "mesh": cfg.Mesh, "at": n.ownLocators(), "region": nil,
		"listed": true, "roles": []any{"directory"}, "profiles": []any{"wwap:directory/1"},
		"log_days": int64(0), "place": nil, "withdrawn": false}
	policy := n.listing("policy", "/lab/policy", "Directory policy")
	policy["summary"] = labPolicy
	for _, record := range []obj{node, policy} {
		r, err := n.self.Slot(record, n.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := n.keepOwn(r, true); err != nil {
			t.Fatal(err)
		}
	}
	return n
}

// MSH-002, MSH-040 and MSH-041. Even with no ordinary region a directory
// covers listings. That promise must not extend to a mixed question.
func TestDirectoryByIssuer(t *testing.T) {
	n := labDirectory(t)
	key := mesh.OfKey(mesh.KeyOf("id", n.self.ID)).String()
	for _, c := range []struct {
		name   string
		types  []any
		filter bool
		covers bool
		want   int
	}{
		{"listings", []any{"wwap.listing"}, false, true, 1},
		{"filtered", []any{}, true, true, 1},
		{"mixed", []any{"wwap.listing", "wwap.node"}, false, false, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			q := obj{"type": "wwap.find", "version": int64(1), "issuer": nil, "audience": nil,
				"mesh": n.cfg.Mesh, "region": key, "types": c.types, "after": nil, "limit": int64(8),
				"bytes": int64(65536), "wait": int64(0), "sign": false, "nonce": hexRandom(8), "issued_at": wwap.FormatInstant(n.clock.Now())}
			if c.filter {
				q["extensions"] = obj{"filter/1": obj{"issuers": []any{n.self.ID}}}
				q["critical_extensions"] = []any{"filter/1"}
			}
			status, response := postFind(t, n.server, obj{"record": q, "evidence": emptyEvidence()})
			if status != http.StatusOK {
				t.Fatalf("find: %d %v", status, response)
			}
			reply := response["record"].(obj)
			records := response["with"].([]any)
			if reply["region"] != nil || reply["covers"] != c.covers || len(records) != c.want {
				t.Fatalf("region %v, covers %v, %d records", reply["region"], reply["covers"], len(records))
			}
			if c.covers {
				policy := records[0].(obj)
				if policy["issuer"] != n.self.ID || policy["listing_id"] != "policy" || policy["summary"] != labPolicy {
					t.Fatal("missing directory policy")
				}
			}
		})
	}
}

// TestDirectoryListener prints one card, serves the ordinary mesh endpoints
// on loopback until stdin closes, and discards this lab identity and store.
func TestDirectoryListener(t *testing.T) {
	if os.Getenv("WWAA_TEST_DIRECTORY") != "1" {
		t.Skip("requires a local client")
	}
	n := labDirectory(t)
	if err := n.server.listen(n.cfg.Listen); err != nil {
		t.Fatal(err)
	}
	card, err := n.Card()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(os.Stdout, string(card)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}
