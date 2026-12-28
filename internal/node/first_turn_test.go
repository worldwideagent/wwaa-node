package node

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
)

// The node that a newcomer has just met gets its record before the lookup, and no second offer after it (MSH-036).
func TestFirstOfferGoesToTheOneItMet(t *testing.T) {
	t.Parallel()
	other, c := config(t, 2), config(t, 1)
	other.Final, c.Final = true, true
	n, _ := opened(t, other)
	offers := &arrivals{next: n.server.http.Handler, records: map[string]int{}}
	n.server.http.Handler = offers
	ended := make(chan struct{})
	go func() { defer close(ended); _ = n.Run() }()
	defer func() { n.stop(); <-ended }()
	c.Peers = []string{other.Listen}
	b := start(t, c)
	eventually(t, "its first publish", 20*time.Second, func() bool {
		return slices.ContainsFunc(events(b.log, "action"), func(e obj) bool { return number(e, "task") == mesh.TaskPublish && number(e, "live") > 0 })
	})
	b.kill()
	text := b.log.String()
	offer, look := strings.Index(text, `"ev":"first_offer"`), strings.Index(text, `"ev":"lookup"`)
	if offer < 0 || look < 0 || offer > look {
		t.Fatalf("first offer at %d, end of the lookup at %d", offer, look)
	}
	// The first revision, and the one with the region that it chose after the lookup. The counter of the node would not do:
	// it also has the offers that come in, and the other node may offer its own record at the same time.
	offers.mu.Lock()
	defer offers.mu.Unlock()
	if len(offers.regions) != 2 || offers.regions[0] != nil || offers.regions[1] != "/0" {
		t.Fatalf("the contact got node records with the regions %v", offers.regions)
	}
	for r, times := range offers.records {
		if times != 1 {
			t.Fatalf("the contact got the same revision %d times: %s", times, r)
		}
	}
}

// A contact that does not cover the key gets no first offer, because nobody would look for the record there.
func TestFirstOfferLeavesOutOtherRegions(t *testing.T) {
	n := caseNode(t)
	n.mu.Lock()
	defer n.mu.Unlock()
	k := newKey(mesh.ListKey{Kind: "topic", Value: "/example/demo"})
	inside := k.at.First(1)
	outside := inside.Neighbour(0)
	for id, region := range map[string]*mesh.Region{"covers": &inside, "elsewhere": &outside, "unknown": nil} {
		syntheticLiveContact(n, id)
		n.table.Get(id).Region = region
	}
	var got []string
	for _, p := range n.metLocked(k) {
		got = append(got, p.ID)
	}
	if slices.Sort(got); !slices.Equal(got, []string{"covers", "unknown"}) {
		t.Fatalf("the first offer goes to %v", got)
	}
}

// arrivals stands before the server of a node and counts each record that is offered to it.
type arrivals struct {
	next    http.Handler
	mu      sync.Mutex
	records map[string]int
	regions []any // of the node records, in the order in which they came
}

func (a *arrivals) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/mesh/put") {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var put struct{ Records []map[string]any }
		_ = json.Unmarshal(body, &put) // the server says what is wrong with it
		a.mu.Lock()
		for _, x := range put.Records {
			one, _ := json.Marshal(x)
			a.records[string(one)]++
			if x["type"] == "wwap.node" {
				a.regions = append(a.regions, x["region"])
			}
		}
		a.mu.Unlock()
	}
	a.next.ServeHTTP(w, r)
}

// An interrupted offer resumes once. If the peer returned the record
// in the meantime, it counts as a holder instead of getting it again.
func TestResumeFirstOffer(t *testing.T) {
	for _, held := range []bool{false, true} {
		r := &round{next: &mesh.Peer{ID: "peer"}, placing: (&mesh.Lookup{}).Placing(), holders: map[string]string{}}
		if held {
			r.holders["peer"] = "a"
		}
		p := r.nextOffer()
		if held && p != nil || !held && (p == nil || p.ID != "peer") {
			t.Fatalf("held %t, next peer %v", held, p)
		}
		if p := r.nextOffer(); p != nil {
			t.Fatalf("another offer to %s", p.ID)
		}
	}
}
