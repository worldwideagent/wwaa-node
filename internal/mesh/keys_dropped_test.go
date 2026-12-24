package mesh

import (
	"slices"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestKeysDropped(t *testing.T) {
	listing := func(topics ...string) *wwap.Record {
		values := make([]any, len(topics))
		for i, topic := range topics {
			values[i] = topic
		}
		return member(t, obj{"type": "wwap.listing", "version": int64(1), "issuer": "issuer", "listing_id": "one", "topics": values})
	}
	earlier := listing("/ops/cryo/pumps", "/ops/heat")
	current := listing("/ops/cryo")
	want := []ListKey{{Kind: "topic", Value: "/ops/cryo/pumps"}, {Kind: "topic", Value: "/ops/heat"}}
	if got := KeysDropped(earlier, current); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := KeysDropped(earlier, earlier); len(got) != 0 {
		t.Fatalf("unchanged keys: %v", got)
	}
}
