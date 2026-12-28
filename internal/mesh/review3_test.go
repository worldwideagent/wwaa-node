package mesh

import (
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestReview3TorLocatorDoesNotChangeRecordGroup(t *testing.T) {
	tor := map[string]any{"binding": "tor", "address": "https://pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"}
	for _, tc := range []struct {
		name string
		at   []any
		want string
	}{
		{"https name", []any{tor, map[string]any{"binding": "https", "address": "https://peer.example:443"}}, "https"},
		{"mailbox", []any{map[string]any{"binding": "mailbox", "address": "mailbox"}, tor}, "mailbox"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &wwap.Record{Obj: map[string]any{"at": tc.at}}
			if got := groupOfNode(r); got != tc.want {
				t.Fatalf("groupOfNode = %q, want base group %q", got, tc.want)
			}
		})
	}
}
