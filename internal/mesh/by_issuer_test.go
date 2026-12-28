package mesh

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// Exercise put and find. The subject and the reply have the same issuer.
// With no subject on hand, all notices take part in the same draw.
func TestNoticeByIssuerWhenFull(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%v", held), func(t *testing.T) {
			h := openWide(t)
			h.keyPlaces = 2
			now := testStart
			subject := makeKnownNotice(t, h, "author", nameFor("original"), "first", now)
			key := ListKey{Kind: "object", Value: member(t, subject).Digest()}
			if held {
				wantResult(t, "subject", offerFrom(h, "owner", now, subject)[0], "kept", "")
			}
			send := func(label string) {
				now = now.Add(time.Second)
				r := makeKnownNotice(t, h, label, key.Value, "question", now)
				wantResult(t, "other", offerFrom(h, "same", now, r)[0], "kept", "")
			}
			send("one")
			send("two")
			now = now.Add(time.Second)
			reply := makeKnownNotice(t, h, "author", key.Value, "reply", now)
			name := member(t, reply).Digest()
			h.drawn = func(slot string) uint64 {
				if slot == name {
					return 9
				}
				return 1
			}
			offerFrom(h, "same", now, reply)
			check := func() {
				t.Helper()
				listed := returned(t, h, key, []any{"wwap.notice"}, now)
				if len(listed) != 2 || slices.Contains(listed, any(name)) != held {
					t.Fatalf("listed %d, author listed %t, subject held %t", len(listed), slices.Contains(listed, any(name)), held)
				}
			}
			check()
			for i := range 6 {
				send(fmt.Sprint("next", i))
				check()
			}
		})
	}
}
