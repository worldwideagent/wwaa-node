package node

import (
	"fmt"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestLookupReport(t *testing.T) {
	target := mesh.OfKey(mesh.Key{0})
	own := target.First(4)
	var contacts []mesh.Contact
	for i := range 4 {
		a := mesh.Address{Binding: "https", Address: fmt.Sprintf("https://20.%d.0.1:443", i)}
		contacts = append(contacts, mesh.Contact{ID: fmt.Sprint(i), Used: a, At: []mesh.Address{a}, Region: &own})
	}
	l := mesh.NewLookup("self", target, contacts, 4, mesh.Goal{Slot: true})
	l.Now = true
	k := looking{l: l}
	next := func() string {
		p, ok := l.Next()
		if !ok {
			t.Fatal("no next question")
		}
		return p.ID
	}
	check := func(want string) {
		t.Helper()
		if got := notFound(l); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	l.Silent(next())
	check("no answer")
	l.Refused(next())
	check("not found by 0 nodes in 0 address groups, nor by 1 others. 1 of them left something out by choice")
	k.take(next(), &mesh.Answer{Found: &wwap.Record{Obj: obj{}}}, 0, 0)
	record := obj{"region": own.String(), "extensions": obj{"left-out/1": obj{"count": 32, "lists": []any{}}}}
	k.take(next(), &mesh.Answer{Found: &wwap.Record{Obj: record}, Covers: true}, 0, 0)
	check("not found by 1 nodes in 1 address groups, nor by 2 others. 2 of them left something out by choice")
}
